from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime
from functools import partial
from hmac import compare_digest
from time import time
from typing import TYPE_CHECKING, Any, Literal, Protocol, cast
from urllib.parse import quote, urlsplit
from uuid import UUID, uuid4, uuid5

import httpx
from pydantic import Field, SecretStr, model_validator

from ..domain.billable_requests import BillableRequestOutcome
from ..domain.budget_counting import BudgetOperation, BudgetPublicationContracts
from ..domain.control_plane import (
    COUNT_TOKENS_REJECTIONS,
    ApiFormat,
    AuthStrategy,
    GatewayModelBinding,
    GatewayPublication,
    GatewayReleaseDependencies,
    PublicationKind,
    program_migration_spec_matches,
)
from ..domain.image_profiles import ImageGenerationLimits, validate_image_profile
from ..domain.model_availability import (
    AVAILABILITY_PARTITION,
    ModelAvailabilityCoverage,
    ModelAvailabilityState,
)
from ..domain.runtime_models import InvocationUsage, OAuthClientCredentialsConfig
from ..domain.storage_routes import (
    ActiveRouteHead,
    ConfigurationApproval,
    ConnectionApproval,
    ConnectionRevision,
    Digest,
    EpochSeconds,
    Identifier,
    ProgramCapabilityProof,
    ProgramIdentity,
    RouteBackendPool,
    RouteCandidateProbe,
    RouteContent,
    RouteCredential,
    RouteModel,
    RoutePoolMember,
    RouteProfile,
    RoutePublicationTask,
    RouteRequestAdapter,
    RouteSnapshot,
    canonical_document,
    catalog_entry,
    document_digest,
    text_digest,
)
from ..integrations.apim_control_plane_contract import (
    BackendCircuitBreakerResource,
    BackendResource,
    OAuthCredentialResource,
    PolicyCompilationError,
    RetryablePublicationError,
)
from ..integrations.apim_policy_components import parse_policy
from ..integrations.apim_publisher_client import AzureApimPublisherClient
from ..integrations.apim_target_client_factory import (
    ApimTargetClientConfig,
    ApimTargetClientConfigResolver,
)
from ..integrations.gateway import _openai_usage
from ..integrations.image_generation import generated_image, image_usage
from ..integrations.ledger import StorageTokenProvider, TableStorageLedger
from ..integrations.reconciliation import ManagedIdentityTokenProvider
from ..integrations.storage_route_projection import (
    RouteActivationIntent,
    TableRouteProjection,
    require_route_storage,
)
from ..persistence.repository_contract import QueryRepository
from ..security import CredentialCipher

if TYPE_CHECKING:
    from ..services.model_availability import ModelAvailabilityRepository
    from ..services.probe_journal import PersistentProbeJournal

logger = logging.getLogger(__name__)


class _ConnectionPreparation(RouteModel):
    connection: ConnectionRevision
    issued_epoch: EpochSeconds
    intent: dict[str, Any]


class _PoolWriteIntent(RouteModel):
    version: int = Field(strict=True, ge=1, le=1)
    method: Literal["PUT"]
    resource_id: str = Field(min_length=1, max_length=2048)
    api_version: Literal["2024-05-01", "2025-09-01-preview"]
    if_none_match: Literal["*"]
    connection_sha256: Digest
    body: str = Field(min_length=1, max_length=65536)
    body_sha256: Digest


class _OAuthWriteIntent(RouteModel):
    version: Literal[1] = 1
    method: Literal["PUT"] = "PUT"
    resource_id: str = Field(min_length=1, max_length=2048)
    api_version: Literal["2024-05-01"] = "2024-05-01"
    if_none_match: Literal["*"] = "*"
    configuration_sha256: Digest
    body_sha256: Digest
    body_ciphertext: str = Field(repr=False, min_length=1, max_length=131072)


class _OAuthPreparation(RouteModel):
    configuration: OAuthClientCredentialsConfig
    source_ciphertext: str | None = Field(default=None, repr=False, max_length=65536)
    requests: dict[Digest, _OAuthWriteIntent] = Field(default_factory=dict, max_length=3)


class _PreparationCheckpoint(RouteModel):
    version: Literal[1] = 1
    context_sha256: Digest
    connections: dict[str, _ConnectionPreparation] = Field(default_factory=dict, max_length=10000)
    credentials: dict[Digest, dict[str, Any]] = Field(default_factory=dict, max_length=10000)
    oauth: dict[Identifier, _OAuthPreparation] = Field(
        default_factory=dict, max_length=10000, exclude_if=lambda value: not value,
    )


class _CredentialBindings(RouteModel):
    version: Literal[1] = 1
    bindings: dict[Digest, str] = Field(max_length=10000)


class _VaultCheckpoint(RouteModel):
    version: Literal[1] = 1
    publication_id: str
    source_sha256: Digest
    url: str
    issued_epoch: EpochSeconds
    body_ciphertext: str = Field(repr=False, min_length=1, max_length=131072)
    body_sha256: Digest
    secret_id: str | None = None


class RouteCredentialVault:
    def __init__(
        self, origin: str, cipher: CredentialCipher, token_provider: StorageTokenProvider,
        client: httpx.Client, *, clock: Callable[[], int] = lambda: int(time()),
    ) -> None:
        if not re.fullmatch(r"https://[a-z0-9-]{3,24}\.vault\.azure\.net", origin):
            raise ValueError("ROUTE_CREDENTIAL_VAULT_ORIGIN_INVALID")
        self._origin = origin
        self._cipher = cipher
        self._tokens = token_provider
        self._client = client
        self._clock = clock

    def _request(self, method: str, url: str, body: str | None = None) -> httpx.Response:
        address = urlsplit(url)
        if (
            address.scheme + "://" + address.netloc != self._origin
            or address.query or address.fragment or method not in {"GET", "PUT"}
            or not re.fullmatch(
                r"/secrets/[a-zA-Z0-9-]{1,127}(?:/[0-9a-f]{32})?", address.path,
            )
        ):
            raise ValueError("ROUTE_CREDENTIAL_REQUEST_TARGET_INVALID")
        try:
            with self._client.stream(
                method, url, params={"api-version": "7.4"}, headers={
                    "Authorization": "Bearer " + self._tokens.token("https://vault.azure.net"),
                    "Content-Type": "application/json", "Accept-Encoding": "identity",
                }, content=body.encode("utf-8") if body is not None else None,
                timeout=10.0, follow_redirects=False,
            ) as response:
                raw = bytearray()
                for chunk in response.iter_bytes():
                    if len(raw) + len(chunk) > 131072:
                        raise PolicyCompilationError("Route credential response is too large")
                    raw.extend(chunk)
                return httpx.Response(response.status_code, content=bytes(raw))
        except httpx.HTTPError:
            raise RetryablePublicationError(
                "Route credential transport outcome is unconfirmed",
            ) from None

    def verify(self, secret_id: str, expected: SecretStr | None = None) -> None:
        RouteCredential(mode="key_vault_bearer", header="Authorization", secret_id=secret_id)
        response = self._request("GET", secret_id)
        if response.status_code != 200:
            raise PolicyCompilationError("Route credential version is unavailable")
        try:
            document = response.json()
            attributes = document["attributes"]
            value = document["value"]
            valid = (
                document["id"] == secret_id and isinstance(value, str) and bool(value)
                and len(value.encode("utf-8")) <= 25600 and attributes.get("enabled") is True
                and ("nbf" not in attributes or type(attributes["nbf"]) is int
                     and attributes["nbf"] <= self._clock())
                and ("exp" not in attributes or type(attributes["exp"]) is int
                     and attributes["exp"] > self._clock())
            )
            if expected is not None:
                valid = valid and compare_digest(
                    value.encode("utf-8"), expected.get_secret_value().encode("utf-8"),
                )
        except (ValueError, KeyError, TypeError, AttributeError):
            raise PolicyCompilationError("Route credential version readback is invalid") from None
        if not valid:
            raise PolicyCompilationError("Route credential version changed or is inactive")

    def materialize(
        self, publication_id: UUID, source: str, value: SecretStr,
        *, checkpoint: Mapping[str, Any] | None,
        persist: Callable[[Mapping[str, Any] | None, dict[str, Any]], None],
    ) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", source):
            raise ValueError("ROUTE_CREDENTIAL_SOURCE_INVALID")
        secret = value.get_secret_value()
        if not secret or len(secret.encode("utf-8")) > 25600:
            raise ValueError("ROUTE_CREDENTIAL_VALUE_INVALID")
        url = self._origin + "/secrets/turnstile-route-" + publication_id.hex + "-" + source[:24]
        tags = {"turnstile-publication": str(publication_id), "turnstile-source": source}
        body = canonical_document({"value": secret, "tags": tags, "attributes": {"enabled": True}})
        if checkpoint is None:
            existing = self._request("GET", url)
            if existing.status_code != 404:
                raise PolicyCompilationError("Route credential name is not an unclaimed resource")
            candidate = _VaultCheckpoint(
                publication_id=str(publication_id), source_sha256=source, url=url,
                issued_epoch=self._clock(),
                body_ciphertext=self._cipher.encrypt(body).decode("ascii"),
                body_sha256=text_digest(body),
            )
            persist(None, candidate.model_dump(mode="json"))
            checkpoint = candidate.model_dump(mode="json")
            try:
                response = self._request("PUT", url, body)
            except RetryablePublicationError:
                response = None
            if (
                response is not None and response.status_code < 500
                and response.status_code not in {200, 201, 202, 429}
            ):
                raise PolicyCompilationError("Route credential creation was rejected")
        else:
            try:
                candidate = _VaultCheckpoint.model_validate_json(canonical_document(checkpoint))
                restored = self._cipher.decrypt(candidate.body_ciphertext.encode("ascii"))
            except ValueError:
                raise ValueError("ROUTE_CREDENTIAL_CHECKPOINT_INVALID") from None
            if (
                candidate.publication_id != str(publication_id) or candidate.source_sha256 != source
                or candidate.url != url or restored is None
                or not compare_digest(restored.encode("utf-8"), body.encode("utf-8"))
                or candidate.body_sha256 != text_digest(body)
                or candidate.secret_id is not None and (
                    candidate.secret_id.rsplit("/", 1)[0] != url
                    or not re.fullmatch(r"[0-9a-f]{32}", candidate.secret_id.rsplit("/", 1)[-1])
                )
            ):
                raise ValueError("ROUTE_CREDENTIAL_CHECKPOINT_CHANGED")
        observed = self._request("GET", candidate.secret_id or url)
        if observed.status_code != 200:
            raise RetryablePublicationError("Route credential creation requires read-only recovery")
        try:
            document = observed.json()
            secret_id = document["id"]
            approved = RouteCredential(
                mode="key_vault_bearer", header="Authorization", secret_id=secret_id,
            )
            attributes = document["attributes"]
            valid = (
                approved.secret_id.rsplit("/", 1)[0] == url
                and document.get("tags") == tags
                and attributes.get("enabled") is True
                and ("nbf" not in attributes or type(attributes["nbf"]) is int
                     and attributes["nbf"] <= self._clock())
                and ("exp" not in attributes or type(attributes["exp"]) is int
                     and attributes["exp"] > self._clock())
                and isinstance(document.get("value"), str)
                and compare_digest(document["value"].encode("utf-8"), secret.encode("utf-8"))
                and candidate.secret_id in {None, secret_id}
            )
        except (ValueError, KeyError, TypeError, AttributeError):
            raise PolicyCompilationError("Route credential readback is invalid") from None
        if not valid:
            raise PolicyCompilationError("Route credential readback differs from its source")
        if candidate.secret_id is None:
            persist(checkpoint, candidate.model_copy(update={"secret_id": secret_id}).model_dump(
                mode="json",
            ))
        return str(secret_id)


class FixedRoutePublisherFactory:
    def __init__(
        self, repository: QueryRepository, configurations: ApimTargetClientConfigResolver,
        *, active_fence: Callable[[UUID], Mapping[str, Any]],
        availability_projector: Callable[[UUID], ModelAvailabilityState],
        clock: Callable[[], int] = lambda: int(time()),
        cipher: CredentialCipher | None = None,
    ) -> None:
        self._repository = repository
        self._configurations = configurations
        self._active_fence = active_fence
        self._availability_projector = availability_projector
        self._clock = clock
        self._cipher = cipher

    def installed(
        self, target_id: UUID, base_publication_id: UUID,
        *, migration: FixedProgramMigration | None = None,
    ) -> tuple[FixedProgramInstallation, ApimTargetClientConfig]:
        effective = self._repository.effective_gateway_publication(target_id)
        if (
            effective is None or str(effective["id"]) != str(base_publication_id)
            or str(effective["gateway_profile_id"]) != str(target_id)
            or effective["status"] != "active"
        ):
            raise PolicyCompilationError("Fixed route effective publication changed")
        raw = effective.get("resource_manifest", {}).get("fixed_route_program")
        if migration is not None:
            previous = GatewayPublication.model_validate(effective)
            migration.require_previous(previous)
            if raw is not None:
                raise PolicyCompilationError("Fixed route initial migration is already installed")
            raw = migration.installation.model_dump(mode="json")
        if not isinstance(raw, dict):
            raise PolicyCompilationError("Fixed route program installation is unavailable")
        installation = FixedProgramInstallation.model_validate_json(canonical_document(raw))
        config = self._configurations.resolve(target_id, include_probe_credentials=True)
        if (
            installation.program.scope.target_id != str(target_id)
            or config.gateway_profile_id != target_id
            or config.route_target_identity_sha256 != installation.target_identity_sha256
            or config.apim_api_id != installation.program.scope.api_id
            or str(config.apim_gateway_url or "").rstrip("/") != installation.gateway_endpoint
            or config.apim_probe_subscription_id != installation.publisher_subscription_id
            or config.apim_probe_subscription_key is None
        ):
            raise PolicyCompilationError("Fixed route program target binding changed")
        return installation, config

    def promote_program(
        self, publication: GatewayPublication, task: RoutePublicationTask,
        worker_id: str, heartbeat: Callable[[], None],
    ) -> None:
        row = self._repository.get_gateway_publication(publication.id)
        previous_row = self._repository.get_gateway_publication(publication.base_release_id) \
            if publication.base_release_id is not None else None
        if row is None or previous_row is None:
            raise PolicyCompilationError("Fixed program migration publication is unavailable")
        current = GatewayPublication.model_validate(row)
        previous = GatewayPublication.model_validate(previous_row)
        raw = current.resource_manifest.get("fixed_route_migration")
        if not isinstance(raw, dict) or current.status.value != "promoting":
            raise PolicyCompilationError("Fixed program migration promotion phase changed")
        migration = FixedProgramMigration.model_validate_json(canonical_document(raw))
        migration.require_candidate(current, previous)
        task.require_publication(str(current.id), str(previous.id), current.desired_spec_sha256,
                                 str(current.gateway_profile_id))
        installation, config = self.installed(current.gateway_profile_id, previous.id,
                                              migration=migration)
        activation = current.resource_manifest.get("route_activation")
        if not isinstance(activation, dict) or activation.get("outcome") != "confirmed":
            raise PolicyCompilationError("Fixed program promotion requires confirmed configuration")
        active_head = RouteActivationIntent.from_record(activation["intent"]).head
        active_head.approval.require_same_configuration(task.plan.snapshot.approval)
        context = document_digest({"migration": raw, "task": task.context_sha256,
                                   "publication_id": str(current.id)})
        recorded = current.resource_manifest.get("route_program_promotion")
        if recorded is not None and not isinstance(recorded, dict):
            raise PolicyCompilationError("Fixed program promotion checkpoint is invalid")

        def persist(expected: Mapping[str, Any] | None, value: Mapping[str, Any]) -> None:
            heartbeat()
            if not self._repository.checkpoint_gateway_program_promotion(
                current.id, worker_id, expected, value,
            ):
                raise RetryablePublicationError("Fixed program promotion lease changed")

        with self._open(installation, config) as (port, management):
            def verify(expected_revision: str) -> None:
                if config.apim_probe_subscription_key is None:
                    raise PolicyCompilationError("Fixed program migration credential unavailable")
                verifier = FixedProgramVerifier(
                    installation, management, config.apim_probe_subscription_key, port._client,
                    clock=self._clock, expected_current_revision=expected_revision,
                )
                proof = verifier.verify()
                observed = port.projection.read_active()
                if observed is None or observed[0] != active_head:
                    raise PolicyCompilationError("Fixed program promotion configuration changed")
                previous_proof = port.projection.read_program_proof(installation.program)
                port.projection.publish_program_proof(
                    proof, installation.program, previous_proof[1] if previous_proof else None,
                    self._clock(),
                )
                verifier.confirm(active_head)
                heartbeat()

            promote_program_once(
                management, migration.previous_revision, installation.program.api_revision,
                "fixed-program-" + str(migration.request_id), context, recorded, persist, verify,
            )

    def verify_availability(
        self, target_id: UUID, inventory_digest: str,
        projected: ModelAvailabilityState | None = None,
    ) -> ModelAvailabilityCoverage:
        from ..services.route_publication import recorded_route_snapshot

        availability = cast("ModelAvailabilityRepository", self._repository)
        source = self._repository.effective_gateway_publication(target_id)
        if source is None or availability.get_model_availability_inventory().get(target_id) != (
            inventory_digest
        ):
            raise PolicyCompilationError("Fixed route availability inventory changed")
        publication = GatewayPublication.model_validate(source)
        installation, config = self.installed(target_id, publication.id)
        snapshot, head = recorded_route_snapshot(publication)
        deployments = self._repository.list_gateway_deployments(target_id, include_retired=True)
        active = [row for row in deployments if row.get("retired_at") is None]
        if (len(active) != 1 or active[0].get("native_gateway_id") != "managed"
                or str(active[0].get("endpoint_url", "")).rstrip("/")
            != installation.gateway_endpoint or not config.ledger_table_endpoint
            or not config.ledger_table_name):
            raise PolicyCompilationError("Fixed route availability requires one Managed deployment")
        identities = {UUID(route.model_id) for route in snapshot.routes}
        if projected is not None:
            identities.add(projected.model_id)
        ordered = sorted(identities, key=str)
        states = availability.get_model_availability_states(ordered)
        projected_matches = projected is None or states.get(projected.model_id) == projected
        if set(states) != identities or not projected_matches:
            raise PolicyCompilationError("Fixed route availability source changed")
        started = self._clock()
        with self._open(installation, config) as (port, _), TableStorageLedger(
            config.ledger_table_endpoint, config.ledger_table_name, timeout=2,
        ) as store:
            proof = port._verifier.verify()
            snapshot.require_valid(started)
            observed_head = port.projection.read_active()
            if observed_head is None or observed_head[0] != head:
                raise PolicyCompilationError("Fixed route availability head changed")
            for model_id in ordered:
                if self._clock() >= min(started + 60, proof.expires_epoch):
                    raise PolicyCompilationError("Fixed route availability verification expired")
                observed = store.read_versioned_entity(AVAILABILITY_PARTITION, str(model_id))
                actual_state = (
                    ModelAvailabilityState.from_entity(observed[0], model_id) if observed else None
                )
                if actual_state != states[model_id]:
                    raise PolicyCompilationError("Fixed route availability projection changed")
            expected = [catalog_entry(route) for route in snapshot.routes
                        if states[UUID(route.model_id)].enabled]
            previous_proof = port.projection.read_program_proof(installation.program)
            port.projection.publish_program_proof(
                proof, installation.program, previous_proof[1] if previous_proof else None,
                self._clock(),
            )
            actual = port.read_catalog()
            if sorted(actual, key=lambda item: item["id"]) != sorted(
                expected, key=lambda item: item["id"],
            ):
                raise PolicyCompilationError("Fixed route availability catalog changed")
            port._verifier.confirm(head)
            if (
                port.projection.read_active() != observed_head
                or self._repository.effective_gateway_publication(target_id) != source
                or availability.get_model_availability_states(ordered) != states
                or availability.get_model_availability_inventory().get(target_id)
                != inventory_digest
            ):
                raise PolicyCompilationError("Fixed route availability changed during verification")
        finished = self._clock()
        if not started <= finished < min(started + 60, proof.expires_epoch):
            raise PolicyCompilationError("Fixed route availability verification expired")
        surfaces = tuple(sorted(
            "managed/" + installation.program.api_revision + "/" + name
            for name in installation.operation_contracts
        ))
        return ModelAvailabilityCoverage(
            target_id=target_id, inventory_digest=inventory_digest,
            policy_digest=document_digest({
                "program": installation.program.model_dump(mode="json"),
                "configuration": snapshot.configuration_sha256,
            }),
            serving_surfaces=surfaces, verified_surfaces=surfaces,
            verified_at=datetime.fromtimestamp(finished, UTC),
            expires_at=datetime.fromtimestamp(proof.expires_epoch, UTC),
        )

    def inspect_integrity(
        self, publication: GatewayPublication, checkpoint: object = None,
        *, maximum_reads: int = 16,
    ) -> GatewayReleaseDependencies:
        from ..services.route_publication import (
            RouteIntegrityCheckpoint,
            RouteIntegrityDeferred,
            recorded_route_dependencies,
            recorded_route_snapshot,
            require_route_specification,
        )

        if type(maximum_reads) is not int or not 1 <= maximum_reads <= 100:
            raise PolicyCompilationError("Fixed route integrity read limit is invalid")
        row = self._repository.get_gateway_publication(publication.id)
        if row is None or GatewayPublication.model_validate(row) != publication:
            raise PolicyCompilationError("Fixed route integrity source changed")
        current_row = self._repository.effective_gateway_publication(publication.gateway_profile_id)
        if current_row is None:
            raise PolicyCompilationError("Fixed route integrity effective release is unavailable")
        current = GatewayPublication.model_validate(current_row)
        installation, config = self.installed(publication.gateway_profile_id, current.id)
        dependencies = recorded_route_dependencies(publication)
        snapshot, head = recorded_route_snapshot(publication)
        _, current_head = recorded_route_snapshot(current)
        if publication.resource_manifest.get("fixed_route_program") != (
            installation.model_dump(mode="json")
        ):
            raise PolicyCompilationError("Fixed route integrity program installation changed")
        raw_task = publication.resource_manifest.get("route_configuration")
        task = RoutePublicationTask.model_validate_json(canonical_document(raw_task)) if (
            isinstance(raw_task, dict)
        ) else None
        if task is not None:
            require_route_specification(publication, task)
        previous = publication
        if publication.base_release_id is not None:
            previous_row = self._repository.get_gateway_publication(publication.base_release_id)
            if previous_row is None:
                raise PolicyCompilationError("Fixed route integrity baseline is unavailable")
            previous = GatewayPublication.model_validate(previous_row)
            if previous.id != publication.base_release_id:
                raise PolicyCompilationError("Fixed route integrity baseline changed")
        self._preflight_dependencies(publication, installation)
        with self._open(installation, config) as (port, management):
            proof = port._verifier.verify()
            observed = port.projection.read_active()
            if observed is None or observed[0] != current_head:
                raise PolicyCompilationError("Fixed route integrity active head changed")
            fence = self._active_fence(publication.gateway_profile_id)
            if (
                type(fence.get("protocol_version")) is not int or fence["protocol_version"] != 2
                or fence.get("mode") != "active"
                or fence.get("gateway_profile_id") != installation.program.scope.target_id
                or fence.get("epoch") != head.approval.budget_epoch
            ):
                raise PolicyCompilationError("Fixed route integrity budget fence changed")
            now = self._clock()
            head.require_ready(installation.program, proof, head.approval.budget_epoch, now)
            snapshot.require_valid(now)
            budgets = self._budget_contracts(publication, previous)
            budgets.validate_publication(publication)
            if (
                str(budgets.epoch) != head.approval.budget_epoch
                or budgets.model_contracts != {
                    route.alias: route.budget for route in snapshot.routes
                }
            ):
                raise PolicyCompilationError("Fixed route integrity budget contracts changed")
            baseline = (
                RouteSnapshot(
                    approval=task.previous_head.approval, routes=task.previous_routes,
                    members=task.previous_members,
                ) if task is not None and task.previous_head is not None else snapshot
            )
            dependency_source, baseline = self._rollback_source(
                publication, previous, installation, baseline,
            )
            references = self._credential_references(publication, dependency_source, installation)
            approvals = self.approved_connections(
                publication, installation, management, baseline=baseline, verify_readback=False,
            )
            if set(approvals) != {route.alias for route in snapshot.routes} or any(
                approvals[route.alias].connection != route.connection for route in snapshot.routes
            ):
                raise PolicyCompilationError("Fixed route integrity connections changed")
            connections = sorted(
                {route.connection.revision_id: route.connection
                 for route in snapshot.routes}.values(),
                key=lambda connection: connection.revision_id,
            )
            credentials = sorted(references)
            context = document_digest({
                "publication": publication.model_dump(mode="json"),
                "current_id": str(current.id), "current_head": current_head.model_dump(mode="json"),
                "budgets": budgets.model_dump(mode="json"),
                "approval_sources": {
                    alias: approval.model_dump(mode="json", exclude={
                        "approval_id", "issued_epoch", "expires_epoch",
                    }) for alias, approval in approvals.items()
                },
                "credentials": credentials,
            })
            progress = (
                RouteIntegrityCheckpoint.model_validate(checkpoint) if checkpoint is not None
                else RouteIntegrityCheckpoint(context_sha256=context)
            )
            total = 3 * len(snapshot.routes)
            if progress.context_sha256 != context:
                raise PolicyCompilationError("Fixed route integrity context changed")
            dependencies_observed = bool(
                progress.connections or progress.connection_resources or progress.credentials
            )
            if (
                progress.entities > total or progress.connections > len(connections)
                or progress.credentials > len(credentials)
                or (progress.connections or progress.connection_resources or progress.credentials)
                and progress.entities != total
                or progress.credentials and progress.connections != len(connections)
                or progress.connection_resources and progress.connections == len(connections)
                or dependencies_observed != (progress.dependencies_started_epoch is not None)
            ):
                raise PolicyCompilationError("Fixed route integrity progress is invalid")
            if progress.connection_resources:
                pool = connections[progress.connections].pool
                if pool is None or progress.connection_resources >= (
                    1 + len(pool.members) + len(pool.credential_versions) + len(pool.header_values)
                ):
                    raise PolicyCompilationError("Fixed route Pool integrity progress is invalid")
            if progress.dependencies_started_epoch is not None and not (
                progress.dependencies_started_epoch <= now
                < progress.dependencies_started_epoch + 120
            ):
                raise PolicyCompilationError("Fixed route integrity dependency evidence expired")
            remaining = min(maximum_reads, max(0, min(60, proof.expires_epoch - now - 10) // 10))
            if progress.entities < total and remaining:
                end = port.projection.verify_slice(
                    snapshot, now, progress.entities, maximum=remaining,
                )
                if type(end) is not int or not (
                    progress.entities < end <= min(total, progress.entities + remaining)
                ):
                    raise PolicyCompilationError("Fixed route integrity returned an invalid cursor")
                remaining -= end - progress.entities
                progress = progress.model_copy(update={"entities": end})
            for connection in connections[progress.connections:]:
                if progress.entities != total or not remaining or self._clock() >= now + 60:
                    break
                started = progress.dependencies_started_epoch
                if connection.pool is not None:
                    resources = 1 + len(connection.pool.members) + len(
                        connection.pool.credential_versions,
                    ) + len(connection.pool.header_values)
                    cursor = progress.connection_resources
                    end = management.verify_route_pool_slice(connection, cursor, maximum=remaining)
                    if type(end) is not int or not (
                        cursor < end <= min(resources, cursor + remaining)
                    ):
                        raise PolicyCompilationError("Fixed route Pool integrity cursor changed")
                    completed = end == resources
                    remaining -= end - cursor
                else:
                    observed_dependency = management.verify_route_connection(connection)
                    if observed_dependency != connection.dependency_sha256:
                        raise PolicyCompilationError("Fixed route integrity dependency changed")
                    completed = True
                    remaining -= 1
                progress = progress.model_copy(update={
                    "connections": progress.connections + int(completed),
                    "connection_resources": 0 if completed else end,
                    "dependencies_started_epoch": now if started is None else started,
                })
                if not completed:
                    break
            for secret_id in credentials[progress.credentials:]:
                if (progress.connections != len(connections) or not remaining
                        or self._clock() >= now + 60):
                    break
                started = progress.dependencies_started_epoch
                self._verify_credential_references({secret_id: references[secret_id]})
                progress = progress.model_copy(update={
                    "credentials": progress.credentials + 1,
                    "dependencies_started_epoch": now if started is None else started,
                })
                remaining -= 1
            port._verifier.confirm(current_head)
            latest = self._repository.effective_gateway_publication(publication.gateway_profile_id)
            if (
                latest is None or GatewayPublication.model_validate(latest) != current
                or port.projection.read_active() != observed
            ):
                raise PolicyCompilationError("Fixed route integrity changed during verification")
            checked_at = self._clock()
            head.require_ready(installation.program, proof, head.approval.budget_epoch, checked_at)
            snapshot.require_valid(checked_at)
            if progress.dependencies_started_epoch is not None and not (
                progress.dependencies_started_epoch <= checked_at
                < progress.dependencies_started_epoch + 120
            ):
                raise PolicyCompilationError("Fixed route integrity dependency evidence expired")
            if (progress.entities, progress.connections, progress.credentials) != (
                total, len(connections), len(credentials),
            ):
                raise RouteIntegrityDeferred(progress)
        return dependencies.model_copy(update={
            "live_status": "healthy", "live_checked_at": datetime.fromtimestamp(checked_at, UTC),
        })

    def renew_program_proofs(self) -> None:
        targets = self._repository.list_apim_targets()
        if len(targets) > 32:
            raise PolicyCompilationError("Fixed route proof renewal target batch exceeds its bound")
        repository = cast("ModelAvailabilityRepository", self._repository)
        for target in targets:
            target_id = UUID(str(target["gateway_profile_id"]))
            current = self._repository.effective_gateway_publication(target_id)
            if current is None or "fixed_route_program" not in current.get("resource_manifest", {}):
                continue
            with repository.model_availability_proof_guard(target_id, wait=False):
                installed, config = self.installed(target_id, UUID(str(current["id"])))
                with self._open(installed, config) as (port, _):
                    observed = port.projection.read_program_proof(installed.program)
                    if observed is not None and observed[0].expires_epoch > self._clock() + 30:
                        continue
                    proof = port._verifier.verify()
                    port.projection.publish_program_proof(
                        proof, installed.program, observed[1] if observed is not None else None,
                        self._clock(),
                    )

    def queue_approval_renewals(self) -> None:
        targets = self._repository.list_apim_targets()
        if len(targets) > 32:
            raise PolicyCompilationError("Route approval renewal target batch exceeds its bound")
        for target in targets:
            target_id = UUID(str(target["gateway_profile_id"]))
            row = self._repository.effective_gateway_publication(target_id)
            if row is None or "fixed_route_program" not in row.get("resource_manifest", {}):
                continue
            current = GatewayPublication.model_validate(row)
            if current.gateway_profile_id != target_id or current.status.value != "active":
                raise PolicyCompilationError("Route renewal effective publication changed")
            manifest = current.resource_manifest
            raw_task = manifest.get("route_configuration")
            if isinstance(raw_task, dict):
                task = RoutePublicationTask.model_validate_json(canonical_document(raw_task))
                activation = manifest.get("route_activation")
                if not isinstance(activation, dict) or activation.get("outcome") != "confirmed":
                    raise PolicyCompilationError("Route renewal base activation is unconfirmed")
                head = RouteActivationIntent.from_record(activation["intent"]).head
                snapshot = task.plan.snapshot
            else:
                raw_snapshot, raw_head = (
                    manifest.get("fixed_route_snapshot"), manifest.get("fixed_route_head"),
                )
                if not isinstance(raw_snapshot, dict) or not isinstance(raw_head, dict):
                    raise PolicyCompilationError(
                        "Route renewal installation snapshot is unavailable",
                    )
                snapshot = RouteSnapshot.model_validate_json(canonical_document(raw_snapshot))
                head = ActiveRouteHead.model_validate_json(canonical_document(raw_head))
            head.approval.require_same_configuration(snapshot.approval)
            snapshot.model_copy(update={"approval": head.approval}).require_valid(
                head.activated_epoch,
            )
            if not snapshot.members or min(
                member.connection_approval.expires_epoch for member in snapshot.members
            ) > self._clock() + 3600:
                continue
            spec = current.desired_spec.model_copy(update={"removed_models": []})
            digest = document_digest({
                "kind": "route-approval-renewal", "base_publication_id": str(current.id),
                "specification": spec.model_dump(mode="json"),
            })
            try:
                self._repository.create_gateway_publication(
                    target_id, spec.model_dump(mode="json"), digest, "route_reconcile",
                    "system-route-approval-renewal", expected_base_release_id=current.id,
                )
            except ValueError:
                logger.warning("Route approval renewal is blocked for target %s", target_id)

    def _budget_contracts(
        self, publication: GatewayPublication, previous: GatewayPublication,
    ) -> BudgetPublicationContracts:
        return BudgetPublicationContracts.capture(
            publication, self._repository.registry(),
            self._active_fence(publication.gateway_profile_id), previous,
        )

    @staticmethod
    def _dependency_context(
        publication: GatewayPublication, installation: FixedProgramInstallation,
    ) -> str:
        return document_digest({
            "publication_id": str(publication.id),
            "desired_spec_sha256": publication.desired_spec_sha256,
            "specification": publication.desired_spec.model_dump(mode="json"),
            "installation": installation.model_dump(mode="json"),
        })

    @staticmethod
    def _runtime_destination_matches(
        publication: GatewayPublication, binding: GatewayModelBinding,
        config: Mapping[str, Any],
    ) -> bool:
        from ..services.control_plane import GatewayControlPlaneService
        from ..services.route_publication import _binding_route_origin

        observed = binding.model_copy(update={
            "backend_url": config.get("backend_url"),
            "backend_path": config.get("backend_path"), "runtime_config": dict(config),
        })
        try:
            normalized = GatewayControlPlaneService._normalize_release_spec(
                publication.desired_spec.model_copy(update={"bindings": [observed]}),
            ).bindings[0]
            return (
                _binding_route_origin(normalized) == _binding_route_origin(binding)
                and urlsplit(str(normalized.backend_url)).path.rstrip("/") + normalized.backend_path
                == urlsplit(str(binding.backend_url)).path.rstrip("/") + binding.backend_path
            )
        except (ValueError, TypeError, KeyError, AttributeError):
            return False

    def _runtime_oauth_matches(
        self, publication: GatewayPublication, binding: GatewayModelBinding,
        config: Mapping[str, Any],
    ) -> bool:
        observed = OAuthClientCredentialsConfig.model_validate(config.get("oauth"))
        desired = binding.oauth
        if observed == desired:
            return True
        if (
            desired is None or observed.provider_id == desired.provider_id
            or publication.publication_kind is not PublicationKind.CREDENTIAL_ROTATION
            or publication.base_release_id is None
        ):
            return False
        row = self._repository.get_gateway_publication(publication.base_release_id)
        if row is None:
            return False
        previous = GatewayPublication.model_validate(row)
        if (previous.id != publication.base_release_id
                or previous.gateway_profile_id != publication.gateway_profile_id):
            return False
        return any(
            prior.runtime_id == binding.runtime_id and prior.oauth == observed
            and prior.backend_url == binding.backend_url
            and prior.auth_strategy == binding.auth_strategy
            for prior in previous.desired_spec.bindings
        )

    def _preflight_dependencies(
        self, publication: GatewayPublication, installation: FixedProgramInstallation,
    ) -> None:
        from ..services.route_publication import (
            _binding_route_origin,
            binding_request_adapter,
            pool_member_bindings,
        )

        profiles: dict[ApiFormat, str] = {
            ApiFormat.OPENAI_CHAT: "openai-v1", ApiFormat.ANTHROPIC_MESSAGES: "anthropic-messages",
            ApiFormat.OPENAI_IMAGES: "openai-images",
        }
        runtimes = self._repository.registry()["runtimes"]
        for binding in publication.desired_spec.bindings:
            pool = binding.backend_pool
            if pool is not None:
                if (not installation.pool_enabled or binding.oauth is not None
                        or binding.api_format is ApiFormat.OPENAI_IMAGES):
                    raise PolicyCompilationError("Fixed route Pool capability is unavailable")
                for source in pool_member_bindings(binding):
                    member_runtime = next(
                        (item for item in runtimes if item["id"] == source.runtime_id), None,
                    )
                    member_config = (
                        member_runtime.get("config") if member_runtime is not None else None
                    )
                    if (
                        member_runtime is None or member_runtime.get("enabled") is not True
                        or member_runtime.get("gateway_profile_id")
                        != publication.gateway_profile_id
                        or member_runtime.get("provider_id") != source.provider_id
                        or not isinstance(member_config, dict)
                        or member_config.get("control_plane_managed") is not True
                        or member_config.get("auth_strategy") != source.auth_strategy.value
                        or member_config.get("named_value_name") != source.named_value_name
                        or source.auth_strategy is AuthStrategy.MANAGED_IDENTITY
                        and member_config.get("managed_identity_resource")
                        != source.managed_identity_resource
                        or not self._runtime_destination_matches(publication, source, member_config)
                    ):
                        raise PolicyCompilationError("Fixed route Pool member Runtime changed")
            runtime = next((item for item in runtimes if item["id"] == binding.runtime_id), None)
            config = runtime.get("config") if runtime is not None else None
            if (
                runtime is None or runtime.get("enabled") is not True
                or str(runtime.get("gateway_profile_id")) != str(publication.gateway_profile_id)
                or not isinstance(config, dict)
                or profiles.get(binding.api_format) not in installation.supported_profiles
                or any(deployment.native_gateway_id != installation.program.scope.gateway_id
                       for deployment in binding.serving_deployments)
            ):
                raise PolicyCompilationError("Fixed route dependency preflight is unsupported")
            adapter = binding_request_adapter(binding)
            if adapter is not None and adapter not in installation.supported_adapters:
                raise PolicyCompilationError("Fixed route Bedrock adapter is not installed")
            if binding.auth_strategy is AuthStrategy.OAUTH_CLIENT_CREDENTIALS and (
                not installation.oauth_enabled or installation.program.scope.gateway_id != "managed"
                or config.get("auth_strategy") != binding.auth_strategy.value
                or not self._runtime_oauth_matches(publication, binding, config)
            ):
                raise PolicyCompilationError(
                    "Fixed route OAuth capability or Runtime binding changed",
                )
            if binding.api_format is ApiFormat.OPENAI_IMAGES:
                image = validate_image_profile(binding.model.image_profile)
                if installation.image_limits is None or any(
                    getattr(image, field) > getattr(installation.image_limits, field)
                    for field in ImageGenerationLimits.model_fields
                ):
                    raise PolicyCompilationError("Fixed route image exceeds installed capacity")
            _binding_route_origin(binding)
            if "storage_route_approvals" not in config and (
                config.get("control_plane_managed") is not True
                or config.get("auth_strategy") != binding.auth_strategy.value
                or not self._runtime_destination_matches(publication, binding, config)
            ):
                raise PolicyCompilationError("Fixed route source Runtime destination changed")

    @staticmethod
    def _credential_bindings(publication: GatewayPublication) -> dict[str, str]:
        raw = publication.resource_manifest.get("route_credentials")
        if raw is None:
            return {}
        if not isinstance(raw, dict):
            raise PolicyCompilationError("Route credential bindings are invalid")
        return _CredentialBindings.model_validate_json(canonical_document(raw)).bindings

    def _prepare_credentials(
        self, publication: GatewayPublication, previous: GatewayPublication,
        installation: FixedProgramInstallation, management: FixedProgramManagement,
        worker_id: str, heartbeat: Callable[[], None],
    ) -> tuple[GatewayPublication, dict[str, str]]:
        from ..services.route_publication import pool_member_bindings, route_credential_source

        keyed = [
            source for binding in publication.desired_spec.bindings
            for source in pool_member_bindings(binding) or (binding,) if source.auth_strategy in {
                AuthStrategy.NAMED_VALUE_API_KEY, AuthStrategy.NAMED_VALUE_BEARER,
            }
        ]
        bindings = self._credential_bindings(publication)
        if not keyed:
            if bindings:
                raise PolicyCompilationError("Route credential bindings have no source")
            return publication, {}
        inherited = self._credential_bindings(previous)
        previous_bindings = tuple(
            source for binding in previous.desired_spec.bindings
            for source in pool_member_bindings(binding) or (binding,)
        )
        previous_sources = {
            route_credential_source(binding) for binding in previous_bindings
            if binding.auth_strategy in {
                AuthStrategy.NAMED_VALUE_API_KEY, AuthStrategy.NAMED_VALUE_BEARER,
            }
        }
        new_sources = {route_credential_source(binding) for binding in keyed} - previous_sources
        context = self._dependency_context(publication, installation)
        raw_preparation = publication.resource_manifest.get("route_preparation")
        if raw_preparation is not None and not isinstance(raw_preparation, dict):
            raise PolicyCompilationError("Route credential preparation is invalid")
        preparation = (
            _PreparationCheckpoint.model_validate_json(canonical_document(raw_preparation))
            if raw_preparation is not None else _PreparationCheckpoint(context_sha256=context)
        )
        if preparation.context_sha256 != context:
            raise PolicyCompilationError("Route credential preparation context changed")
        stored = deepcopy(raw_preparation)
        runtimes = self._repository.registry()["runtimes"]
        result: dict[str, str] = {}
        for binding in keyed:
            runtime = next((item for item in runtimes if item["id"] == binding.runtime_id), None)
            config = runtime.get("config") if runtime is not None else None
            rotating_source = (
                isinstance(config, dict)
                and publication.publication_kind is PublicationKind.CREDENTIAL_ROTATION
                and any(
                    prior.runtime_id == binding.runtime_id
                    and prior.auth_strategy == binding.auth_strategy
                    and prior.named_value_name == config.get("named_value_name")
                    and prior.key_vault_secret_id == binding.key_vault_secret_id
                    for prior in previous_bindings
                )
            )
            if (
                runtime is None or runtime.get("enabled") is not True
                or str(runtime.get("gateway_profile_id")) != str(publication.gateway_profile_id)
                or not isinstance(config, dict) or config.get("control_plane_managed") is not True
                or config.get("auth_strategy") != binding.auth_strategy.value
                or (config.get("named_value_name") != binding.named_value_name
                    and not rotating_source)
            ):
                raise PolicyCompilationError("Route credential source Runtime changed")
            if binding.key_vault_secret_id is not None:
                self._require_credential_vault(str(binding.key_vault_secret_id), installation)
                continue
            source = route_credential_source(binding)
            if source in result:
                continue
            existing = bindings.get(source) or inherited.get(source)
            if existing is not None:
                self._require_credential_vault(existing, installation)
                if inherited.get(source) != existing:
                    raw_credential = preparation.credentials.get(source)
                    if raw_credential is None or self._cipher is None:
                        raise PolicyCompilationError(
                            "Route credential binding has no source intent",
                        )
                    try:
                        intent = _VaultCheckpoint.model_validate_json(
                            canonical_document(raw_credential),
                        )
                        decoded = self._cipher.decrypt(intent.body_ciphertext.encode("ascii"))
                        body = json.loads(decoded) if decoded is not None else None
                        valid = (
                            intent.publication_id == str(publication.id)
                            and intent.source_sha256 == source and intent.secret_id == existing
                            and existing.rsplit("/", 1)[0] == intent.url
                            and decoded is not None and text_digest(decoded) == intent.body_sha256
                            and isinstance(body, dict)
                            and set(body) == {"value", "tags", "attributes"}
                            and isinstance(body["value"], str) and bool(body["value"])
                            and body["attributes"] == {"enabled": True}
                            and body["tags"] == {
                                "turnstile-publication": str(publication.id),
                                "turnstile-source": source,
                            }
                        )
                    except (ValueError, TypeError, UnicodeError):
                        raise PolicyCompilationError(
                            "Route credential source intent is invalid",
                        ) from None
                    if not valid:
                        raise PolicyCompilationError(
                            "Route credential binding source intent changed",
                        )
                result[source] = existing
                continue
            if self._cipher is None or installation.credential_vault_origin is None:
                raise PolicyCompilationError("Route credential materialization is unavailable")
            encrypted = self._repository.gateway_publication_credential(publication.id)
            if encrypted is not None and new_sources == {source}:
                value = self._cipher.decrypt(encrypted)
                if value is None:
                    raise PolicyCompilationError("Route publication credential is unavailable")
                secret = SecretStr(value)
            elif any(
                prior.auth_strategy in {
                    AuthStrategy.NAMED_VALUE_API_KEY, AuthStrategy.NAMED_VALUE_BEARER,
                } and route_credential_source(prior) == source
                for prior in previous_bindings
            ):
                assert binding.named_value_name is not None
                secret = management.route_credential_value(binding.named_value_name)
            else:
                raise PolicyCompilationError("Route credential has no approved original source")

            def persist(
                expected: Mapping[str, Any] | None, candidate: dict[str, Any],
                *, source_key: str = source,
            ) -> None:
                nonlocal preparation, stored
                if preparation.credentials.get(source_key) != expected:
                    raise PolicyCompilationError("Route credential intent changed")
                updated = preparation.model_copy(update={"credentials": {
                    **preparation.credentials, source_key: deepcopy(candidate),
                }})
                recorded = updated.model_dump(mode="json")
                heartbeat()
                if not self._repository.checkpoint_gateway_publication_preparation(
                    publication.id, worker_id, stored, recorded,
                ):
                    raise RetryablePublicationError("Route credential preparation lease changed")
                preparation, stored = updated, recorded

            with httpx.Client(timeout=10.0, follow_redirects=False) as client:
                vault = RouteCredentialVault(
                    installation.credential_vault_origin, self._cipher,
                    ManagedIdentityTokenProvider(), client, clock=self._clock,
                )
                result[source] = vault.materialize(
                    publication.id, source, secret,
                    checkpoint=preparation.credentials.get(source), persist=persist,
                )
                self._require_credential_vault(result[source], installation)
        if set(bindings) - set(result) or bindings and bindings != result:
            raise PolicyCompilationError("Route credential bindings changed after preparation")
        recorded_credentials = _CredentialBindings(bindings=result).model_dump(mode="json")
        if publication.resource_manifest.get("route_credentials") is None:
            heartbeat()
            if not self._repository.checkpoint_gateway_publication_credentials(
                publication.id, worker_id, None, recorded_credentials,
            ):
                raise RetryablePublicationError("Route credential bindings lease changed")
        return publication.model_copy(update={"resource_manifest": {
            **publication.resource_manifest, "route_credentials": recorded_credentials,
            **({"route_preparation": stored} if stored is not None else {}),
        }}), result

    def _prepare_oauth(
        self, publication: GatewayPublication, previous: GatewayPublication,
        installation: FixedProgramInstallation, management: FixedProgramManagement,
        worker_id: str, heartbeat: Callable[[], None],
    ) -> GatewayPublication:
        configurations: dict[str, OAuthClientCredentialsConfig] = {}
        for binding in publication.desired_spec.bindings:
            if binding.oauth is None:
                continue
            config = binding.oauth
            existing = configurations.get(config.provider_id)
            if existing is not None and existing != config:
                raise PolicyCompilationError("Fixed route OAuth provider has conflicting sources")
            configurations[config.provider_id] = config
        if not configurations:
            return publication
        self._preflight_dependencies(publication, installation)
        inherited = {
            binding.oauth.provider_id: binding.oauth for binding in previous.desired_spec.bindings
            if binding.oauth is not None
        }
        new_sources = set(configurations) - set(inherited)
        if any(
            inherited[key] != value for key, value in configurations.items() if key in inherited
        ):
            raise PolicyCompilationError("Fixed route OAuth source changed without a new provider")
        context = self._dependency_context(publication, installation)
        raw = publication.resource_manifest.get("route_preparation")
        if raw is not None and not isinstance(raw, dict):
            raise PolicyCompilationError("Fixed route OAuth preparation is invalid")
        preparation = (
            _PreparationCheckpoint.model_validate_json(canonical_document(raw)) if raw is not None
            else _PreparationCheckpoint(context_sha256=context)
        )
        if preparation.context_sha256 != context:
            raise PolicyCompilationError("Fixed route OAuth preparation context changed")
        stored = deepcopy(raw)

        def save(candidate: _PreparationCheckpoint) -> None:
            nonlocal preparation, stored
            recorded = candidate.model_dump(mode="json")
            heartbeat()
            if not self._repository.checkpoint_gateway_publication_preparation(
                publication.id, worker_id, stored, recorded,
            ):
                raise RetryablePublicationError("Fixed route OAuth preparation lease changed")
            preparation, stored = candidate, recorded

        for provider_id, config in configurations.items():
            encrypted = (
                self._repository.gateway_publication_credential(publication.id)
                if provider_id in new_sources else None
            )
            if encrypted is not None and (self._cipher is None or len(new_sources) != 1):
                raise PolicyCompilationError("Fixed route OAuth secret source is ambiguous")
            source = preparation.oauth.get(provider_id)
            if source is None:
                source = _OAuthPreparation(
                    configuration=config,
                    source_ciphertext=encrypted.decode("ascii") if encrypted is not None else None,
                )
                save(preparation.model_copy(update={"oauth": {
                    **preparation.oauth, provider_id: source,
                }}))
            if source.configuration != config:
                raise PolicyCompilationError("Fixed route OAuth source configuration changed")
            secret = None
            if source.source_ciphertext is not None:
                if self._cipher is None:
                    raise PolicyCompilationError("Fixed route OAuth source cipher is unavailable")
                secret = self._cipher.decrypt(source.source_ciphertext.encode("ascii"))
                if secret is None or encrypted is not None and (
                    self._cipher.decrypt(encrypted) != secret
                ):
                    raise PolicyCompilationError("Fixed route OAuth secret source changed")
            elif encrypted is not None:
                raise PolicyCompilationError("Fixed route OAuth secret source changed")

            def persist(
                intent: dict[str, Any], *, identifier: str = provider_id,
                configuration: OAuthClientCredentialsConfig = config,
            ) -> None:
                state = preparation.oauth[identifier]
                body = intent.get("body")
                if (
                    self._cipher is None or not isinstance(body, str)
                    or intent.get("body_sha256") != text_digest(body)
                    or intent.get("configuration_sha256")
                    != text_digest(configuration.model_dump_json())
                ):
                    raise PolicyCompilationError("Fixed route OAuth request intent is invalid")
                resource = intent.get("resource_id")
                if (not isinstance(resource, str)
                    or "/authorizationProviders/" + identifier not in resource):
                    raise PolicyCompilationError("Fixed route OAuth request target changed")
                key = text_digest(resource)
                saved = state.requests.get(key)
                metadata = {name: value for name, value in intent.items() if name != "body"}
                if saved is not None:
                    if (saved.model_dump(mode="json", exclude={"body_ciphertext"}) != metadata
                            or self._cipher.decrypt(saved.body_ciphertext.encode("ascii")) != body):
                        raise PolicyCompilationError("Fixed route OAuth request intent changed")
                    raise RetryablePublicationError("Fixed route OAuth requires read-only recovery")
                recorded = _OAuthWriteIntent.model_validate({
                    **metadata, "body_ciphertext": self._cipher.encrypt(body).decode("ascii"),
                })
                updated = _OAuthPreparation.model_validate({
                    **state.model_dump(mode="python"),
                    "requests": {**state.requests, key: recorded},
                })
                save(preparation.model_copy(update={"oauth": {
                    **preparation.oauth, identifier: updated,
                }}))

            management.prepare_route_oauth(OAuthCredentialResource(config, secret), persist)
        return publication.model_copy(update={"resource_manifest": {
            **publication.resource_manifest, "route_preparation": stored,
        }})

    @staticmethod
    def _require_credential_vault(secret_id: str, installation: FixedProgramInstallation) -> None:
        RouteCredential(mode="key_vault_bearer", header="Authorization", secret_id=secret_id)
        address = urlsplit(secret_id)
        if address.scheme + "://" + address.netloc not in installation.trusted_vault_origins:
            raise PolicyCompilationError("Route credential Vault is not approved for this program")

    def _credential_references(
        self, publication: GatewayPublication, previous: GatewayPublication,
        installation: FixedProgramInstallation,
    ) -> dict[str, SecretStr | None]:
        from ..services.route_publication import pool_member_bindings, route_credential_source

        bindings = self._credential_bindings(publication)
        inherited = self._credential_bindings(previous)
        raw = publication.resource_manifest.get("route_preparation")
        if raw is not None and not isinstance(raw, dict):
            raise PolicyCompilationError("Route credential preparation is invalid")
        preparation = (
            _PreparationCheckpoint.model_validate_json(canonical_document(raw))
            if raw is not None else None
        )
        references: dict[str, SecretStr | None] = {}
        sources = (
            source for binding in publication.desired_spec.bindings
            for source in pool_member_bindings(binding) or (binding,)
        )
        for binding in sources:
            if binding.auth_strategy not in {
                AuthStrategy.NAMED_VALUE_API_KEY, AuthStrategy.NAMED_VALUE_BEARER,
            }:
                continue
            source = route_credential_source(binding)
            secret_id = str(binding.key_vault_secret_id) if binding.key_vault_secret_id else (
                bindings.get(source)
            )
            if secret_id is None:
                raise PolicyCompilationError("Route credential binding is missing")
            self._require_credential_vault(secret_id, installation)
            expected = None
            if binding.key_vault_secret_id is None and inherited.get(source) != secret_id:
                if (
                    preparation is None or self._cipher is None
                    or preparation.context_sha256
                    != self._dependency_context(publication, installation)
                    or source not in preparation.credentials
                ):
                    raise PolicyCompilationError("Route credential source intent is missing")
                intent = _VaultCheckpoint.model_validate_json(
                    canonical_document(preparation.credentials[source]),
                )
                decoded = self._cipher.decrypt(intent.body_ciphertext.encode("ascii"))
                body = json.loads(decoded) if decoded else None
                if (
                    intent.publication_id != str(publication.id) or intent.source_sha256 != source
                    or intent.secret_id != secret_id or decoded is None
                    or text_digest(decoded) != intent.body_sha256 or not isinstance(body, dict)
                    or not isinstance(body.get("value"), str) or not body["value"]
                ):
                    raise PolicyCompilationError("Route credential source intent changed")
                expected = SecretStr(body["value"])
            references[secret_id] = expected
        if references and self._cipher is None:
            raise PolicyCompilationError("Route credential verification is unavailable")
        return references

    def _verify_credentials(
        self, publication: GatewayPublication, previous: GatewayPublication,
        installation: FixedProgramInstallation,
    ) -> None:
        self._verify_credential_references(
            self._credential_references(publication, previous, installation),
        )

    def _verify_credential_references(self, references: Mapping[str, SecretStr | None]) -> None:
        for secret_id, expected in references.items():
            assert self._cipher is not None
            address = urlsplit(secret_id)
            with httpx.Client(timeout=10.0, follow_redirects=False) as client:
                RouteCredentialVault(
                    address.scheme + "://" + address.netloc, self._cipher,
                    ManagedIdentityTokenProvider(), client, clock=self._clock,
                ).verify(secret_id, expected)

    @staticmethod
    def _new_connection(
        binding: GatewayModelBinding, installation: FixedProgramInstallation,
        config: ApimTargetClientConfig,
        credential_bindings: Mapping[str, str] | None = None,
    ) -> ConnectionRevision:
        from ..services.route_publication import (
            _binding_route_contract,
            _binding_route_origin,
            binding_public_count_path,
        )

        profile, paths, credential = _binding_route_contract(
            binding, credential_bindings=credential_bindings,
        )
        if (
            binding.runtime_id is None or not binding.routing_managed
            or binding.backend_pool is not None or profile not in installation.supported_profiles
            or any(deployment.native_gateway_id != installation.program.scope.gateway_id
                   for deployment in binding.serving_deployments or ())
        ):
            raise PolicyCompilationError("Fixed route connection preparation is unsupported")
        origin = _binding_route_origin(binding)
        observer = bool(config.apim_usage_observer_url) and binding.api_format is not (
            ApiFormat.OPENAI_IMAGES
        )
        credentials = {"header": {
            "x-adapter-key": ["{{" + str(config.apim_usage_observer_key_named_value) + "}}"],
        }} if observer else {}
        dependency = document_digest({
            "type": "Single", "protocol": "http",
            "url": config.apim_usage_observer_url if observer else origin,
            "tls": {"validateCertificateChain": True, "validateCertificateName": True},
            "credentials": credentials, "circuitBreaker": None,
        })
        identity = document_digest({
            "scope": installation.program.scope.model_dump(mode="json"),
            "runtime_id": str(binding.runtime_id), "origin": origin, "paths": paths,
            "credential": credential.model_dump(mode="json"), "dependency": dependency,
            "public_count_path": binding_public_count_path(binding),
        })
        return ConnectionRevision(
            scope=installation.program.scope,
            revision_id=str(uuid5(binding.runtime_id, identity)),
            backend_id="turnstile-route-" + identity[:40], origin=origin,
            path=next(iter(paths.values())), protocol_paths=paths,
            dependency_sha256=dependency, credential=credential, observer=observer,
            public_count_path=binding_public_count_path(binding),
        )

    @staticmethod
    def _new_pool_connection(
        binding: GatewayModelBinding, installation: FixedProgramInstallation,
        config: ApimTargetClientConfig, credential_bindings: Mapping[str, str],
    ) -> tuple[ConnectionRevision, tuple[BackendResource, ...]]:
        from ..services.route_publication import (
            _binding_route_contract,
            _binding_route_origin,
            binding_public_count_path,
            pool_credential_name,
            pool_header_name,
            pool_member_bindings,
        )

        pool = binding.backend_pool
        if (
            pool is None or not installation.pool_enabled or binding.runtime_id is None
            or binding.oauth is not None or binding.api_format is ApiFormat.OPENAI_IMAGES
        ):
            raise PolicyCompilationError("Fixed route native Pool capability is unavailable")
        target = (
            config.azure_subscription_id, config.apim_resource_group, config.apim_service_name,
        )
        if not all(target):
            raise PolicyCompilationError("Fixed route native Pool target is incomplete")
        resource_base = (
            f"/subscriptions/{config.azure_subscription_id}/resourceGroups/{config.apim_resource_group}"
            f"/providers/Microsoft.ApiManagement/service/{config.apim_service_name}"
        )
        breaker_contract = pool.rate_limit.circuit_breaker
        breaker = BackendCircuitBreakerResource(
            breaker_contract.failure_count, breaker_contract.interval_seconds,
            breaker_contract.trip_duration_seconds, breaker_contract.accept_retry_after,
            tuple((item.minimum, item.maximum) for item in breaker_contract.status_code_ranges),
            breaker_contract.error_reasons,
        )
        resources: list[BackendResource] = []
        members: list[RoutePoolMember] = []
        versions: dict[str, str] = {}
        public_headers: dict[str, str] = {}
        observer = bool(config.apim_usage_observer_url)
        for source, member in zip(pool_member_bindings(binding), pool.members, strict=True):
            origin = _binding_route_origin(source)
            address = urlsplit(str(source.backend_url))
            _, _, credential = _binding_route_contract(
                source, credential_bindings=credential_bindings,
            )
            headers: list[tuple[str, str]] = []
            url = str(source.backend_url).rstrip("/")
            if observer:
                if not config.apim_usage_observer_key_named_value:
                    raise PolicyCompilationError(
                        "Fixed route Pool Observer credential is unavailable",
                    )
                url = str(config.apim_usage_observer_url).rstrip("/") + address.path.rstrip("/")
                host_name = pool_header_name(installation.program.scope, urlsplit(origin).netloc)
                runtime_name = pool_header_name(installation.program.scope, member.runtime_name)
                public_headers[host_name] = urlsplit(origin).netloc
                public_headers[runtime_name] = member.runtime_name
                headers.extend([
                    ("x-adapter-key", "{{" + config.apim_usage_observer_key_named_value + "}}"),
                    ("x-turnstile-upstream-host", "{{" + host_name + "}}"),
                    ("x-hive-runtime", "{{" + runtime_name + "}}"),
                    ("x-turnstile-pool-runtime", "{{" + runtime_name + "}}"),
                ])
            if credential.secret_id:
                name = pool_credential_name(
                    source, installation.program.scope, credential.secret_id,
                )
                versions[name] = credential.secret_id
                prefix = "Bearer " if credential.header == "Authorization" else ""
                headers.append((credential.header, prefix + "{{" + name + "}}"))
            values = {
                "type": "Single", "protocol": "http", "url": url,
                "tls": {"validateCertificateChain": True, "validateCertificateName": True},
                "credentials": {"header": {name: [value] for name, value in headers}}
                if headers else {},
                "circuitBreaker": AzureApimPublisherClient._circuit_breaker_properties(breaker),
            }
            digest = document_digest(values)
            backend_id = "turnstile-route-member-" + document_digest({
                "scope": installation.program.scope.model_dump(mode="json"),
                "runtime_id": str(member.runtime_id), "dependency": digest,
            })[:40]
            resources.append(BackendResource(
                backend_id, member.runtime_name, url, tuple(headers), breaker,
            ))
            members.append(RoutePoolMember(
                runtime_id=str(member.runtime_id), backend_id=backend_id,
                dependency_sha256=digest, priority=member.priority, weight=member.weight,
            ))
        cookie = "TurnstileAffinity-" + text_digest(
            installation.program.scope.target_id + ":" + binding.model.model_key,
        )[:16] if pool.session_affinity else None
        snapshot = RouteBackendPool(
            members=tuple(members), rate_limit=pool.rate_limit,
            session_cookie_name=cookie, credential_versions=versions, header_values=public_headers,
        )
        services: dict[str, Any] = {"services": [
            {"id": resource_base + "/backends/" + member.backend_id,
             "priority": member.priority + 1, "weight": member.weight} for member in members
        ]}
        if cookie is not None:
            services["sessionAffinity"] = {"sessionId": {"source": "cookie", "name": cookie}}
        dependency = document_digest({"type": "Pool", "pool": services})
        identity = document_digest({
            "scope": installation.program.scope.model_dump(mode="json"),
            "pool": snapshot.model_dump(mode="json"), "dependency": dependency,
        })
        _, paths, credential = _binding_route_contract(
            binding, credential_bindings=credential_bindings,
        )
        origin = _binding_route_origin(binding)
        count_path = binding_public_count_path(binding)
        revision = document_digest({
            "pool": identity, "origin": origin, "paths": paths,
            "credential": credential.model_dump(mode="json"), "observer": observer,
            "public_count_path": count_path,
        })
        connection = ConnectionRevision(
            scope=installation.program.scope, revision_id=str(uuid5(binding.runtime_id, revision)),
            backend_id="turnstile-route-pool-" + identity[:40],
            origin=origin,
            path=next(iter(paths.values())), protocol_paths=paths, credential=credential,
            dependency_sha256=dependency, observer=observer, pool=snapshot,
            public_count_path=count_path,
        )
        return connection, tuple(resources)

    def _connection_preparer(
        self, publication: GatewayPublication, installation: FixedProgramInstallation,
        config: ApimTargetClientConfig, management: FixedProgramManagement,
        worker_id: str, heartbeat: Callable[[], None],
    ) -> Callable[[GatewayModelBinding], tuple[ConnectionRevision, int]]:
        context = self._dependency_context(publication, installation)
        raw = publication.resource_manifest.get("route_preparation")
        if raw is not None and not isinstance(raw, dict):
            raise PolicyCompilationError("Route connection preparation checkpoint is invalid")
        checkpoint = (
            _PreparationCheckpoint.model_validate_json(canonical_document(raw))
            if raw is not None else _PreparationCheckpoint(context_sha256=context)
        )
        if checkpoint.context_sha256 != context:
            raise PolicyCompilationError("Route connection preparation context changed")
        stored = deepcopy(raw)

        def prepare(binding: GatewayModelBinding) -> tuple[ConnectionRevision, int]:
            nonlocal checkpoint, stored
            if binding.backend_pool is not None:
                connection, backends = self._new_pool_connection(
                    binding, installation, config, self._credential_bindings(publication),
                )
            else:
                connection = self._new_connection(
                    binding, installation, config, self._credential_bindings(publication),
                )
                backends = ()
            key = connection.revision_id
            prior = checkpoint.connections.get(key)
            if prior is not None and prior.connection != connection:
                raise PolicyCompilationError("Route connection preparation changed")
            instant = prior.issued_epoch if prior is not None else self._clock()

            def validate_pool_intent(raw_intent: Mapping[str, Any]) -> dict[str, Any]:
                intent = _PoolWriteIntent.model_validate_json(canonical_document(raw_intent))
                pool = connection.pool
                if pool is None:
                    raise PolicyCompilationError("Fixed route Pool intent has no Pool")
                prefix = (
                    f"/subscriptions/{config.azure_subscription_id}"
                    f"/resourceGroups/{config.apim_resource_group}"
                    f"/providers/Microsoft.ApiManagement/service/{config.apim_service_name}"
                )
                targets = {
                    prefix + "/backends/" + member.backend_id: (
                        member.dependency_sha256, "2024-05-01",
                    ) for member in pool.members
                }
                targets[prefix + "/backends/" + connection.backend_id] = (
                    connection.dependency_sha256,
                    "2025-09-01-preview" if pool.session_cookie_name else "2024-05-01",
                )
                targets.update({prefix + "/namedValues/" + name: (
                    document_digest({"displayName": name, "secret": True,
                                     "keyVault": {"secretIdentifier": secret_id}}),
                    "2024-05-01",
                ) for name, secret_id in pool.credential_versions.items()})
                targets.update({prefix + "/namedValues/" + name: (
                    document_digest({"displayName": name, "secret": False, "value": value}),
                    "2024-05-01",
                ) for name, value in pool.header_values.items()})
                document = json.loads(intent.body)
                expected = targets.get(intent.resource_id)
                if (
                    not isinstance(document, dict) or set(document) != {"properties"}
                    or not isinstance(document["properties"], dict) or expected is None
                    or canonical_document(document) != intent.body
                    or intent.body_sha256 != text_digest(intent.body)
                    or intent.connection_sha256 != document_digest(connection)
                    or intent.api_version != expected[1]
                    or document_digest(document["properties"]) != expected[0]
                ):
                    raise PolicyCompilationError("Fixed route Pool request binding changed")
                return intent.model_dump(mode="json")

            if prior is not None and connection.pool is not None:
                requests = prior.intent.get("requests")
                if (set(prior.intent) != {"requests"} or not isinstance(requests, dict)
                        or not 0 < len(requests) <= 121):
                    raise PolicyCompilationError("Fixed route Pool request history is invalid")
                for resource_id, intent in requests.items():
                    if not isinstance(intent, dict):
                        raise PolicyCompilationError("Fixed route Pool request history is invalid")
                    if validate_pool_intent(intent)["resource_id"] != resource_id:
                        raise PolicyCompilationError("Fixed route Pool request identity changed")

            def persist(intent: dict[str, Any]) -> None:
                nonlocal checkpoint, stored
                candidate_intent = deepcopy(intent)
                if connection.pool is not None:
                    candidate_intent = validate_pool_intent(intent)
                    state = checkpoint.connections.get(key)
                    requests = dict(state.intent.get("requests", {})) if state is not None else {}
                    resource_id = intent.get("resource_id")
                    body = intent.get("body")
                    if (
                        not isinstance(resource_id, str) or not isinstance(body, str)
                        or intent.get("connection_sha256") != document_digest(connection)
                        or intent.get("body_sha256") != text_digest(body)
                        or intent.get("method") != "PUT" or intent.get("if_none_match") != "*"
                    ):
                        raise PolicyCompilationError("Fixed route Pool request intent is invalid")
                    if resource_id in requests:
                        if requests[resource_id] != intent:
                            raise PolicyCompilationError("Fixed route Pool request intent changed")
                        raise RetryablePublicationError(
                            "Fixed route Pool requires read-only recovery",
                        )
                    if len(requests) >= 121:
                        raise PolicyCompilationError("Fixed route Pool request limit exceeded")
                    requests[resource_id] = candidate_intent
                    candidate_intent = {"requests": requests}
                elif prior is not None:
                    raise PolicyCompilationError("Route connection request is recovery-only")
                candidate = checkpoint.model_copy(update={"connections": {
                    **checkpoint.connections, key: _ConnectionPreparation(
                        connection=connection, issued_epoch=instant, intent=candidate_intent,
                    ),
                }})
                heartbeat()
                recorded = candidate.model_dump(mode="json")
                if not self._repository.checkpoint_gateway_publication_preparation(
                    publication.id, worker_id, stored, recorded,
                ):
                    raise RetryablePublicationError("Route connection preparation lease changed")
                checkpoint, stored = candidate, recorded

            heartbeat()
            if connection.pool is not None:
                management.prepare_route_pool(connection, backends, persist)
                observed = connection.dependency_sha256
            else:
                observed = management.prepare_route_connection(
                    connection, persist, recovery_only=prior is not None,
                )
            if observed != connection.dependency_sha256:
                raise PolicyCompilationError("Route prepared dependency readback changed")
            return connection, instant

        return prepare

    def _rollback_source(
        self, publication: GatewayPublication, previous: GatewayPublication,
        installation: FixedProgramInstallation, baseline: RouteSnapshot,
    ) -> tuple[GatewayPublication, RouteSnapshot]:
        from ..services.route_publication import recorded_route_snapshot

        detail = publication.resource_manifest.get("route_rollback")
        if detail is None:
            return previous, baseline
        if (
            not isinstance(detail, dict)
            or set(detail) != {
                "operation_id", "target_release_id", "prior_release_id", "confirmation_sha256",
            }
            or publication.publication_kind is not PublicationKind.ROUTE_RECONCILE
            or detail["prior_release_id"] != str(previous.id)
            or publication.base_release_id != previous.id
        ):
            raise PolicyCompilationError("Fixed route rollback source binding is invalid")
        try:
            operation_id = UUID(str(detail["operation_id"]))
            target_id = UUID(str(detail["target_release_id"]))
        except ValueError:
            raise PolicyCompilationError("Fixed route rollback source binding is invalid") from None
        operation = self._repository.get_gateway_release_operation(operation_id)
        target_row = self._repository.get_gateway_publication(target_id)
        if (
            operation is None or target_row is None or target_id == previous.id
            or operation["id"] != operation_id or operation["operation_kind"] != "rollback"
            or str(operation["gateway_profile_id"]) != str(publication.gateway_profile_id)
            or str(operation["target_release_id"]) != str(target_id)
            or str(operation["prior_release_id"]) != str(previous.id)
            or operation["confirmation_sha256"] != detail["confirmation_sha256"]
            or operation["checkpoint"].get("route_rollback_publication_id") != str(publication.id)
        ):
            raise PolicyCompilationError("Fixed route rollback operation binding changed")
        target = GatewayPublication.model_validate(target_row)
        spec = {**target.desired_spec.model_dump(mode="json"), "removed_models": []}
        if (
            target.id != target_id or target.gateway_profile_id != publication.gateway_profile_id
            or target.resource_manifest.get("fixed_route_program")
            != installation.model_dump(mode="json")
            or publication.desired_spec.model_dump(mode="json") != spec
            or publication.desired_spec_sha256 != document_digest({
                "route_rollback": detail, "desired_spec": spec,
            })
        ):
            raise PolicyCompilationError("Fixed route rollback specification binding changed")
        snapshot, _ = recorded_route_snapshot(target)
        return target, snapshot

    def prepare(
        self, publication: GatewayPublication, worker_id: str, heartbeat: Callable[[], None],
    ) -> RoutePublicationTask:
        from ..services.route_publication import build_route_publication_task

        if publication.base_release_id is None:
            raise PolicyCompilationError(
                "Fixed route preparation requires an installed base release",
            )
        row = self._repository.get_gateway_publication(publication.base_release_id)
        if row is None:
            raise PolicyCompilationError("Fixed route base publication is unavailable")
        previous = GatewayPublication.model_validate(row)
        if previous.id != publication.base_release_id:
            raise PolicyCompilationError("Fixed route base publication changed")
        raw_migration = publication.resource_manifest.get("fixed_route_migration")
        if raw_migration is not None and not isinstance(raw_migration, dict):
            raise PolicyCompilationError("Fixed route migration descriptor is invalid")
        migration = FixedProgramMigration.model_validate_json(canonical_document(raw_migration)) \
            if raw_migration is not None else None
        if migration is not None:
            migration.require_candidate(publication, previous)
            installation, config = self.installed(
                publication.gateway_profile_id, publication.base_release_id, migration=migration,
            )
        else:
            installation, config = self.installed(
                publication.gateway_profile_id, publication.base_release_id,
            )
        manifest = previous.resource_manifest
        raw_task = manifest.get("route_configuration")
        snapshot: RouteSnapshot | None = None
        previous_head: ActiveRouteHead | None = None
        if migration is not None:
            dependency_source = previous.model_copy(
                update={"desired_spec": publication.desired_spec}
            )
            dependency_snapshot = None
        elif isinstance(raw_task, dict):
            base_task = RoutePublicationTask.model_validate_json(canonical_document(raw_task))
            raw_activation = manifest.get("route_activation")
            if not isinstance(raw_activation, dict) or raw_activation.get("outcome") != "confirmed":
                raise PolicyCompilationError("Fixed route base activation is not confirmed")
            previous_head = RouteActivationIntent.from_record(raw_activation["intent"]).head
            snapshot = base_task.plan.snapshot
        else:
            raw_snapshot = manifest.get("fixed_route_snapshot")
            raw_head = manifest.get("fixed_route_head")
            if not isinstance(raw_snapshot, dict) or not isinstance(raw_head, dict):
                raise PolicyCompilationError("Fixed route installation snapshot is unavailable")
            snapshot = RouteSnapshot.model_validate_json(canonical_document(raw_snapshot))
            previous_head = ActiveRouteHead.model_validate_json(canonical_document(raw_head))
        if migration is None:
            if snapshot is None or previous_head is None:
                raise PolicyCompilationError("Fixed route installation snapshot is unavailable")
            previous_head.approval.require_same_configuration(snapshot.approval)
            snapshot = snapshot.model_copy(update={"approval": previous_head.approval})
            snapshot.require_valid(previous_head.activated_epoch)
            dependency_source, dependency_snapshot = self._rollback_source(
                publication, previous, installation, snapshot,
            )
        self._preflight_dependencies(publication, installation)
        heartbeat()
        open_options = (
            {"expected_current_revision": migration.previous_revision} if migration else {}
        )
        with self._open(installation, config, **open_options) as (port, management):
            current = port.projection.read_active()
            if (current[0] if current is not None else None) != previous_head:
                raise PolicyCompilationError("Fixed route base head changed in Storage")
            if migration is not None and port.projection.read_writer() is not None:
                raise PolicyCompilationError("Fixed route migration partition already has a writer")
            proof = port._verifier.verify()
            publication, credentials = self._prepare_credentials(
                publication, dependency_source, installation, management, worker_id, heartbeat,
            )
            publication = self._prepare_oauth(
                publication, dependency_source, installation, management, worker_id, heartbeat,
            )
            connections = self.approved_connections(
                publication, installation, management, baseline=dependency_snapshot,
                initial_migration=migration is not None,
                prepare_connection=(None if dependency_source.id != previous.id
                                    else self._connection_preparer(
                    publication, installation, config, management, worker_id, heartbeat,
                )),
            )
            dependencies = {
                "version": 1,
                "context_sha256": self._dependency_context(publication, installation),
                "connections": {
                    alias: approval.model_dump(mode="json")
                    for alias, approval in connections.items()
                },
            }
            previous_dependencies = publication.resource_manifest.get("route_dependencies")
            if previous_dependencies is None:
                heartbeat()
                if not self._repository.checkpoint_gateway_publication_dependencies(
                    publication.id, worker_id, None, dependencies,
                ):
                    raise PolicyCompilationError("Route dependency preparation lease changed")
            elif previous_dependencies != dependencies:
                raise PolicyCompilationError(
                    "Route dependency preparation changed after checkpoint",
                )
            budgets = self._budget_contracts(publication, previous)
            heartbeat()
            return build_route_publication_task(
                publication, installation.program, proof, previous_head,
                snapshot.routes if snapshot else (),
                budgets, connections, installation.storage_endpoint, installation.storage_table,
                installation.target_identity_sha256, self._clock(),
                previous_members=snapshot.members if snapshot else (),
                credential_bindings=credentials,
            )

    @contextmanager
    def resolve(self, task: RoutePublicationTask) -> Iterator[FixedRoutePublisherPort]:
        if task.base_publication_id is None:
            raise PolicyCompilationError("Fixed route task requires an installed base release")
        row = self._repository.get_gateway_publication(UUID(task.publication_id))
        if row is None:
            raise PolicyCompilationError("Fixed route task publication is unavailable")
        raw = row.get("resource_manifest", {}).get("fixed_route_migration")
        options: dict[str, Any] = {}
        open_options: dict[str, str] = {}
        if raw is not None:
            migration = FixedProgramMigration.model_validate_json(canonical_document(raw))
            previous_row = self._repository.get_gateway_publication(UUID(task.base_publication_id))
            if previous_row is None:
                raise PolicyCompilationError("Fixed route migration base is unavailable")
            migration.require_candidate(
                GatewayPublication.model_validate(row),
                GatewayPublication.model_validate(previous_row),
            )
            options["migration"] = migration
            open_options["expected_current_revision"] = migration.previous_revision
        installation, config = self.installed(
            UUID(task.plan.program.scope.target_id), UUID(task.base_publication_id), **options,
        )
        if task.plan.program != installation.program:
            raise PolicyCompilationError("Fixed route task program changed")
        with self._open(installation, config, **open_options) as (port, _):
            if raw is not None and row.get("resource_manifest", {}).get(
                "route_program_promotion",
            ) is not None:
                promotion = row["resource_manifest"]["route_program_promotion"]
                context = document_digest({"migration": raw, "task": task.context_sha256,
                                           "publication_id": task.publication_id})
                if (promotion.get("context_sha256") != context
                        or promotion.get("revision") != task.plan.program.api_revision
                        or promotion.get("previous_revision") != migration.previous_revision
                        or promotion.get("outcome") not in {"started", "confirmed"}):
                    raise PolicyCompilationError("Fixed program recovery promotion intent changed")
                native = port._verifier._management.current_revision()
                if native not in {migration.previous_revision, task.plan.program.api_revision}:
                    raise PolicyCompilationError("Fixed program recovery current revision changed")
                port._verifier._expected_current_revision = native
            yield port

    @contextmanager
    def _open(
        self, installation: FixedProgramInstallation, config: ApimTargetClientConfig,
        *, expected_current_revision: str | None = None,
    ) -> Iterator[tuple[FixedRoutePublisherPort, AzureApimPublisherClient]]:
        if config.apim_probe_subscription_key is None:
            raise PolicyCompilationError("Fixed route Publisher credential is unavailable")
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            management = AzureApimPublisherClient(config, client=client)
            projection = TableRouteProjection(
                installation.storage_endpoint, installation.storage_table,
                installation.program.scope, client=client,
            )
            verifier = FixedProgramVerifier(
                installation, management, config.apim_probe_subscription_key, client,
                clock=self._clock,
                expected_current_revision=expected_current_revision,
            )
            yield FixedRoutePublisherPort(
                projection, verifier, config.apim_probe_subscription_key, client,
                active_fence=partial(self._active_fence, config.gateway_profile_id),
                verify_connections=partial(self._verify_connections, installation, management),
                prepare_availability=self._prepare_availability,
                clock=self._clock,
            ), management

    def _prepare_availability(self, task: RoutePublicationTask, route: RouteContent) -> bool:
        repository = cast("ModelAvailabilityRepository", self._repository)
        model_id = UUID(route.model_id)
        repository.stage_model_availability(model_id, UUID(task.publication_id))
        projected = self._availability_projector(model_id)
        current = repository.get_model_availability_state(model_id)
        if (
            current is None or current != projected or current.model_id != model_id
            or current.lifecycle == "deleted"
        ):
            raise PolicyCompilationError("Route publication availability changed")
        return current.enabled

    def _verify_connections(
        self, installation: FixedProgramInstallation, management: FixedProgramManagement,
        task: RoutePublicationTask,
    ) -> None:
        from ..services.route_publication import require_route_specification

        row = self._repository.get_gateway_publication(UUID(task.publication_id))
        if row is None:
            raise PolicyCompilationError("Fixed route publication is unavailable")
        publication = GatewayPublication.model_validate(row)
        task.require_publication(
            str(publication.id), str(publication.base_release_id) if publication.base_release_id
            else None, publication.desired_spec_sha256, str(publication.gateway_profile_id),
        )
        require_route_specification(publication, task)
        if task.credential_bindings != self._credential_bindings(publication):
            raise PolicyCompilationError("Route credential bindings changed after preparation")
        previous_row = (
            self._repository.get_gateway_publication(publication.base_release_id)
            if publication.base_release_id is not None else None
        )
        if previous_row is None:
            raise PolicyCompilationError("Fixed route budget baseline is unavailable")
        previous = GatewayPublication.model_validate(previous_row)
        if previous.id != publication.base_release_id:
            raise PolicyCompilationError("Fixed route budget baseline identity changed")
        self._preflight_dependencies(publication, installation)
        budgets = self._budget_contracts(publication, previous)
        if (
            str(budgets.epoch) != task.plan.snapshot.approval.budget_epoch
            or budgets.model_contracts != {
                route.alias: route.budget for route in task.plan.snapshot.routes
            }
        ):
            raise PolicyCompilationError("Fixed route budget contract changed after preparation")
        baseline = (
            RouteSnapshot(
                approval=task.previous_head.approval, routes=task.previous_routes,
                members=task.previous_members,
            ) if task.previous_head is not None else None
        )
        dependency_source = previous
        migration = publication.resource_manifest.get("fixed_route_migration")
        if migration is not None:
            if not isinstance(migration, dict):
                raise PolicyCompilationError("Fixed route migration descriptor is invalid")
            descriptor = FixedProgramMigration.model_validate_json(canonical_document(migration))
            descriptor.require_candidate(publication, previous)
            if baseline is not None or descriptor.installation != installation:
                raise PolicyCompilationError("Fixed route migration verification baseline changed")
            dependency_source = previous.model_copy(
                update={"desired_spec": publication.desired_spec},
            )
        if baseline is not None:
            dependency_source, baseline = self._rollback_source(
                publication, previous, installation, baseline,
            )
        self._verify_credentials(publication, dependency_source, installation)
        approved = self.approved_connections(
            publication, installation, management, baseline=baseline,
            initial_migration=migration is not None,
        )
        if any(approved.get(member.alias) != member.connection_approval
               for member in task.plan.snapshot.members):
            raise PolicyCompilationError("Fixed route independent connection approval changed")

    def approved_connections(
        self, publication: GatewayPublication, installation: FixedProgramInstallation,
        management: FixedProgramManagement,
        *, baseline: RouteSnapshot | None = None,
        initial_migration: bool = False,
        prepare_connection: Callable[
            [GatewayModelBinding], tuple[ConnectionRevision, int]
        ] | None = None,
        verify_readback: bool = True,
    ) -> dict[str, ConnectionApproval]:
        from ..services.route_publication import (
            _binding_route_contract,
            _binding_route_origin,
            binding_public_count_path,
        )

        runtimes = self._repository.registry()["runtimes"]
        initial_migration_source: dict[str, Any] | None = None
        if initial_migration:
            raw = publication.resource_manifest.get("fixed_route_migration")
            previous_row = self._repository.get_gateway_publication(publication.base_release_id) \
                if publication.base_release_id is not None else None
            if not isinstance(raw, dict) or previous_row is None or baseline is not None:
                raise PolicyCompilationError("Initial route approval requires a verified migration")
            migration = FixedProgramMigration.model_validate_json(canonical_document(raw))
            migration.require_candidate(
                publication, GatewayPublication.model_validate(previous_row)
            )
            if migration.installation != installation:
                raise PolicyCompilationError("Initial route approval program changed")
            initial_migration_source = migration.model_dump(mode="json")
        approved: dict[str, ConnectionApproval] = {}
        checked: set[str] = set()
        recorded: dict[str, ConnectionApproval] = {}
        checkpoint = publication.resource_manifest.get("route_dependencies")
        if checkpoint is not None:
            aliases = {binding.model.model_key for binding in publication.desired_spec.bindings}
            if (
                not isinstance(checkpoint, dict)
                or set(checkpoint) != {"version", "context_sha256", "connections"}
                or type(checkpoint["version"]) is not int or checkpoint["version"] != 1
                or checkpoint["context_sha256"]
                != self._dependency_context(publication, installation)
                or not isinstance(checkpoint["connections"], dict)
                or set(checkpoint["connections"]) != aliases
            ):
                raise PolicyCompilationError("Route dependency checkpoint context changed")
            recorded = {
                alias: ConnectionApproval.model_validate_json(canonical_document(value))
                for alias, value in checkpoint["connections"].items()
            }
        issued_at = self._clock()
        pool_config: ApimTargetClientConfig | None = None
        for binding in publication.desired_spec.bindings:
            runtime = next((row for row in runtimes if row["id"] == binding.runtime_id), None)
            if (
                runtime is None or runtime.get("enabled") is not True
                or str(runtime.get("gateway_profile_id")) != str(publication.gateway_profile_id)
            ):
                raise PolicyCompilationError("Route requires an independent connection approval")
            _, paths, credential = _binding_route_contract(
                binding, credential_bindings=self._credential_bindings(publication),
            )
            expected_pool = None
            if binding.backend_pool is not None:
                if pool_config is None:
                    pool_config = self._configurations.resolve(
                        publication.gateway_profile_id, include_probe_credentials=False,
                    )
                    if (
                        pool_config.gateway_profile_id != publication.gateway_profile_id
                        or pool_config.apim_api_id != installation.program.scope.api_id
                        or pool_config.route_target_identity_sha256
                        != installation.target_identity_sha256
                    ):
                        raise PolicyCompilationError("Fixed route Pool target binding changed")
                expected_pool, _ = self._new_pool_connection(
                    binding, installation, pool_config, self._credential_bindings(publication),
                )
            runtime_config = runtime.get("config") or {}
            records = runtime_config.get("storage_route_approvals")
            renew = records is None and (baseline is not None or initial_migration)
            if renew:
                if (
                    runtime_config.get("control_plane_managed") is not True
                    or not self._runtime_destination_matches(publication, binding, runtime_config)
                    or runtime_config.get("auth_strategy") != binding.auth_strategy.value
                    or runtime_config.get("key_vault_secret_id")
                    != (str(binding.key_vault_secret_id) if binding.key_vault_secret_id else None)
                    or runtime_config.get("managed_identity_resource")
                    != binding.managed_identity_resource
                ):
                    raise PolicyCompilationError(
                        "Route requires an independent connection approval",
                    )
                records = list({
                    member.connection_approval.connection.revision_id:
                    member.connection_approval.model_dump(mode="json")
                    for member in (baseline.members if baseline is not None else ())
                }.values())
                if binding.model.model_key in recorded:
                    recorded_approval = recorded[binding.model.model_key]
                    records = [record for record in records if (
                        record["connection"]["revision_id"]
                        != recorded_approval.connection.revision_id
                    )] + [recorded_approval.model_dump(mode="json")]
            if not isinstance(records, list) or len(records) > 128:
                raise PolicyCompilationError("Route requires an independent connection approval")
            if not records and not (renew and prepare_connection is not None):
                raise PolicyCompilationError("Route requires an independent connection approval")
            matches: list[ConnectionApproval] = []
            for record in records:
                if not isinstance(record, dict):
                    raise PolicyCompilationError("Independent connection approval is invalid")
                approval = ConnectionApproval.model_validate_json(canonical_document(record))
                connection = approval.connection
                if (
                    connection.scope == installation.program.scope
                    and (connection == expected_pool if expected_pool is not None
                         else connection.pool is None)
                    and connection.origin == _binding_route_origin(binding)
                    and connection.path == next(iter(paths.values()))
                    and connection.public_count_path == binding_public_count_path(binding)
                    and connection.credential == credential
                    and all(connection.protocol_paths.get(name, connection.path) == path
                            for name, path in paths.items())
                    and approval.state == "approved"
                    and (renew or approval.issued_epoch <= self._clock() < approval.expires_epoch)
                ):
                    matches.append(approval)
            prepared_at: int | None = None
            if not matches and renew and prepare_connection is not None:
                prepared, prepared_at = prepare_connection(binding)
                matches = [ConnectionApproval(
                    approval_id=str(uuid5(
                        publication.id, "connection:" + canonical_document(prepared),
                    )),
                    connection=prepared, state="approved",
                    evidence_sha256=document_digest(prepared),
                    issued_epoch=prepared_at, expires_epoch=prepared_at + 86400,
                )]
            if len(matches) != 1:
                raise PolicyCompilationError(
                    "Route requires one current independent connection approval",
                )
            selected = matches[0]
            key = canonical_document(selected.connection)
            if verify_readback and key not in checked:
                if management.verify_route_connection(selected.connection) != (
                    selected.connection.dependency_sha256
                ):
                    raise PolicyCompilationError("Approved route dependency readback changed")
                checked.add(key)
            if renew:
                approval_source = baseline if baseline is not None else initial_migration_source
                if approval_source is None:
                    raise PolicyCompilationError("Route renewal approval source is unavailable")
                baseline_sha256 = document_digest(approval_source)
                saved = recorded.get(binding.model.model_key)
                instant = (saved.issued_epoch if saved is not None else prepared_at
                           if prepared_at is not None else issued_at)
                selected = ConnectionApproval(
                    approval_id=str(uuid5(publication.id, "connection:" + key)),
                    connection=selected.connection, state="approved",
                    evidence_sha256=document_digest({
                        "baseline": baseline_sha256,
                        "runtime_id": str(runtime["id"]),
                        "runtime_config": runtime_config,
                        "connection": selected.connection.model_dump(mode="json"),
                        "observed_dependency": selected.connection.dependency_sha256,
                    }),
                    issued_epoch=instant, expires_epoch=instant + 86400,
                )
            selected.require_current(selected.connection, self._clock())
            if recorded and recorded[binding.model.model_key] != selected:
                raise PolicyCompilationError("Route dependency approval changed after checkpoint")
            approved[binding.model.model_key] = selected
        return approved


class FixedProgramInstallation(RouteModel):
    version: int = Field(default=1, ge=1, le=1, strict=True)
    program: ProgramIdentity
    target_identity_sha256: Digest
    storage_endpoint: str
    storage_table: str
    gateway_endpoint: str
    publisher_subscription_id: Identifier
    parent_policy_sha256: Digest
    operation_policies_sha256: dict[Identifier, Digest] = Field(min_length=1, max_length=30)
    operation_contracts: dict[Identifier, tuple[str, str]] = Field(min_length=1, max_length=30)
    retired_operations: dict[Identifier, tuple[Literal["POST"], str]] = Field(
        default_factory=dict, max_length=16, exclude_if=lambda value: not value,
    )
    supported_profiles: tuple[RouteProfile, ...] = Field(min_length=1)
    credential_vault_origin: str | None = None
    trusted_vault_origins: tuple[str, ...] = Field(default=(), max_length=8)
    image_limits: ImageGenerationLimits | None = None
    oauth_enabled: bool = Field(default=False, exclude_if=lambda value: value is False)
    pool_enabled: bool = Field(default=False, exclude_if=lambda value: value is False)
    supported_adapters: tuple[RouteRequestAdapter, ...] = Field(
        default=(), max_length=1, exclude_if=lambda value: not value,
    )

    @model_validator(mode="after")
    def require_bound_installation(self) -> FixedProgramInstallation:
        require_route_storage(self.storage_endpoint, self.storage_table)
        if ("openai-images" in self.supported_profiles) != (self.image_limits is not None):
            raise ValueError("ROUTE_PROGRAM_IMAGE_CAPACITY_REQUIRED")
        if self.oauth_enabled and self.program.scope.gateway_id != "managed":
            raise ValueError("ROUTE_OAUTH_MANAGED_GATEWAY_REQUIRED")
        endpoint = urlsplit(self.gateway_endpoint)
        if (
            endpoint.scheme != "https" or not endpoint.hostname
            or endpoint.username or endpoint.password or endpoint.query or endpoint.fragment
            or endpoint.port not in {None, 443} or self.gateway_endpoint.endswith("/")
            or ";" in endpoint.path or "%" in endpoint.path
            or set(self.operation_contracts) != set(self.operation_policies_sha256)
            or len(set(self.supported_profiles)) != len(self.supported_profiles)
                 or len(set(self.trusted_vault_origins)) != len(self.trusted_vault_origins)
                 or any(not re.fullmatch(r"https://[a-z0-9-]{3,24}\.vault\.azure\.net", value)
                     for value in self.trusted_vault_origins)
                 or self.credential_vault_origin is not None
                 and self.credential_vault_origin not in self.trusted_vault_origins
        ):
            raise ValueError("ROUTE_PROGRAM_INSTALLATION_INVALID")
        return self


class FixedProgramMigration(RouteModel):
    version: Literal[1] = 1
    request_id: UUID
    previous_publication_id: UUID
    previous_revision: Identifier
    previous_spec_sha256: Digest
    previous_policy_sha256: Digest
    installation: FixedProgramInstallation
    known_unavailable_bindings: dict[str, Digest] = Field(
        default_factory=dict, max_length=10000, exclude_if=lambda value: not value,
    )

    def require_previous(self, previous: GatewayPublication) -> None:
        bindings = {binding.model.model_key: document_digest(binding)
                    for binding in previous.desired_spec.bindings}
        if any(bindings.get(alias) != digest
               for alias, digest in self.known_unavailable_bindings.items()):
            raise PolicyCompilationError("Known unavailable upstream binding changed")
        if (
            previous.id != self.previous_publication_id
            or previous.apim_revision != self.previous_revision
            or previous.desired_spec_sha256 != self.previous_spec_sha256
            or previous.policy_sha256 != self.previous_policy_sha256
            or previous.status.value != "active"
            or str(previous.gateway_profile_id) != self.installation.program.scope.target_id
            or self.previous_revision == self.installation.program.api_revision
            or self.installation.program.scope.gateway_id != "managed"
            or not previous.desired_spec.bindings
            or any(name in previous.resource_manifest for name in (
                "fixed_route_program", "route_configuration", "route_activation",
            ))
            or len(previous.desired_spec.gateway_deployments) != 1
            or previous.desired_spec.gateway_deployments[0].native_gateway_id != "managed"
        ):
            raise PolicyCompilationError("Fixed route migration previous publication changed")

    def require_candidate(
        self, candidate: GatewayPublication, previous: GatewayPublication,
    ) -> None:
        self.require_previous(previous)
        if (
            candidate.id != self.request_id
            or candidate.gateway_profile_id != previous.gateway_profile_id
            or candidate.base_release_id != previous.id
            or candidate.publication_kind is not PublicationKind.ROUTE_RECONCILE
            or not program_migration_spec_matches(previous.desired_spec, candidate.desired_spec)
            or candidate.resource_manifest.get("fixed_route_migration")
            != self.model_dump(mode="json")
        ):
            raise PolicyCompilationError("Fixed route migration candidate changes existing routes")


def promote_program_once(
    management: Any, previous_revision: str, revision: str, release_name: str,
    context_sha256: str, recorded: Mapping[str, Any] | None,
    persist: Callable[[Mapping[str, Any] | None, Mapping[str, Any]], None],
    verify: Callable[[str], None],
) -> None:
    expected = {
        "version": 1, "previous_revision": previous_revision, "revision": revision,
        "release_name": release_name, "context_sha256": context_sha256,
    }
    current = management.current_revision()
    if recorded is None:
        if current != previous_revision:
            raise PolicyCompilationError("Fixed program promotion base changed before intent")
        verify(previous_revision)
        recorded = {**expected, "outcome": "started"}
        persist(None, recorded)
        management.promote_fixed_revision(revision, release_name, previous_revision)
        current = management.current_revision()
    elif (
        dict(recorded) not in ({**expected, "outcome": "started"},
                              {**expected, "outcome": "confirmed"})
    ):
        raise PolicyCompilationError("Fixed program promotion intent changed")
    if current != revision:
        raise RetryablePublicationError("Fixed program promotion outcome unknown; read back only")
    verify(revision)
    if recorded["outcome"] != "confirmed":
        persist(recorded, {**expected, "outcome": "confirmed"})


class FixedProgramManagement(Protocol):
    def current_revision(self) -> str | None: ...

    def revision_api_policy(self, revision: str) -> str: ...

    def route_program_operations(self, revision: str) -> Mapping[str, tuple[str, str, str]]: ...

    def verify_route_connection(self, connection: ConnectionRevision) -> str: ...

    def verify_route_pool_slice(
        self, connection: ConnectionRevision, cursor: int, *, maximum: int = 4,
    ) -> int: ...

    def route_credential_value(self, named_value_id: str) -> SecretStr: ...

    def prepare_route_oauth(
        self, credential: OAuthCredentialResource, checkpoint: Callable[[dict[str, Any]], None],
    ) -> None: ...

    def prepare_route_pool(
        self, connection: ConnectionRevision, backends: tuple[BackendResource, ...],
        checkpoint: Callable[[dict[str, Any]], None],
    ) -> None: ...

    def prepare_route_connection(
        self, connection: ConnectionRevision, checkpoint: Callable[[dict[str, Any]], None],
        *, recovery_only: bool = False,
    ) -> str: ...


class FixedProgramVerifier:
    def __init__(
        self, installation: FixedProgramInstallation, management: FixedProgramManagement,
        subscription_key: SecretStr, client: httpx.Client,
        *, clock: Callable[[], int] = lambda: int(time()),
        expected_current_revision: str | None = None,
    ) -> None:
        self.installation = FixedProgramInstallation.model_validate(installation)
        if expected_current_revision is not None and not re.fullmatch(
            r"[a-zA-Z0-9_-]{1,80}", expected_current_revision,
        ):
            raise PolicyCompilationError("Fixed route expected current revision is invalid")
        self._expected_current_revision = (
            expected_current_revision or installation.program.api_revision
        )
        self._management = management
        self._subscription_key = subscription_key
        self._client = client
        self._clock = clock

    def verify(self) -> ProgramCapabilityProof:
        from ..integrations.apim_storage_routes import (
            compact_fixed_policy,
            fixed_operation_contracts,
            fixed_policy_digest,
            fixed_program_digest,
            retired_operation,
        )

        installed = self.installation
        program = installed.program
        started = self._clock()
        models = installed.operation_contracts.get("models")
        messages = installed.operation_contracts.get("anthropic-messages")
        if models is None or models[0] != "GET" or messages is None or messages[0] != "POST":
            raise PolicyCompilationError("Fixed route public protocol contract is missing")
        contracts = fixed_operation_contracts(models[1], messages[1], installed.retired_operations)
        if installed.operation_contracts != contracts:
            raise PolicyCompilationError("Fixed route program installation is incomplete")
        if self._management.current_revision() != self._expected_current_revision:
            raise PolicyCompilationError("Fixed route program revision changed")
        parent = self._management.revision_api_policy(program.api_revision)
        if fixed_policy_digest(parent) != installed.parent_policy_sha256:
            raise PolicyCompilationError("Fixed route program parent changed")
        for capability, enabled in {
            "OAuth": installed.oauth_enabled, "Pool": installed.pool_enabled,
        }.items():
            flags = parse_policy(parent).findall(
                ".//set-variable[@name='route" + capability + "Enabled']",
            )
            expected = "@(true)" if enabled else "@(false)"
            if enabled and not flags or flags and (
                len(flags) != 1 or flags[0].get("value") != expected
            ):
                raise PolicyCompilationError(
                    "Fixed route " + capability + " program capability changed",
                )
        adapters = parse_policy(parent).findall(".//set-variable[@name='routeRequestAdapters']")
        expected_adapters = json.dumps(installed.supported_adapters, separators=(",", ":"))
        if installed.supported_adapters and not adapters or adapters and (
            len(adapters) != 1 or adapters[0].get("value") != expected_adapters
        ):
            raise PolicyCompilationError("Fixed route request adapter capability changed")
        operations = self._management.route_program_operations(program.api_revision)
        if set(operations) != set(installed.operation_contracts):
            raise PolicyCompilationError("Fixed route program operation set changed")
        for name, (method, path, policy) in operations.items():
            if (
                (method, path) != installed.operation_contracts[name]
                or fixed_policy_digest(policy) != installed.operation_policies_sha256[name]
                or name in installed.retired_operations
                and fixed_policy_digest(policy) != fixed_policy_digest(
                    compact_fixed_policy(retired_operation()),
                )
            ):
                raise PolicyCompilationError("Fixed route program operation changed")
        digest = fixed_program_digest(
            parent, {name: operation[2] for name, operation in operations.items()},
            tuple((name, *contract) for name, contract in contracts.items()),
        )
        if digest != program.program_sha256:
            raise PolicyCompilationError("Fixed route program complete digest changed")
        self._probe(configuration=None)
        checked_at = self._clock()
        if type(checked_at) is not int or not started <= checked_at < started + 30:
            raise PolicyCompilationError(
                "Fixed route program verification exceeded its time window",
            )
        return ProgramCapabilityProof(
            proof_id=str(uuid4()), identity=program,
            supported_profiles=installed.supported_profiles,
            issued_epoch=checked_at, expires_epoch=checked_at + 120,
        )

    def confirm(self, head: ActiveRouteHead) -> None:
        if (
            head.approval.scope != self.installation.program.scope
            or head.approval.required_program_sha256 != self.installation.program.program_sha256
        ):
            raise PolicyCompilationError("Fixed route configuration belongs to another program")
        self._probe(configuration=head)

    def _probe(self, *, configuration: ActiveRouteHead | None) -> None:
        installed = self.installation
        program = installed.program
        nonce = uuid4().hex
        endpoint = installed.gateway_endpoint + ";rev=" + quote(program.api_revision, safe="")
        endpoint += (
            "/_turnstile/configuration" if configuration is not None else "/_turnstile/program"
        )
        response = self._client.request(
            "HEAD", endpoint, headers={
                "Ocp-Apim-Subscription-Key": self._subscription_key.get_secret_value(),
                "x-turnstile-route-probe": nonce, "Cache-Control": "no-cache",
            }, timeout=10.0, follow_redirects=False,
        )
        expected = {
            "abi": "2", "nonce": nonce, "target": program.scope.target_id,
            "api": program.scope.api_id, "revision": program.api_revision,
            "gateway": program.scope.gateway_id, "instance": program.instance_id,
            "program": program.program_sha256, "trust": program.trust_binding_sha256,
        }
        if configuration is not None:
            expected.update(
                version=configuration.approval.route_version,
                generation=str(configuration.approval.generation),
                epoch=configuration.approval.budget_epoch,
            )
        if response.status_code != 204 or response.content or any(
            response.headers.get("x-turnstile-route-" + name) != value
            for name, value in expected.items()
        ):
            raise PolicyCompilationError("Fixed route authenticated probe identity changed")


class FixedRoutePublisherPort:
    def __init__(
        self, projection: TableRouteProjection, verifier: FixedProgramVerifier,
        subscription_key: SecretStr, client: httpx.Client,
        *, active_fence: Callable[[], Mapping[str, Any]],
        verify_connections: Callable[[RoutePublicationTask], None],
        prepare_availability: Callable[[RoutePublicationTask, RouteContent], bool],
        clock: Callable[[], int] = lambda: int(time()),
    ) -> None:
        self.projection = projection
        self._verifier = verifier
        self._subscription_key = subscription_key
        self._client = client
        self._active_fence = active_fence
        self._verify_connections = verify_connections
        self._prepare_availability = prepare_availability
        self._clock = clock

    @property
    def program_record(self) -> dict[str, Any]:
        return self._verifier.installation.model_dump(mode="json")

    def check(self, task: RoutePublicationTask) -> ProgramCapabilityProof:
        installed = self._verifier.installation
        if (
            task.plan.program != installed.program
            or task.target_identity_sha256 != installed.target_identity_sha256
            or task.storage_endpoint != installed.storage_endpoint
            or task.storage_table != installed.storage_table
        ):
            raise PolicyCompilationError("Route publication target or installed program changed")
        if any(route.connection.pool is not None for route in task.plan.snapshot.routes) and (
            installed.pool_enabled is not True
        ):
            raise PolicyCompilationError("Route publication Pool capability is unavailable")
        fence = self._active_fence()
        if (
            type(fence.get("protocol_version")) is not int or fence["protocol_version"] != 2
            or fence.get("mode") != "active"
            or fence.get("gateway_profile_id") != task.plan.program.scope.target_id
            or fence.get("epoch") != task.plan.snapshot.approval.budget_epoch
        ):
            raise PolicyCompilationError("Route publication budget fence changed")
        task.plan.snapshot.require_valid(self._clock())
        self._verify_connections(task)
        observed = self.projection.read_program_proof(installed.program)
        if observed is None or observed[0].expires_epoch <= self._clock() + 30:
            proof = self._verifier.verify()
            self.projection.publish_program_proof(
                proof, installed.program, observed[1] if observed is not None else None,
                self._clock(),
            )
        else:
            proof = observed[0]
        if (proof.identity != installed.program
                or not proof.issued_epoch <= self._clock() < proof.expires_epoch):
            raise PolicyCompilationError("Route program proof is unavailable")
        return proof

    def confirm(self, task: RoutePublicationTask, head: ActiveRouteHead) -> None:
        head.approval.require_same_configuration(task.plan.snapshot.approval)
        proof = self.check(task)
        head.require_ready(task.plan.program, proof, task.plan.snapshot.approval.budget_epoch,
                           self._clock())
        self._verifier.confirm(head)

    def read_catalog(self) -> list[dict[str, Any]]:
        installed = self._verifier.installation
        contract = installed.operation_contracts.get("models")
        if contract not in {("GET", "/models"), ("GET", "/v1/models")}:
            raise PolicyCompilationError("Fixed route catalog contract is unsupported")
        endpoint = (installed.gateway_endpoint + ";rev="
                    + quote(installed.program.api_revision, safe="") + contract[1])
        with self._client.stream("GET", endpoint, headers={
            "Ocp-Apim-Subscription-Key": self._subscription_key.get_secret_value(),
            "Cache-Control": "no-cache",
        }, timeout=10, follow_redirects=False) as response:
            if response.status_code != 200:
                raise PolicyCompilationError("Fixed route catalog read failed")
            content = bytearray()
            for chunk in response.iter_bytes():
                if len(content) + len(chunk) > 4 * 1024 * 1024:
                    raise PolicyCompilationError("Fixed route catalog response exceeds its limit")
                content.extend(chunk)
        value = json.loads(content)
        data = value.get("data") if isinstance(value, dict) else None
        if (not isinstance(data, list) or len(data) > 10000
                or any(not isinstance(item, dict) or not isinstance(item.get("id"), str)
                       for item in data)):
            raise PolicyCompilationError("Fixed route catalog response is invalid")
        return cast(list[dict[str, Any]], data)

    @staticmethod
    def _selected_probe_operations(
        route: RouteContent, member_backend_id: str | None,
        probe_operation: BudgetOperation | None,
    ) -> tuple[BudgetOperation, ...]:
        route.connection.require_probe_member(member_backend_id)
        if probe_operation is not None:
            if probe_operation not in route.operations:
                raise PolicyCompilationError("Route probe operation is not approved")
            return (probe_operation,)
        if route.connection.pool is not None:
            raise PolicyCompilationError("Pool probe requires one approved operation")
        return route.operations

    def probe_changed(
        self, task: RoutePublicationTask, alias: str, journal: PersistentProbeJournal,
        *, member_backend_id: str | None = None, probe_operation: BudgetOperation | None = None,
    ) -> None:
        if alias in task.known_unavailable_bindings:
            raise PolicyCompilationError("Known unavailable upstream cannot be dispatched")
        if alias not in task.plan.changed_aliases:
            raise PolicyCompilationError("Route probe alias was not approved as changed")
        route = next((route for route in task.plan.snapshot.routes if route.alias == alias), None)
        if route is None:
            raise PolicyCompilationError("Route probe alias is not in the candidate snapshot")
        operations = self._selected_probe_operations(route, member_backend_id, probe_operation)
        member_options: dict[str, Any] = (
            {"member_backend_id": member_backend_id} if member_backend_id else {}
        )
        enabled = self._prepare_availability(task, route)
        if type(enabled) is not bool:
            raise PolicyCompilationError("Route publication availability is unverified")
        proof = self.check(task)
        installed = self._verifier.installation
        for operation in operations:
            contract = installed.operation_contracts.get(operation)
            if contract is None or contract[0] != "POST":
                raise PolicyCompilationError("Route probe operation is not installed")
            body = self._probe_body(route, operation)
            endpoint = (installed.gateway_endpoint + ";rev="
                        + quote(installed.program.api_revision, safe="") + contract[1])
            if not enabled:
                self._send_probe(
                    task, route, operation, proof, endpoint, body, journal,
                    str(uuid5(UUID(task.publication_id), "disabled:" + alias + ":" + operation
                              + (":" + member_backend_id if member_backend_id else ""))),
                    allow_dispatch=False, member_backend_id=member_backend_id,
                )
                continue
            journal.run_route(
                route, operation, endpoint, body,
                partial(self._send_probe, task, route, operation, proof, endpoint, body, journal,
                    member_backend_id=member_backend_id),
                **member_options,
            )

    def probe_unavailable(
        self, task: RoutePublicationTask, alias: str, journal: PersistentProbeJournal,
        *, member_backend_id: str | None = None,
        probe_operation: BudgetOperation | None = None,
    ) -> None:
        if (
            alias not in task.known_unavailable_bindings
            or task.program_migration_sha256 is None or alias not in task.plan.changed_aliases
        ):
            raise PolicyCompilationError("Upstream exclusion requires an acknowledged migration")
        route = next(route for route in task.plan.snapshot.routes if route.alias == alias)
        enabled = self._prepare_availability(task, route)
        if type(enabled) is not bool:
            raise PolicyCompilationError("Unavailable route availability is unverified")
        proof = self.check(task)
        installed = self._verifier.installation
        operations = self._selected_probe_operations(route, member_backend_id, probe_operation)
        for operation in operations:
            contract = installed.operation_contracts.get(operation)
            if contract is None or contract[0] != "POST":
                raise PolicyCompilationError("Unavailable route operation is not installed")
            endpoint = (installed.gateway_endpoint + ";rev="
                        + quote(installed.program.api_revision, safe="") + contract[1])
            self._send_probe(
                task, route, operation, proof, endpoint,
                self._probe_body(route, operation), journal,
                str(uuid5(UUID(task.publication_id), "no-dispatch:" + alias + ":" + operation
                          + (":" + member_backend_id if member_backend_id else ""))),
                allow_dispatch=False, member_backend_id=member_backend_id,
                expected_denial=(503, "route_disabled_probe_changed") if enabled
                else (403, "model_disabled"),
            )

    def probe_count(
        self, task: RoutePublicationTask, alias: str, journal: PersistentProbeJournal,
        *, member_backend_id: str | None = None,
    ) -> None:
        if alias in task.known_unavailable_bindings:
            raise PolicyCompilationError("Known unavailable upstream cannot be counted")
        route = next((value for value in task.plan.snapshot.routes if value.alias == alias), None)
        if alias not in task.plan.changed_aliases or route is None or (
            route.profile != "anthropic-messages"
        ):
            raise PolicyCompilationError("Route Count probe is not an approved changed route")
        route.connection.require_probe_member(member_backend_id)
        installed = self._verifier.installation
        contract = installed.operation_contracts.get("anthropic-count-tokens")
        if contract is None or contract[0] != "POST":
            raise PolicyCompilationError("Route Count operation is not installed")
        enabled = self._prepare_availability(task, route)
        if type(enabled) is not bool:
            raise PolicyCompilationError("Route Count availability is unverified")
        proof = self.check(task)
        endpoint = (installed.gateway_endpoint + ";rev="
                    + quote(installed.program.api_revision, safe="") + contract[1])
        self._send_probe(
            task, route, "anthropic-count-tokens", proof, endpoint,
            {"model": route.alias, "messages": [{"role": "user", "content": "Say OK."}]},
            journal, str(uuid5(UUID(task.publication_id), "count:" + alias + task.context_sha256
                              + (":" + member_backend_id if member_backend_id else ""))),
            allow_dispatch=enabled, member_backend_id=member_backend_id,
        )

    def recover_changed(
        self, task: RoutePublicationTask, alias: str, journal: PersistentProbeJournal,
        *, member_backend_id: str | None = None, probe_operation: BudgetOperation | None = None,
    ) -> None:
        if alias not in task.plan.changed_aliases:
            raise PolicyCompilationError("Route recovery alias was not approved as changed")
        route = next((value for value in task.plan.snapshot.routes if value.alias == alias), None)
        if route is None:
            raise PolicyCompilationError("Route recovery alias is not in the candidate snapshot")
        operations = self._selected_probe_operations(route, member_backend_id, probe_operation)
        installed = self._verifier.installation

        def no_dispatch(request_id: str) -> dict[str, Any]:
            raise PolicyCompilationError("Route recovery cannot dispatch a model request")

        for operation in operations:
            contract = installed.operation_contracts.get(operation)
            if contract is None or contract[0] != "POST":
                raise PolicyCompilationError("Route recovery operation is not installed")
            endpoint = (installed.gateway_endpoint + ";rev="
                        + quote(installed.program.api_revision, safe="") + contract[1])
            journal.run_route(
                route, operation, endpoint, self._probe_body(route, operation), no_dispatch,
                recovery_only=True,
                **({"member_backend_id": member_backend_id} if member_backend_id else {}),
            )

    @staticmethod
    def _probe_body(route: RouteContent, operation: BudgetOperation) -> dict[str, Any]:
        contract = route.budget.protocols.get(operation, route.budget)
        body: dict[str, Any] = {"model": route.alias}
        if operation in {"chat-completions", "anthropic-messages"}:
            body.update(messages=[{"role": "user", "content": "Say OK."}], stream=False)
        elif operation == "responses":
            body.update(input="Say OK.", stream=False)
        elif operation == "responses-compact":
            body["input"] = [{"role": "user", "content": "Say OK."}]
        elif operation == "images-generations":
            validate_image_profile(route.image_profile)
            body.update(prompt="A small blue square on a white background.", n=1, stream=False)
        else:
            raise PolicyCompilationError("Route probe requires a supported operation")
        if contract.output_field != "none":
            body[contract.output_field] = min(1024, contract.output_ceiling or 1024)
        return body

    def _send_probe(
        self, task: RoutePublicationTask, route: RouteContent,
        operation: BudgetOperation | Literal["anthropic-count-tokens"],
        proof: ProgramCapabilityProof, endpoint: str, body: dict[str, Any],
        journal: PersistentProbeJournal, request_id: str,
        *, allow_dispatch: bool = True, member_backend_id: str | None = None,
        expected_denial: tuple[int, str] = (403, "model_disabled"),
    ) -> dict[str, Any]:
        route.connection.require_probe_member(member_backend_id)
        instant = self._clock()
        payload_bytes = canonical_document(body).encode("utf-8")
        maximum_response_bytes = 1024 * 1024
        timeout_seconds = 120
        if operation == "images-generations":
            profile = validate_image_profile(route.image_profile)
            if len(payload_bytes) > profile.max_request_bytes:
                raise PolicyCompilationError("Route image probe request exceeded its bound")
            maximum_response_bytes = profile.max_response_bytes
            timeout_seconds = profile.timeout_seconds
        approval = ConfigurationApproval.model_validate({
            **task.plan.snapshot.approval.model_dump(mode="python"),
            "approval_id": str(uuid5(
                UUID(request_id), "candidate-approval:" + task.context_sha256,
            )),
            "issued_epoch": instant, "activate_before_epoch": instant + 600,
        })
        approval.require_same_configuration(task.plan.snapshot.approval)
        snapshot = task.plan.snapshot.model_copy(update={"approval": approval})
        candidate = RouteCandidateProbe(
            probe_id=str(uuid5(UUID(request_id), "route-candidate:" + task.context_sha256)),
            publication_id=task.publication_id, request_id=request_id,
            subscription_id=self._verifier.installation.publisher_subscription_id,
            alias=route.alias, operation=operation,
            body_sha256=text_digest(payload_bytes.decode("utf-8")),
            allow_dispatch=allow_dispatch, member_backend_id=member_backend_id,
            head=ActiveRouteHead(approval=approval, activated_epoch=instant),
            issued_epoch=instant, expires_epoch=min(
                instant + 120, proof.expires_epoch, approval.activate_before_epoch,
            ),
        )
        journal.heartbeat()
        self.projection.stage_candidate(
            candidate, snapshot, task.plan.program, proof, instant,
        )
        journal.record_request("POST", endpoint)
        if self._clock() >= candidate.expires_epoch:
            raise PolicyCompilationError("Route candidate authorization expired before dispatch")
        with self._client.stream(
            "POST", endpoint, content=payload_bytes, headers={
                "Ocp-Apim-Subscription-Key": self._subscription_key.get_secret_value(),
                "Content-Type": "application/json", "Accept-Encoding": "identity",
                "x-request-id": request_id, "x-turnstile-route-candidate": candidate.probe_id,
                "x-request-source": "gateway-publication-probe",
            }, timeout=timeout_seconds, follow_redirects=False,
        ) as response:
            raw = bytearray()
            for chunk in response.iter_bytes():
                if len(raw) + len(chunk) > maximum_response_bytes:
                    raise PolicyCompilationError("Route probe response exceeded its bound")
                raw.extend(chunk)
            headers = dict(response.headers)
            status = response.status_code
        if not allow_dispatch:
            payload = json.loads(raw)
            error = payload.get("error") if isinstance(payload, dict) else None
            if (
                status != expected_denial[0] or not isinstance(error, dict)
                or error.get("code") != expected_denial[1]
            ):
                raise PolicyCompilationError("Disabled route was not rejected before dispatch")
            return {"route_disabled": True}
        if operation == "anthropic-count-tokens":
            expected_count_headers = {
                "x-turnstile-route-version": candidate.head.approval.route_version,
                "x-turnstile-route-candidate": candidate.probe_id,
                "x-turnstile-route-request": request_id,
                **({"x-turnstile-route-member": member_backend_id} if member_backend_id else {}),
            }
            if any(headers.get(name) != value for name, value in expected_count_headers.items()):
                raise PolicyCompilationError("Route Count response identity changed")
            payload = json.loads(raw)
            if route.connection.public_count_path is None:
                if not COUNT_TOKENS_REJECTIONS["unavailable"].matches(status, payload):
                    raise PolicyCompilationError("Route Count unavailable response changed")
            elif (
                status != 200 or not isinstance(payload, dict)
                or type(payload.get("input_tokens")) is not int
                or not 0 <= payload["input_tokens"] <= 2**53 - 1
            ):
                raise PolicyCompilationError("Route Count response is invalid")
            return {"route_count_validated": True}
        if status != 200:
            raise PolicyCompilationError(f"Route probe returned HTTP {status}; no request replayed")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise PolicyCompilationError("Route probe returned an invalid response")
        usage = self._usage(payload, operation)
        evidence: dict[str, Any] = {
            "route_validated": False, "total_tokens": (
                usage.input_tokens + usage.cached_tokens + usage.output_tokens
            ), "usage": usage.model_dump(mode="json"),
            "correlation_id": headers.get("x-correlation-id"),
            "route_version": task.plan.snapshot.approval.route_version,
            "route_content_sha256": route.sha256, "operation": operation,
            **({"member_backend_id": member_backend_id} if member_backend_id else {}),
        }
        expected = {
            "x-turnstile-route-version": candidate.head.approval.route_version,
            "x-turnstile-route-candidate": candidate.probe_id,
            "x-turnstile-route-request": request_id,
            **({"x-turnstile-route-member": member_backend_id} if member_backend_id else {}),
        }
        try:
            correlation = UUID(str(evidence["correlation_id"]))
            valid_correlation = str(correlation) == evidence["correlation_id"]
        except ValueError:
            valid_correlation = False
        if not valid_correlation or any(
            headers.get(name) != value for name, value in expected.items()
        ):
            raise PolicyCompilationError(
                "Route probe response identity differs from the candidate request",
                billable_outcome=BillableRequestOutcome(
                    actual_tokens=evidence["total_tokens"],
                    correlation_id=evidence["correlation_id"], evidence=evidence,
                ),
            )
        if operation == "images-generations":
            try:
                generated_image(payload)
            except ValueError:
                raise PolicyCompilationError(
                    "Route image probe returned an invalid image",
                    billable_outcome=BillableRequestOutcome(
                        actual_tokens=evidence["total_tokens"],
                        correlation_id=evidence["correlation_id"], evidence=evidence,
                    ),
                ) from None
            evidence["image_validated"] = True
        if operation == "responses" and payload.get("status") != "completed":
            raise PolicyCompilationError(
                "Route Responses probe did not complete; no request replayed",
                billable_outcome=BillableRequestOutcome(
                    actual_tokens=evidence["total_tokens"],
                    correlation_id=evidence["correlation_id"], evidence=evidence,
                ),
            )
        evidence["route_validated"] = True
        return evidence

    @staticmethod
    def _usage(payload: Mapping[str, Any], operation: BudgetOperation) -> InvocationUsage:
        if operation == "images-generations":
            usage = image_usage(payload)
            if usage is None:
                raise PolicyCompilationError("Route image probe omitted exact modality usage")
            return usage
        raw = payload.get("usage")
        if not isinstance(raw, dict):
            raise PolicyCompilationError("Route probe response omitted measured usage")
        if operation == "chat-completions":
            fields: tuple[str, ...] = ("prompt_tokens", "completion_tokens", "total_tokens")
            if any(type(raw.get(name)) is not int or raw[name] < 0 for name in fields):
                raise PolicyCompilationError("Route probe usage counters are invalid")
            choices = payload.get("choices")
            if (not isinstance(choices, list) or not choices
                    or raw["total_tokens"] != raw["prompt_tokens"] + raw["completion_tokens"]):
                raise PolicyCompilationError("Route probe response or usage is incomplete")
            return _openai_usage(raw)
        fields = ("input_tokens", "output_tokens")
        if any(type(raw.get(name)) is not int or raw[name] < 0 for name in fields):
            raise PolicyCompilationError("Route probe usage counters are invalid")
        if operation == "anthropic-messages":
            cached = raw.get("cache_read_input_tokens", 0)
            written = raw.get("cache_creation_input_tokens", 0)
            if (type(cached) is not int or type(written) is not int or min(cached, written) < 0
                    or not isinstance(payload.get("content"), list)
                    or not payload.get("stop_reason")):
                raise PolicyCompilationError("Route probe response or usage is incomplete")
            return InvocationUsage(
                input_tokens=raw["input_tokens"], cached_tokens=cached + written,
                cache_write_tokens=written, output_tokens=raw["output_tokens"], estimated=False,
            )
        details = raw.get("input_tokens_details", {})
        if not isinstance(details, dict):
            raise PolicyCompilationError("Route probe usage details are invalid")
        cached = details.get("cached_tokens", 0)
        if (type(cached) is not int or not 0 <= cached <= raw["input_tokens"]
                or type(raw.get("total_tokens")) is not int
                or raw["total_tokens"] != raw["input_tokens"] + raw["output_tokens"]
                or not isinstance(payload.get("output"), list)):
            raise PolicyCompilationError("Route probe response or usage is incomplete")
        return InvocationUsage(
            input_tokens=raw["input_tokens"] - cached, cached_tokens=cached,
            output_tokens=raw["output_tokens"], estimated=False,
        )