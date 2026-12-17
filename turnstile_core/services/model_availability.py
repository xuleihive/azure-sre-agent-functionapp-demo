from __future__ import annotations

import logging
import traceback
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager, ExitStack
from datetime import UTC, datetime
from functools import partial
from typing import Any, Protocol, cast
from uuid import UUID, uuid4

import httpx
from pydantic import ValidationError

from ..domain.model_availability import (
    AVAILABILITY_PARTITION,
    ModelAvailabilityCommand,
    ModelAvailabilityCoverage,
    ModelAvailabilityNodeEnrollment,
    ModelAvailabilityOperation,
    ModelAvailabilityReadback,
    ModelAvailabilityState,
    ModelAvailabilityTargetResult,
    ModelAvailabilityUnavailable,
)
from ..integrations.apim_control_plane_contract import ApimPublisherClientResolver
from ..integrations.apim_publisher_client import AzureApimPublisherClient
from ..integrations.ledger import TableStorageLedger
from ..persistence.repository_contract import QueryRepository
from .worker_lease import WorkerLease

logger = logging.getLogger(__name__)
_MAX_CONCURRENT_TARGETS = 3


def _log_verification_failure(target_id: UUID, error: Exception) -> None:
    frames = traceback.extract_tb(error.__traceback__)
    locations = ",".join(
        f"{frame.filename.rsplit('/', 1)[-1]}:{frame.lineno}:{frame.name}"
        for frame in frames[-4:]
    )
    transport = error if isinstance(error, httpx.HTTPStatusError) else error.__cause__
    status = (
        transport.response.status_code if isinstance(transport, httpx.HTTPStatusError) else None
    )
    path = (
        transport.request.url.path
        if isinstance(transport, httpx.HTTPStatusError)
        and transport.request.url.host == "management.azure.com"
        else None
    )
    reason = str(error) if isinstance(error, ModelAvailabilityUnavailable) else None
    if reason is not None and (
        len(reason) > 180
        or any(not (character.isalnum() or character in " _.-") for character in reason)
    ):
        reason = None
    logger.warning(
        "Model availability coverage failed target=%s error=%s http_status=%s "
        "path=%s locations=%s reason=%s",
        target_id,
        type(error).__name__,
        status,
        path,
        locations,
        reason,
    )


class AvailabilityStateReader(Protocol):
    def get_model_availability_state(self, model_id: UUID) -> ModelAvailabilityState | None: ...


class ModelAvailabilityRepository(AvailabilityStateReader, Protocol):
    def model_availability_supported(self) -> bool: ...

    def model_availability_proof_guard(
        self, target_id: UUID, *, wait: bool,
    ) -> AbstractContextManager[None]: ...

    def list_model_availability(self) -> list[ModelAvailabilityReadback]: ...

    def change_model_availability(
        self,
        model_id: UUID,
        command: ModelAvailabilityCommand,
        actor: str,
    ) -> ModelAvailabilityOperation: ...

    def retry_model_availability(
        self,
        operation_id: UUID,
        expected_revision: int,
        actor: str,
    ) -> ModelAvailabilityOperation: ...

    def get_model_availability_operation(
        self,
        operation_id: UUID,
    ) -> ModelAvailabilityOperation | None: ...

    def get_model_availability_inventory(self) -> dict[UUID, str]: ...

    def get_model_availability_states(
        self, model_ids: Sequence[UUID],
    ) -> dict[UUID, ModelAvailabilityState]: ...

    def get_model_availability_coverage(
        self, target_id: UUID,
    ) -> ModelAvailabilityCoverage | None: ...

    def save_model_availability_coverage(self, coverage: ModelAvailabilityCoverage) -> bool: ...

    def list_model_availability_node_enrollments(
        self,
        target_id: UUID,
    ) -> list[ModelAvailabilityNodeEnrollment]: ...

    def stage_model_availability(
        self,
        model_id: UUID,
        publication_id: UUID,
    ) -> ModelAvailabilityState: ...

    def claim_model_availability_task(
        self,
        worker_id: str,
        lease_seconds: int,
    ) -> dict[str, Any] | None: ...

    def renew_model_availability_lease(
        self,
        model_id: UUID,
        revision: int,
        worker_id: str,
        lease_seconds: int,
    ) -> bool: ...

    def finish_model_availability_task(
        self,
        model_id: UUID,
        revision: int,
        worker_id: str,
        projected: ModelAvailabilityState | None,
        results: Sequence[ModelAvailabilityTargetResult],
        error_code: str | None,
    ) -> bool: ...

    def mark_model_availability_projected(
        self,
        model_id: UUID,
        revision: int,
        worker_id: str,
        projected: ModelAvailabilityState,
    ) -> bool: ...


class ModelAvailabilityService:
    def __init__(self, repository: ModelAvailabilityRepository) -> None:
        self._repository = repository

    def _require_supported(self) -> None:
        if not self._repository.model_availability_supported():
            raise ModelAvailabilityUnavailable("Model availability migration is not installed")

    def inventory(self) -> list[ModelAvailabilityReadback]:
        self._require_supported()
        return self._repository.list_model_availability()

    def read(self, model_id: UUID) -> ModelAvailabilityReadback:
        item = next((item for item in self.inventory() if item.model_id == model_id), None)
        if item is None:
            raise LookupError("Model availability identity is unknown")
        return item

    def change(
        self,
        model_id: UUID,
        command: ModelAvailabilityCommand,
        actor: str,
    ) -> ModelAvailabilityOperation:
        self._require_supported()
        return self._repository.change_model_availability(model_id, command, actor)

    def operation(self, operation_id: UUID) -> ModelAvailabilityOperation:
        self._require_supported()
        operation = self._repository.get_model_availability_operation(operation_id)
        if operation is None:
            raise LookupError("Model availability operation is unknown")
        return operation

    def retry(
        self,
        operation_id: UUID,
        expected_revision: int,
        actor: str,
    ) -> ModelAvailabilityOperation:
        self._require_supported()
        return self._repository.retry_model_availability(operation_id, expected_revision, actor)


class ModelAvailabilityWorker:
    def __init__(
        self,
        repository: ModelAvailabilityRepository,
        store_factory: Callable[[], TableStorageLedger],
        verify: Callable[
            [ModelAvailabilityState, dict[UUID, str]], Sequence[ModelAvailabilityTargetResult]
        ],
    ) -> None:
        self._repository = repository
        self._store_factory = store_factory
        self._verify = verify

    def run_once(self, worker_id: str, lease_seconds: int = 180) -> bool:
        owner = f"{worker_id}:{uuid4().hex}"
        task = self._repository.claim_model_availability_task(owner, lease_seconds)
        if task is None:
            return False
        model_id, revision = UUID(str(task["model_id"])), int(task["revision"])
        projected = None
        results: Sequence[ModelAvailabilityTargetResult] = ()
        error_code = None
        try:
            with WorkerLease(
                lambda: self._repository.renew_model_availability_lease(
                    model_id,
                    revision,
                    owner,
                    lease_seconds,
                ),
                lease_seconds,
            ) as lease:
                with self._store_factory() as store:
                    projected = project_model_availability(self._repository, store, model_id)
                if projected.revision != revision:
                    raise ModelAvailabilityUnavailable("Availability source revision changed")
                if not self._repository.mark_model_availability_projected(
                    model_id, revision, owner, projected,
                ):
                    raise ModelAvailabilityUnavailable("Availability projection lease changed")
                inventory = self._repository.get_model_availability_inventory()
                results = self._verify(projected, inventory)
                lease.heartbeat()
        except Exception:
            error_code = "model_availability_unavailable"
        self._repository.finish_model_availability_task(
            model_id,
            revision,
            owner,
            projected,
            results,
            error_code,
        )
        return True


class ModelAvailabilityCoordinator:
    def __init__(
        self,
        repository: QueryRepository,
        clients: ApimPublisherClientResolver,
        table_endpoint: str,
        table_name: str,
        *, fixed_program_verifier: Callable[
            [UUID, str, ModelAvailabilityState | None], ModelAvailabilityCoverage
        ] | None = None,
    ) -> None:
        self._repository = repository
        self._availability = cast(ModelAvailabilityRepository, repository)
        self._clients = clients
        self._table_endpoint, self._table_name = table_endpoint, table_name
        self._fixed_program_verifier = fixed_program_verifier

    def _fixed_coverage(
        self, target_id: UUID, digest: str, *, renew: bool = False,
        projected: ModelAvailabilityState | None = None,
    ) -> ModelAvailabilityCoverage | None:
        publication = self._repository.effective_gateway_publication(target_id)
        if not isinstance(publication, Mapping) or not isinstance(
            publication.get("resource_manifest"), Mapping,
        ) or "fixed_route_program" not in publication["resource_manifest"]:
            return None
        if (str(publication.get("gateway_profile_id")) != str(target_id)
                or self._fixed_program_verifier is None):
            raise ModelAvailabilityUnavailable("Fixed route availability verifier is unavailable")
        with self._availability.model_availability_proof_guard(target_id, wait=not renew):
            coverage = self._fixed_program_verifier(target_id, digest, projected)
            if (coverage.target_id != target_id or coverage.inventory_digest != digest
                    or not self._availability.save_model_availability_coverage(coverage)):
                raise ModelAvailabilityUnavailable("Fixed route availability inventory changed")
            return coverage

    def _verify_target(self, target_id: UUID, digest: str) -> ModelAvailabilityCoverage:
        fixed = self._fixed_coverage(target_id, digest)
        if fixed is not None:
            return fixed
        resolved = self._clients.resolve(target_id)
        if not isinstance(resolved.client, AzureApimPublisherClient):
            raise ModelAvailabilityUnavailable("Availability target verifier is unavailable")
        with ExitStack() as proofs:
            coverage = resolved.client.verify_model_availability(
                target_id,
                digest,
                self._repository.list_gateway_deployments(target_id, include_retired=True),
                self._table_endpoint,
                self._table_name,
                self._availability.get_model_availability_state,
                node_enrollment_reader=lambda: (
                    self._availability.list_model_availability_node_enrollments(target_id)
                ),
                state_batch_reader=self._availability.get_model_availability_states,
                before_proof=lambda: proofs.enter_context(
                    self._availability.model_availability_proof_guard(target_id, wait=True),
                ),
            )
            if not self._availability.save_model_availability_coverage(coverage):
                raise ModelAvailabilityUnavailable("Availability target inventory changed")
            return coverage

    def _renew_target(self, target_id: UUID, digest: str) -> ModelAvailabilityCoverage:
        fixed = self._fixed_coverage(target_id, digest, renew=True)
        if fixed is not None:
            return fixed
        resolved = self._clients.resolve(target_id)
        if not isinstance(resolved.client, AzureApimPublisherClient):
            raise ModelAvailabilityUnavailable("Availability target verifier is unavailable")
        with self._availability.model_availability_proof_guard(target_id, wait=False):
            coverage = resolved.client.renew_model_availability(
                target_id, digest,
                self._repository.list_gateway_deployments(target_id, include_retired=True),
                self._table_endpoint, self._table_name,
                self._availability.get_model_availability_states,
                node_enrollment_reader=partial(
                    self._availability.list_model_availability_node_enrollments, target_id,
                ),
            )
            if not self._availability.save_model_availability_coverage(coverage):
                raise ModelAvailabilityUnavailable("Availability target inventory changed")
            return coverage

    def refresh(self, *, renew: bool = False) -> int:
        inventory = self._availability.get_model_availability_inventory()
        if not inventory:
            return 0

        def refresh_target(entry: tuple[UUID, str]) -> Exception | None:
            target_id, digest = entry
            try:
                if renew:
                    self._renew_target(target_id, digest)
                else:
                    self._verify_target(target_id, digest)
            except Exception as error:
                return error
            return None

        with ThreadPoolExecutor(
            max_workers=min(_MAX_CONCURRENT_TARGETS, len(inventory)),
        ) as executor:
            completed = 0
            for target_id, error in zip(
                inventory, executor.map(refresh_target, inventory.items()), strict=True,
            ):
                if error is None:
                    completed += 1
                else:
                    _log_verification_failure(target_id, error)
            return completed

    def verify(
        self,
        projected: ModelAvailabilityState,
        inventory: dict[UUID, str],
    ) -> Sequence[ModelAvailabilityTargetResult]:
        if not inventory:
            return []

        def confirm_target(entry: tuple[UUID, str]) -> ModelAvailabilityTargetResult:
            target_id, digest = entry
            try:
                fixed = self._fixed_coverage(target_id, digest, projected=projected)
                if fixed is not None:
                    return ModelAvailabilityTargetResult(
                        target_id=target_id, inventory_digest=digest, status="verified",
                        observed_revision=projected.revision, observed_enabled=projected.enabled,
                        policy_digest=fixed.policy_digest, verified_at=fixed.verified_at,
                    )
                coverage = self._availability.get_model_availability_coverage(target_id)
                if coverage is None or not coverage.current(datetime.now(UTC), digest):
                    raise ModelAvailabilityUnavailable("Availability coverage is stale")
                resolved = self._clients.resolve(target_id)
                if not isinstance(resolved.client, AzureApimPublisherClient):
                    raise ModelAvailabilityUnavailable("Availability verifier is unavailable")
                return resolved.client.confirm_model_availability(
                    target_id, projected, coverage,
                    self._repository.list_gateway_deployments(target_id, include_retired=True),
                    self._table_endpoint, self._table_name,
                    self._availability.get_model_availability_states,
                    node_enrollment_reader=partial(
                        self._availability.list_model_availability_node_enrollments, target_id,
                    ),
                )
            except Exception as error:
                _log_verification_failure(target_id, error)
                reason = (
                    "self_hosted_node_coverage_unverified"
                    if isinstance(error, ModelAvailabilityUnavailable)
                    and str(error) == "self_hosted_node_coverage_unverified"
                    else "model_availability_capability_unverified"
                )
                return ModelAvailabilityTargetResult(
                    target_id=target_id,
                    inventory_digest=digest,
                    status="unknown",
                    reason=reason,
                )

        with ThreadPoolExecutor(
            max_workers=min(_MAX_CONCURRENT_TARGETS, len(inventory)),
        ) as executor:
            return list(executor.map(confirm_target, inventory.items()))


def _projected_state(
    current: tuple[dict[str, object], str] | None,
    model_id: UUID,
) -> ModelAvailabilityState | None:
    if current is None:
        return None
    try:
        return ModelAvailabilityState.from_entity(current[0], model_id)
    except (KeyError, TypeError, ValueError, ValidationError) as error:
        raise ModelAvailabilityUnavailable("Model availability projection is invalid") from error


def project_model_availability(
    repository: AvailabilityStateReader,
    store: TableStorageLedger,
    model_id: UUID,
) -> ModelAvailabilityState:
    for _ in range(3):
        current = store.read_versioned_entity(AVAILABILITY_PARTITION, str(model_id))
        projected = _projected_state(current, model_id)
        desired = repository.get_model_availability_state(model_id)
        if desired is None or desired.model_id != model_id:
            raise ModelAvailabilityUnavailable("Model availability source is missing")
        if projected is not None and (
            projected.revision > desired.revision
            or projected.revision == desired.revision
            and projected != desired
        ):
            raise ModelAvailabilityUnavailable("Model availability revision cannot roll back")
        if not store.replace_if_match(
            AVAILABILITY_PARTITION,
            str(model_id),
            desired.entity(),
            current[1] if current is not None else None,
        ):
            continue
        observed = _projected_state(
            store.read_versioned_entity(AVAILABILITY_PARTITION, str(model_id)),
            model_id,
        )
        latest = repository.get_model_availability_state(model_id)
        if latest == desired and observed == desired:
            return desired
    raise ModelAvailabilityUnavailable("Model availability projection is pending")
