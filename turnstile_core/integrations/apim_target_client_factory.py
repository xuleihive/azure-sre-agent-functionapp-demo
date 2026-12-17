from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from urllib.parse import quote
from uuid import UUID

import httpx
from pydantic import SecretStr, ValidationError

from ..config import Settings
from ..domain.gateway_targets import (
    ApimTarget,
    ApimTargetDriftState,
    GatewayDeclaredState,
    GatewayDeployment,
    GatewayDeploymentKind,
    GatewayReachabilityState,
)
from ..domain.runtime_models import RuntimeDiagnosticAccess
from ..persistence.repository_contract import QueryRepository
from .apim_control_plane_contract import (
    PUBLICATION_PROBE_ACTIONS,
    ApimPublisherClient,
    ApimPublisherClientResolver,
    ApimSubscriptionKeyClient,
    ApimSubscriptionKeyClientResolver,
    PolicyCompilationError,
    PublisherPermissionError,
    ResolvedApimPublisherClient,
    missing_management_actions,
)
from .apim_publisher_client import AzureApimPublisherClient
from .apim_subscription_key_client import AzureApimSubscriptionKeyClient
from .reconciliation import ManagedIdentityTokenProvider


@dataclass
class ApimTargetClientConfig:
    gateway_profile_id: UUID
    target_identity_sha256: str
    enforce_identity_snapshot: bool
    management_auth_profile_ref: str | None
    azure_subscription_id: str | None
    apim_resource_group: str | None
    apim_service_name: str | None
    apim_api_id: str
    apim_gateway_url: str | None
    apim_probe_subscription_key: SecretStr | None
    apim_probe_subscription_id: str
    apim_regression_model_key: str | None
    apim_usage_observer_url: str | None
    apim_usage_observer_key_named_value: str | None
    apim_subscription_agent_map: dict[str, dict[str, str]]
    apim_chat_completions_operation_id: str
    apim_responses_operation_id: str
    apim_responses_compact_operation_id: str
    apim_messages_operation_id: str
    apim_count_tokens_operation_id: str
    apim_models_operation_id: str
    databricks_oauth_enabled: bool = False
    apim_principal_id: str | None = None
    ledger_table_endpoint: str | None = None
    ledger_table_name: str | None = None
    route_target_identity_sha256: str | None = None

    @property
    def apim_gateway_profile_id(self) -> UUID:
        return self.gateway_profile_id


class ApimTargetClientConfigResolver(Protocol):
    def resolve(
        self, gateway_profile_id: UUID, *, include_probe_credentials: bool = True,
    ) -> ApimTargetClientConfig: ...


class TargetProbeCredentialResolver(Protocol):
    def resolve(self, target: ApimTarget) -> SecretStr | None: ...


class AzureApimProbeAccessChecker:
    REQUIRED_ACTIONS = PUBLICATION_PROBE_ACTIONS

    def __init__(
        self, token_provider: ManagedIdentityTokenProvider | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._token_provider = token_provider or ManagedIdentityTokenProvider()
        self._client = client

    def check(self, target: ApimTarget) -> RuntimeDiagnosticAccess:
        probe_subscription_id = target.probe_subscription_id or ""
        scope = target.arm_resource_id.rstrip("/")
        if probe_subscription_id:
            scope += "/subscriptions/" + quote(probe_subscription_id, safe="")
        result = RuntimeDiagnosticAccess(
            scope=scope, tenant_id=target.tenant_id, subscription_id=target.subscription_id,
            resource_group=target.resource_group, apim_name=target.service_name,
            probe_subscription_id=probe_subscription_id,
            required_actions=list(self.REQUIRED_ACTIONS), checked_at=datetime.now(UTC),
        )
        if not probe_subscription_id:
            return result.model_copy(update={"reason": "probe_subscription_unconfigured"})
        try:
            token = self._token_provider.token("https://management.azure.com/")
            encoded_claims = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(
                encoded_claims + "=" * (-len(encoded_claims) % 4),
            ))
            if (
                not isinstance(claims, dict)
                or not isinstance(claims.get("oid"), str)
                or not isinstance(claims.get("tid"), str)
            ):
                raise ValueError("Managed identity claims are unavailable")
            principal_id = UUID(claims["oid"])
            token_tenant_id = UUID(claims["tid"])
        except (RuntimeError, httpx.HTTPError, KeyError, IndexError, TypeError, ValueError):
            return result.model_copy(update={"reason": "identity_unavailable"})
        result = result.model_copy(update={"api_principal_id": principal_id})
        if token_tenant_id != target.tenant_id:
            return result.model_copy(update={"reason": "tenant_mismatch"})
        client = self._client or httpx.Client(timeout=10.0, follow_redirects=False)
        try:
            response = client.get(
                "https://management.azure.com" + scope
                + "/providers/Microsoft.Authorization/permissions",
                params={"api-version": "2022-04-01"},
                headers={"Authorization": "Bearer " + token},
                timeout=10.0,
                follow_redirects=False,
            )
            response.raise_for_status()
            missing = list(missing_management_actions(response.json(), self.REQUIRED_ACTIONS))
            return result.model_copy(update={
                "status": "missing_permissions" if missing else "ready",
                "reason": "permission_missing" if missing else None,
                "missing_actions": missing,
                "checked_at": datetime.now(UTC),
            })
        except (httpx.HTTPError, ValueError):
            return result.model_copy(update={"reason": "permission_unverified"})
        finally:
            if self._client is None:
                client.close()


class CompatibilityTargetProbeCredentialResolver:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def resolve(self, target: ApimTarget) -> SecretStr | None:
        if target.gateway_profile_id != self._settings.apim_gateway_profile_id:
            raise PolicyCompilationError(
                "Target-specific probe credential resolution is not configured"
            )
        return self._settings.apim_probe_subscription_key


class AzureApimTargetProbeCredentialResolver:
    """Reads a target's generated probe key through target-scoped ARM RBAC.

    The key stays in process memory and is never persisted in target metadata.
    """

    def resolve(self, target: ApimTarget) -> SecretStr | None:
        if not target.probe_subscription_id:
            raise PolicyCompilationError(
                "The APIM target has no probe subscription identity"
            )
        access = AzureApimProbeAccessChecker().check(target)
        if access.status != "ready":
            raise PublisherPermissionError(
                missing_actions=access.missing_actions
                if access.status == "missing_permissions" else (),
            )
        settings = ApimTargetClientConfig(
            gateway_profile_id=target.gateway_profile_id,
            target_identity_sha256="probe-credential-resolution",
            enforce_identity_snapshot=True,
            management_auth_profile_ref=target.management_auth_profile_ref,
            azure_subscription_id=str(target.subscription_id),
            apim_resource_group=target.resource_group,
            apim_service_name=target.service_name,
            apim_api_id=target.api_id,
            apim_gateway_url=None,
            apim_probe_subscription_key=None,
            apim_probe_subscription_id=target.probe_subscription_id,
            apim_regression_model_key="unused",
            apim_usage_observer_url=None,
            apim_usage_observer_key_named_value=None,
            apim_subscription_agent_map={},
            apim_chat_completions_operation_id="chat-completions",
            apim_responses_operation_id="responses",
            apim_responses_compact_operation_id="responses-compact",
            apim_messages_operation_id="anthropic-messages",
            apim_count_tokens_operation_id="anthropic-count-tokens",
            apim_models_operation_id="anthropic-models",
        )
        primary_key, _ = AzureApimSubscriptionKeyClient(
            settings
        ).application_subscription_keys(target.probe_subscription_id)
        return SecretStr(primary_key)


def _identity_sha256(values: Mapping[str, object]) -> str:
    payload = json.dumps(values, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def resolve_apim_target_settings(repository: QueryRepository, settings: Settings) -> Settings:
    if (
        settings.apim_gateway_profile_id is not None
        or not settings.apim_target_registry_enabled
        or not (
            settings.apim_usage_observer_url
            or settings.apim_legacy_target_compatibility_enabled
        )
    ):
        return settings
    identity = settings.legacy_apim_identity
    if identity is None:
        raise PolicyCompilationError("Legacy APIM resource identity is incomplete")
    matches = []
    for row in repository.list_apim_targets():
        target = ApimTarget.model_validate({name: row[name] for name in ApimTarget.model_fields})
        if (
            str(target.subscription_id), target.resource_group.casefold(),
            target.service_name.casefold(), target.api_id.casefold(),
        ) == identity:
            matches.append(target)
    if len(matches) != 1:
        raise PolicyCompilationError(
            "Legacy APIM resource identity must match exactly one registered target"
        )
    if matches[0].drift_state is ApimTargetDriftState.DRIFTED:
        raise PolicyCompilationError("Legacy APIM target identity is drifted")
    try:
        return Settings.model_validate({
            **settings.model_dump(), "apim_gateway_profile_id": matches[0].gateway_profile_id,
        })
    except ValidationError:
        raise PolicyCompilationError(
            "Resolved legacy APIM target does not satisfy the configuration gates"
        ) from None


def _target_client_config(
    settings: Settings,
    *,
    gateway_profile_id: UUID,
    target_identity_sha256: str,
    enforce_identity_snapshot: bool,
    management_auth_profile_ref: str | None,
    azure_subscription_id: str | None,
    apim_resource_group: str | None,
    apim_service_name: str | None,
    apim_api_id: str,
    apim_gateway_url: str | None,
    apim_probe_subscription_key: SecretStr | None,
    apim_probe_subscription_id: str,
    apim_principal_id: str | None,
) -> ApimTargetClientConfig:
    observer_url, observer_key = settings.usage_observer_for(gateway_profile_id)
    if observer_url is not None:
        target_identity_sha256 = _identity_sha256({
            "target_identity_sha256": target_identity_sha256,
            "usage_observer_url": observer_url,
            "usage_observer_key_named_value": observer_key,
        })
    route_target_identity_sha256 = _identity_sha256({
        "target_identity_sha256": target_identity_sha256,
        "ledger_table_endpoint": settings.ledger_table_endpoint,
        "ledger_table_name": settings.ledger_table_name,
    })
    request_policies = settings.budget_request_policies.get(gateway_profile_id)
    if request_policies:
        target_identity_sha256 = _identity_sha256({
            "target_identity_sha256": target_identity_sha256,
            "request_policies": {
                operation: policy.model_dump(mode="json")
                for operation, policy in request_policies.items()
            },
        })
    model_policies = settings.budget_model_request_policies.get(gateway_profile_id)
    if model_policies:
        target_identity_sha256 = _identity_sha256({
            "target_identity_sha256": target_identity_sha256,
            "model_request_policies": {
                str(model_id): policy.model_dump(mode="json")
                for model_id, policy in model_policies.items()
            },
        })
    approved_contracts = settings.budget_approved_model_contracts.get(gateway_profile_id)
    if approved_contracts:
        target_identity_sha256 = _identity_sha256({
            "target_identity_sha256": target_identity_sha256,
            "approved_model_contracts": {
                str(model_id): approved.model_dump(mode="json")
                for model_id, approved in approved_contracts.items()
            },
        })
    return ApimTargetClientConfig(
        gateway_profile_id=gateway_profile_id,
        target_identity_sha256=target_identity_sha256,
        enforce_identity_snapshot=enforce_identity_snapshot,
        management_auth_profile_ref=management_auth_profile_ref,
        azure_subscription_id=azure_subscription_id,
        apim_resource_group=apim_resource_group,
        apim_service_name=apim_service_name,
        apim_api_id=apim_api_id,
        apim_gateway_url=apim_gateway_url,
        apim_probe_subscription_key=apim_probe_subscription_key,
        apim_probe_subscription_id=apim_probe_subscription_id,
        apim_regression_model_key=settings.apim_regression_model_key,
        apim_usage_observer_url=observer_url,
        apim_usage_observer_key_named_value=observer_key,
        apim_subscription_agent_map=settings.apim_subscription_agent_map,
        apim_chat_completions_operation_id=(
            settings.apim_chat_completions_operation_id
        ),
        apim_responses_operation_id=settings.apim_responses_operation_id,
        apim_responses_compact_operation_id=(
            settings.apim_responses_compact_operation_id
        ),
        apim_messages_operation_id=settings.apim_messages_operation_id,
        apim_count_tokens_operation_id=settings.apim_count_tokens_operation_id,
        apim_models_operation_id=settings.apim_models_operation_id,
        databricks_oauth_enabled=settings.databricks_oauth_enabled,
        apim_principal_id=apim_principal_id,
        ledger_table_endpoint=settings.ledger_table_endpoint,
        ledger_table_name=settings.ledger_table_name,
        route_target_identity_sha256=route_target_identity_sha256,
    )


class LegacySettingsApimTargetClientConfigResolver:
    """Feature-off resolver for the one APIM service held in global settings."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def resolve(
        self, gateway_profile_id: UUID, *, include_probe_credentials: bool = True,
    ) -> ApimTargetClientConfig:
        if gateway_profile_id != self._settings.apim_gateway_profile_id:
            raise PolicyCompilationError(
                "Publication target does not match the configured compatibility APIM target"
            )
        identity = {
            "gateway_profile_id": str(gateway_profile_id),
            "subscription_id": self._settings.azure_subscription_id,
            "resource_group": self._settings.apim_resource_group,
            "service_name": self._settings.apim_service_name,
            "api_id": self._settings.apim_api_id,
            "gateway_url": self._settings.apim_gateway_url,
            "apim_principal_id": self._settings.apim_principal_id,
            "management_auth_profile_ref": "system_managed_identity",
            "probe_subscription_id": self._settings.apim_probe_subscription_id,
        }
        return _target_client_config(
            self._settings,
            gateway_profile_id=gateway_profile_id,
            target_identity_sha256=_identity_sha256(identity),
            enforce_identity_snapshot=False,
            management_auth_profile_ref="system_managed_identity",
            azure_subscription_id=self._settings.azure_subscription_id,
            apim_resource_group=self._settings.apim_resource_group,
            apim_service_name=self._settings.apim_service_name,
            apim_api_id=self._settings.apim_api_id,
            apim_gateway_url=self._settings.apim_gateway_url,
            apim_probe_subscription_key=(
                self._settings.apim_probe_subscription_key if include_probe_credentials else None
            ),
            apim_probe_subscription_id=self._settings.apim_probe_subscription_id,
            apim_principal_id=self._settings.apim_principal_id,
        )


class RepositoryApimTargetClientConfigResolver:
    """Resolves immutable target identity and a reachable managed data-plane endpoint."""

    def __init__(
        self,
        repository: QueryRepository,
        settings: Settings,
        probe_credentials: TargetProbeCredentialResolver,
    ) -> None:
        self._repository = repository
        self._settings = settings
        self._probe_credentials = probe_credentials

    @staticmethod
    def _target(row: dict[str, object]) -> ApimTarget:
        return ApimTarget.model_validate(
            {name: row[name] for name in ApimTarget.model_fields}
        )

    @staticmethod
    def _deployment(row: dict[str, object]) -> GatewayDeployment:
        return GatewayDeployment.model_validate(
            {name: row[name] for name in GatewayDeployment.model_fields if name in row}
        )

    def resolve(
        self, gateway_profile_id: UUID, *, include_probe_credentials: bool = True,
    ) -> ApimTargetClientConfig:
        settings = resolve_apim_target_settings(self._repository, self._settings)
        row = self._repository.get_apim_target(gateway_profile_id)
        if row is None:
            raise PolicyCompilationError("APIM target metadata is unavailable")
        target = self._target(row)
        if target.gateway_profile_id != gateway_profile_id:
            raise PolicyCompilationError("Resolved APIM target identity does not match the request")
        if target.drift_state is ApimTargetDriftState.DRIFTED:
            raise PolicyCompilationError("APIM target identity is drifted")
        if target.management_auth_profile_ref != "system_managed_identity":
            raise PolicyCompilationError(
                "APIM target management authentication profile is not supported"
            )
        deployments = [
            self._deployment(dict(item))
            for item in self._repository.list_gateway_deployments(gateway_profile_id)
        ]
        managed = [
            deployment
            for deployment in deployments
            if deployment.kind is GatewayDeploymentKind.MANAGED
            and deployment.retired_at is None
        ]
        if len(managed) != 1:
            raise PolicyCompilationError(
                "APIM target requires exactly one active managed Gateway deployment"
            )
        deployment = managed[0]
        if (
            deployment.declared_state is not GatewayDeclaredState.PRESENT
            or deployment.reachability_state is not GatewayReachabilityState.REACHABLE
            or deployment.endpoint_url is None
        ):
            raise PolicyCompilationError(
                "APIM target managed Gateway is not declared and reachable"
            )
        probe_subscription_id = (
            target.probe_subscription_id or settings.apim_probe_subscription_id
        )
        identity = {
            "gateway_profile_id": str(target.gateway_profile_id),
            "arm_resource_id": target.arm_resource_id.casefold(),
            "tenant_id": str(target.tenant_id),
            "subscription_id": str(target.subscription_id),
            "resource_group": target.resource_group.casefold(),
            "service_name": target.service_name.casefold(),
            "api_id": target.api_id.casefold(),
            "api_path": target.api_path,
            "apim_principal_id": (
                str(target.principal_id) if target.principal_id is not None else None
            ),
            "management_auth_profile_ref": target.management_auth_profile_ref,
            "probe_subscription_id": probe_subscription_id,
            "probe_secret_ref": (
                str(target.probe_secret_ref)
                if target.probe_secret_ref is not None
                else None
            ),
            "managed_gateway_id": deployment.native_gateway_id.casefold(),
            "managed_gateway_url": str(deployment.endpoint_url).rstrip("/"),
        }
        legacy_target = (
            settings.apim_legacy_target_compatibility_enabled
            and target.gateway_profile_id == settings.apim_gateway_profile_id
        )
        if legacy_target and any((
            (
                str(target.subscription_id), target.resource_group.casefold(),
                target.service_name.casefold(), target.api_id.casefold(),
            ) != settings.legacy_apim_identity,
            str(target.principal_id) != str(settings.apim_principal_id),
            str(deployment.endpoint_url).rstrip("/")
            != str(settings.apim_gateway_url).rstrip("/"),
        )):
            raise PolicyCompilationError("Legacy APIM target must match the configured identity")
        return _target_client_config(
            settings,
            gateway_profile_id=target.gateway_profile_id,
            target_identity_sha256=_identity_sha256(identity),
            enforce_identity_snapshot=not legacy_target,
            management_auth_profile_ref=target.management_auth_profile_ref,
            azure_subscription_id=str(target.subscription_id),
            apim_resource_group=target.resource_group,
            apim_service_name=target.service_name,
            apim_api_id=target.api_id,
            apim_gateway_url=str(deployment.endpoint_url).rstrip("/"),
            apim_probe_subscription_key=(
                self._probe_credentials.resolve(target) if include_probe_credentials else None
            ),
            apim_probe_subscription_id=probe_subscription_id,
            apim_principal_id=str(target.principal_id) if target.principal_id else None,
        )


class AzureApimPublisherClientResolver(ApimPublisherClientResolver):
    def __init__(
        self,
        config_resolver: ApimTargetClientConfigResolver,
        builder: Callable[[ApimTargetClientConfig], ApimPublisherClient] | None = None,
    ) -> None:
        self._config_resolver = config_resolver
        self._builder = builder or AzureApimPublisherClient
        self._clients: dict[tuple[UUID, str, bool], ApimPublisherClient] = {}

    def resolve(
        self, gateway_profile_id: UUID, *, include_probe_credentials: bool = True,
    ) -> ResolvedApimPublisherClient:
        config = self._config_resolver.resolve(
            gateway_profile_id, include_probe_credentials=include_probe_credentials,
        )
        if config.gateway_profile_id != gateway_profile_id:
            raise PolicyCompilationError("APIM client resolver returned another target")
        key = (gateway_profile_id, config.target_identity_sha256, include_probe_credentials)
        client = self._clients.get(key)
        if client is None:
            client = self._builder(config)
            self._clients[key] = client
        return ResolvedApimPublisherClient(
            gateway_profile_id=gateway_profile_id,
            target_identity_sha256=config.target_identity_sha256,
            enforce_identity_snapshot=config.enforce_identity_snapshot,
            client=client,
            usage_observer=(
                config.apim_usage_observer_url, config.apim_usage_observer_key_named_value,
            ),
        )


class AzureApimGatewayManagementClientResolver(AzureApimPublisherClientResolver):
    def resolve(
        self, gateway_profile_id: UUID, *, include_probe_credentials: bool = False,
    ) -> ResolvedApimPublisherClient:
        return super().resolve(gateway_profile_id, include_probe_credentials=False)


class AzureApimSubscriptionKeyClientResolver(ApimSubscriptionKeyClientResolver):
    def __init__(
        self,
        config_resolver: ApimTargetClientConfigResolver,
        builder: Callable[[ApimTargetClientConfig], ApimSubscriptionKeyClient]
        | None = None,
    ) -> None:
        self._config_resolver = config_resolver
        self._builder = builder or AzureApimSubscriptionKeyClient
        self._clients: dict[tuple[UUID, str], ApimSubscriptionKeyClient] = {}

    def resolve(self, gateway_profile_id: UUID) -> ApimSubscriptionKeyClient:
        config = self._config_resolver.resolve(gateway_profile_id)
        if config.gateway_profile_id != gateway_profile_id:
            raise PolicyCompilationError("APIM key client resolver returned another target")
        key = (gateway_profile_id, config.target_identity_sha256)
        client = self._clients.get(key)
        if client is None:
            client = self._builder(config)
            self._clients[key] = client
        return client


def apim_target_client_config_resolver(
    repository: QueryRepository,
    settings: Settings,
    probe_credentials: TargetProbeCredentialResolver | None = None,
) -> ApimTargetClientConfigResolver:
    if not settings.apim_target_registry_enabled:
        return LegacySettingsApimTargetClientConfigResolver(settings)
    return RepositoryApimTargetClientConfigResolver(
        repository,
        settings,
        probe_credentials or AzureApimTargetProbeCredentialResolver(),
    )
