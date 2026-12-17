from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID


def _program_migration_manifest(
    previous_row: Mapping[str, Any] | None, desired_spec: Mapping[str, Any], digest: str,
    requested: Mapping[str, Any],
) -> dict[str, Any]:
    from ..domain.control_plane import (
        GatewayPublication,
        GatewayReleaseSpec,
        program_migration_spec_matches,
    )
    from ..domain.storage_routes import ProgramIdentity, canonical_document, document_digest

    if previous_row is None or set(requested) != {"fixed_route_migration"}:
        raise ValueError("Program migration requires an existing release and exact manifest")
    previous = GatewayPublication.model_validate(previous_row)
    migration = requested["fixed_route_migration"]
    if not isinstance(migration, dict) or set(migration) - {"known_unavailable_bindings"} != {
        "version", "request_id", "previous_publication_id", "previous_revision",
        "previous_spec_sha256", "previous_policy_sha256", "installation",
    }:
        raise ValueError("Program migration descriptor fields are invalid")
    program = ProgramIdentity.model_validate_json(
        canonical_document(migration["installation"]["program"]),
    )
    known_unavailable = migration.get("known_unavailable_bindings", {})
    previous_bindings = {binding.model.model_key: document_digest(binding)
                         for binding in previous.desired_spec.bindings}
    if not isinstance(known_unavailable, dict) or any(
        previous_bindings.get(alias) != digest for alias, digest in known_unavailable.items()
    ):
        raise ValueError("Known unavailable upstream binding changed")
    candidate = GatewayReleaseSpec.model_validate(desired_spec)
    expected = candidate.model_dump(mode="json")
    if (
        type(migration["version"]) is not int or migration["version"] != 1
        or str(UUID(str(migration["request_id"]))) != migration["request_id"]
        or migration["previous_publication_id"] != str(previous.id)
        or migration["previous_revision"] != previous.apim_revision
        or migration["previous_spec_sha256"] != previous.desired_spec_sha256
        or migration["previous_policy_sha256"] != previous.policy_sha256
        or previous.status.value != "active" or not previous.desired_spec.bindings
        or program.scope.target_id != str(previous.gateway_profile_id)
        or program.scope.gateway_id != "managed" or program.api_revision == previous.apim_revision
        or "fixed_route_program" in previous.resource_manifest
        or not program_migration_spec_matches(previous.desired_spec, candidate)
        or digest != document_digest({"fixed_route_migration": migration, "desired_spec": expected})
    ):
        raise ValueError("Program migration cannot change its previous release or model routes")
    return deepcopy(dict(requested))


def _require_program_migration_activation(
    publication: Mapping[str, Any], previous: Mapping[str, Any] | None,
) -> None:
    from ..domain.storage_routes import (
        ActiveRouteHead,
        RoutePublicationTask,
        RouteTransitionReceipt,
        canonical_document,
        document_digest,
    )

    manifest = publication.get("resource_manifest") or {}
    migration = manifest.get("fixed_route_migration")
    activation = manifest.get("route_activation")
    task_record = manifest.get("route_configuration")
    if (
        not isinstance(migration, dict) or not isinstance(activation, dict)
        or not isinstance(task_record, dict)
    ):
        raise ValueError("Program migration activation confirmation is incomplete")
    _program_migration_manifest(
        previous, publication["desired_spec"], publication["desired_spec_sha256"],
        {"fixed_route_migration": migration},
    )
    task = RoutePublicationTask.model_validate_json(canonical_document(task_record))
    task.require_publication(
        str(publication["id"]), str(publication["base_release_id"]),
        publication["desired_spec_sha256"], str(publication["gateway_profile_id"]),
    )
    expected = {
        "version": 1, "previous_revision": migration["previous_revision"],
        "revision": task.plan.program.api_revision,
        "release_name": "fixed-program-" + migration["request_id"], "outcome": "confirmed",
        "context_sha256": document_digest({
            "migration": migration, "task": task.context_sha256,
            "publication_id": str(publication["id"]),
        }),
    }
    intent = activation.get("intent")
    if (
        publication["status"] != "promoting"
        or migration["request_id"] != str(publication["id"])
        or manifest.get("route_program_promotion") != expected
        or activation.get("outcome") != "confirmed" or not isinstance(intent, dict)
        or task.program_migration_sha256 != document_digest(migration)
        or task.known_unavailable_bindings != migration.get("known_unavailable_bindings", {})
        or manifest.get("fixed_route_program") != migration["installation"]
        or task.plan.program.model_dump(mode="json") != migration["installation"]["program"]
        or publication.get("apim_revision") != task.plan.program.api_revision
        or publication.get("policy_sha256") != task.plan.program.program_sha256
        or intent.get("endpoint") != task.storage_endpoint
        or intent.get("table") != task.storage_table
    ):
        raise ValueError("Program migration activation confirmation changed")
    head = ActiveRouteHead.model_validate_json(canonical_document(intent["head"]))
    receipt = RouteTransitionReceipt.model_validate_json(canonical_document(intent["receipt"]))
    task.plan.snapshot.approval.require_same_configuration(head.approval)
    if (
        receipt.scope != head.approval.scope or receipt.after_sha256 != document_digest(head)
        or receipt.route_version != head.approval.route_version
        or receipt.approval_id != head.approval.approval_id
    ):
        raise ValueError("Program migration activation confirmation receipt changed")


def _configuration_rollback_values(
    operation: Mapping[str, Any], target_row: Mapping[str, Any], prior_row: Mapping[str, Any],
) -> tuple[dict[str, Any], str, dict[str, str]]:
    from ..domain.control_plane import GatewayPublication, GatewayPublicationIntent
    from ..domain.storage_routes import document_digest

    target = GatewayPublication.model_validate(target_row)
    prior = GatewayPublication.model_validate(prior_row)
    confirmation = operation.get("confirmation_sha256")
    installation = target.resource_manifest.get("fixed_route_program")
    if (
        operation.get("operation_kind") != "rollback"
        or operation.get("status") not in {"validating_dependencies", "verifying_readback"}
        or str(operation.get("target_release_id")) != str(target.id)
        or str(operation.get("prior_release_id")) != str(prior.id) or target.id == prior.id
        or str(operation.get("gateway_profile_id")) != str(target.gateway_profile_id)
        or prior.gateway_profile_id != target.gateway_profile_id
        or not isinstance(confirmation, str) or not re.fullmatch(r"[0-9a-f]{64}", confirmation)
        or not isinstance(installation, dict) or not installation
        or installation != prior.resource_manifest.get("fixed_route_program")
    ):
        raise ValueError("Fixed route rollback requires matching releases and confirmation")
    spec = {**target.desired_spec.model_dump(mode="json"), "removed_models": []}
    GatewayPublicationIntent.model_validate({
        "gateway_profile_id": target.gateway_profile_id,
        "publication_kind": "route_reconcile", "desired_spec": spec,
    })
    detail = {
        "operation_id": str(operation["id"]), "target_release_id": str(target.id),
        "prior_release_id": str(prior.id), "confirmation_sha256": confirmation,
    }
    return spec, document_digest({"route_rollback": detail, "desired_spec": spec}), detail


def _validate_gateway_deployment_snapshots(
    gateway_profile_id: UUID,
    desired_spec: Mapping[str, Any],
    deployments: Sequence[Mapping[str, Any]],
) -> None:
    by_id = {str(row["id"]): row for row in deployments}
    for snapshot in desired_spec.get("gateway_deployments") or ():
        current = by_id.get(str(snapshot["deployment_id"]))
        if (
            current is None or current.get("retired_at") is not None
            or str(current["apim_target_id"]) != str(gateway_profile_id)
            or str(current["native_gateway_id"]).casefold()
            != str(snapshot["native_gateway_id"]).casefold()
            or str(current.get("endpoint_url") or "").rstrip("/")
            != str(snapshot["endpoint_url"]).rstrip("/")
        ):
            raise ValueError("Gateway deployment changed before publication; refresh and retry")


def _activation_runtime_config(binding: Mapping[str, Any]) -> dict[str, Any]:
    config = {
        **(binding.get("runtime_config") or {}),
        "path": (
            "/chat/completions"
            if binding["api_format"] == "openai_chat"
            else "/v1/messages"
        ),
        "api_format": binding["api_format"],
        "streaming_mode": binding["streaming_mode"],
        "control_plane_managed": True,
        "backend_url": binding.get("backend_url"),
        "backend_path": binding["backend_path"],
        "auth_strategy": binding["auth_strategy"],
        "named_value_name": binding.get("named_value_name"),
        "key_vault_secret_id": binding.get("key_vault_secret_id"),
        "managed_identity_resource": binding.get("managed_identity_resource"),
    }
    if binding["runtime_brand_key"] != "microsoft_foundry":
        return config
    inference_endpoint = str(config.get("inference_endpoint") or "")
    if inference_endpoint:
        inference = urlsplit(inference_endpoint)
        backend_url = f"{inference.scheme}://{inference.netloc}"
    else:
        backend_url = str(config.get("project_endpoint") or binding.get("backend_url"))
    config.update(
        path="/chat/completions",
        api_format="openai_chat",
        backend_url=backend_url.rstrip("/"),
        backend_path="/openai/v1/chat/completions",
        max_tokens_field="max_completion_tokens",
        supports_temperature=False,
    )
    config.pop("anthropic_version", None)
    if binding["api_format"] == "openai_images":
        config["streaming_mode"] = "native"
    return config


@dataclass(frozen=True)
class UsageFilters:
    organization_id: str | None = None
    department_id: str | None = None
    project_id: str | None = None
    agent_id: str | None = None
    model_id: str | None = None
    user_id: str | None = None
    # The access points a request arrived through, e.g. 'Microsoft Foundry via APIM' or
    # 'GitHub Copilot CLI'. Matched on the display name because token_usage.runtime is the
    # name itself; the registry UUID is never written into telemetry. Several names are
    # accepted because one gateway fronts several runtimes, and "spend through APIM" has to
    # be answerable without inventing a channel column the ingestion path does not produce.
    runtime: tuple[str, ...] | None = None
    status_code: int | None = None
    apim_target_id: UUID | None = None
    gateway_deployment_id: UUID | None = None


CACHE_DIMENSION_FIELDS = {
    "organization": "organization_id",
    "department": "department_id",
    "project": "project_id",
    "agent": "agent_id",
    "user": "user_id",
    "model": "model_id",
    "runtime": "runtime",
}


def cache_scope_for_filters(filters: UsageFilters) -> tuple[str, tuple[str, ...]] | None:
    """Use the bounded APIM metric only for an unfiltered global view."""
    if any(
        (
            filters.organization_id,
            filters.department_id,
            filters.project_id,
            filters.agent_id,
            filters.user_id,
            filters.model_id,
            filters.runtime,
            filters.status_code,
            filters.apim_target_id,
            filters.gateway_deployment_id,
        )
    ):
        return None
    return "global", ("all",)


def cache_distribution_supported(dimension: str, filters: UsageFilters) -> bool:
    del dimension, filters
    return False


class BudgetConstraintViolation(ValueError):
    pass


def attach_charts(
    reports: Sequence[dict[str, Any]], charts: Sequence[Any]
) -> list[dict[str, Any]]:
    """Nest each report's charts under it, preserving the order the rows arrived in.

    Both repositories fetch reports and their charts as two flat result sets, so the
    grouping is shared rather than written twice and allowed to diverge.
    """
    grouped: dict[Any, list[dict[str, Any]]] = {}
    for chart in charts:
        if chart is not None:
            grouped.setdefault(chart["report_id"], []).append(dict(chart))
    return [{**report, "charts": grouped.get(report["id"], [])} for report in reports]


def report_for_viewer(report: Mapping[str, Any], viewer_id: str) -> dict[str, Any]:
    """Expose authenticated creator semantics without leaking the compatibility owner.

    `owner_id` remains in PostgreSQL for the temporarily older production build. New code
    authorizes through `created_by`, and the API keeps its existing `owner_id` field by
    presenting that creator under the old response name.
    """
    row = dict(report)
    creator = str(row.pop("created_by", row["owner_id"]))
    row["owner_id"] = creator
    row["can_manage"] = creator == viewer_id
    return row


def conversation_for_creator(conversation: Mapping[str, Any]) -> dict[str, Any]:
    row = dict(conversation)
    row["owner_id"] = str(row.pop("created_by", row["owner_id"]))
    return row


def model_router_view(router: Mapping[str, Any]) -> dict[str, Any]:
    row = dict(router)
    draft = deepcopy(row.pop("draft_config"))
    published = row.pop("published_config", None)
    row.pop("owner_id", None)
    row.pop("deleted_at", None)
    row["definition"] = draft
    row["has_unpublished_changes"] = published is None or published != draft
    return row


def published_model_router_view(router: Mapping[str, Any]) -> dict[str, Any]:
    row = model_router_view(router)
    row["definition"] = deepcopy(router["published_config"])
    row["has_unpublished_changes"] = router["published_config"] != router["draft_config"]
    return row


def model_router_v3_view(router: Mapping[str, Any]) -> dict[str, Any]:
    row = dict(router)
    draft = deepcopy(row.pop("draft_spec"))
    published = row.pop("published_spec", None)
    plan = row.pop("published_plan", None)
    row.pop("alias", None)
    row.pop("owner_id", None)
    row.pop("deleted_at", None)
    row["spec"] = draft
    row["compiled_plan"] = deepcopy(plan)
    row["has_unpublished_changes"] = published is None or published != draft
    return row


ROUTER_ATTEMPT_USAGE_FIELDS = (
    "input_tokens",
    "cached_tokens",
    "cache_write_tokens",
    "output_tokens",
    "total_tokens",
    "estimated_cost",
)


def enrich_router_attempts(
    attempts: Sequence[Mapping[str, Any]],
    usage_by_request: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    enriched = [dict(item) for item in attempts]
    for index, attempt in enumerate(enriched):
        if attempt.get("attempt_role") is None:
            attempt["attempt_role"] = "candidate"
        if attempt.get("strategy_type") is None:
            attempt["strategy_type"] = "priority"
        if attempt.get("priority") is None and attempt["attempt_role"] == "candidate":
            attempt["priority"] = attempt.get("sequence")
        if (
            attempt.get("decision_basis") is None
            and attempt["attempt_role"] == "candidate"
        ):
            outcome = str(attempt.get("outcome") or "")
            attempt["decision_basis"] = {
                "unavailable": "candidate_unavailable",
                "cost_limit_exceeded": "cost_limit_exceeded",
                "failed": "provider_error",
                "latency_exceeded": "latency_limit_exceeded",
                "succeeded": (
                    "fallback_success" if index > 0 else "highest_priority_success"
                ),
            }.get(outcome)
        usage = usage_by_request.get(str(attempt.get("request_id") or ""))
        if usage is None:
            continue
        for field in ROUTER_ATTEMPT_USAGE_FIELDS:
            if attempt.get(field) is None:
                attempt[field] = usage[field]
    return enriched


def apply_router_totals(row: dict[str, Any], attempts: Sequence[Mapping[str, Any]]) -> None:
    measured = [attempt for attempt in attempts if attempt.get("request_id")]
    if not measured:
        return
    row["prompt_tokens"] = sum(int(item.get("input_tokens") or 0) for item in measured)
    if "cached_tokens" in row:
        row["cached_tokens"] = sum(
            int(item.get("cached_tokens") or 0) for item in measured
        )
    if "cache_write_tokens" in row:
        row["cache_write_tokens"] = sum(
            int(item.get("cache_write_tokens") or 0) for item in measured
        )
    row["completion_tokens"] = sum(
        int(item.get("output_tokens") or 0) for item in measured
    )
    row["total_tokens"] = sum(int(item.get("total_tokens") or 0) for item in measured)
    row["latency_ms"] = sum(int(item.get("latency_ms") or 0) for item in measured)
    row["estimated_cost"] = round(
        sum(float(item.get("estimated_cost") or 0) for item in measured), 8
    )