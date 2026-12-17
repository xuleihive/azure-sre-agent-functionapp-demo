from __future__ import annotations

import hashlib
import json
import re

from ..domain.budget_delegation import BudgetDelegationTrust
from ..domain.gateway_targets import ApimOnboardingConfiguration, ApimOnboardingRequest
from .apim_budget_execution import budget_execution_fence, compose_budget_execution_parent
from .apim_control_plane_contract import PolicyCompilationError
from .apim_policy_components import parse_policy, serialize_policy, validate_parent_policy


def onboarding_logger_id(request: ApimOnboardingRequest) -> str:
    return f"{request.api_id}-usage"


def onboarding_policy_configuration_digest(
    configuration: ApimOnboardingConfiguration,
    canonical_parent: str,
) -> str:
    payload = {
        "version": 1,
        "configuration": configuration.model_dump(mode="json"),
        "canonical_parent_sha256": hashlib.sha256(
            onboarding_canonical_parent(canonical_parent, "turnstile-onboarding").encode()
        ).hexdigest(),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def onboarding_canonical_parent(
    canonical_parent: str, api_id: str, *, delegation: BudgetDelegationTrust | None = None,
) -> str:
    source = compose_budget_execution_parent(
        canonical_parent, canonical_parent, enabled=True, delegation=delegation,
    )
    root = parse_policy(source)
    inbound = root.find("inbound")
    if inbound is None:
        raise PolicyCompilationError("APIM initialization requires an inbound policy")
    base = inbound.find("base")
    if base is None:
        raise PolicyCompilationError("APIM initialization must preserve policy inheritance")
    inbound.insert(list(inbound).index(base) + 1, budget_execution_fence([api_id]))
    return serialize_policy(root)


def render_onboarding_parent(
    request: ApimOnboardingRequest,
    configuration: ApimOnboardingConfiguration,
    canonical_parent: str,
) -> str:
    ledger = configuration.ledger_table_resource_id.split("/")
    ledger_endpoint = f"https://{ledger[8]}.table.core.windows.net"
    canonical = onboarding_canonical_parent(canonical_parent, request.api_id)
    root = parse_policy(canonical)

    def quoted_text(value: str) -> str:
        return json.dumps(value, ensure_ascii=True)[1:-1]

    values = {
        "__GATEWAY_PROFILE_ID__": str(request.gateway_profile_id),
        "__LOGGER_ID__": onboarding_logger_id(request),
        "__EMPLOYEE_TENANT_ID__": str(configuration.employee_tenant_id),
        "__EMPLOYEE_CLIENT_ID__": str(configuration.employee_client_id),
        "__EMPLOYEE_AUDIENCE__": quoted_text(configuration.employee_audience),
        "__EMPLOYEE_ORG_ID__": quoted_text(configuration.organization_id),
        "__EMPLOYEE_ORG_NAME__": quoted_text(configuration.organization_name),
        "__EMPLOYEE_TOKENS_PER_MINUTE__": str(configuration.employee_tokens_per_minute),
        "__TOKENS_PER_MINUTE__": str(configuration.employee_tokens_per_minute),
        "__DEFAULT_MAX_OUTPUT_TOKENS__": str(configuration.default_max_output_tokens),
        "__LEDGER_TABLE_ENDPOINT__": ledger_endpoint,
        "__LEDGER_TABLE_NAME__": ledger[-1],
        "__EMPLOYEE_DEPARTMENT_MAP__": quoted_text(json.dumps(configuration.department_map)),
        "__EMPLOYEE_CLIENT_MAP__": quoted_text(json.dumps(configuration.client_map)),
        "__EMPLOYEE_SURFACE_MAP__": quoted_text(json.dumps(
            configuration.model_dump(mode="json")["surface_map"]
        )),
        "__SUBSCRIPTION_AGENT_MAP__": "{}",
        "__LEGACY_PROVIDER_ROUTING__": "",
        "__USAGE_OBSERVER_HEADERS__": "",
    }
    placeholder = re.compile(r"__[A-Z][A-Z0-9_]*__")

    def bind(text: str) -> str:
        def replacement(match: re.Match[str]) -> str:
            name = match.group()
            if name not in values:
                raise PolicyCompilationError(f"Unsupported onboarding policy parameter: {name}")
            return values[name]

        return placeholder.sub(replacement, text)

    for node in root.iter():
        for name, value in node.attrib.items():
            node.set(name, bind(value))
        if node.text:
            node.text = bind(node.text)
        if node.tail:
            node.tail = bind(node.tail)
    rendered = serialize_policy(root)
    validate_parent_policy(rendered, canonical)
    return rendered
