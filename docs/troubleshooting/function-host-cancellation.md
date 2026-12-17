# Function host cancellation: read-only triage

Use this guide when an Azure Functions invocation fails near a worker-channel or host-shutdown event. A correlated shutdown explains how an invocation was interrupted, not why the shutdown began. Do not treat an exception type, a nearby deployment, or a missing log row as a root-cause verdict.

## Reconstruct the invocation

1. Choose a bounded UTC window and locate the failed invocation in Application Insights requests. Record its function name, `operation_Id`, request span `id`, `cloud_RoleInstance`, start timestamp, `duration` (milliseconds), success flag, and recorded result code. A recorded result code of `0` is not an HTTP status code.
2. Query exceptions by the same `operation_Id`, then check `operation_ParentId` against the request span `id` and compare instance identifiers. Duplicate exception records sharing an invocation are not separate failed invocations. Keep exception type distinct from its sanitized message classification; a timeout-named exception alone does not prove that a configured execution deadline elapsed.
3. Query traces for the invocation and host/worker shutdown traces on the **same instance**. Separately search the same bounded window across **all instances of the app** for replacement/startup traces; a new instance alone does not identify the shutdown trigger. Lifecycle traces may have an empty `operation_Id`, so an operation-only filter will miss them. Extract precise UTC timestamps (for example, `tostring(timestamp)`), log category and event class; do not copy full messages, request bodies, URLs or credentials into a report. Order events by observed timestamps while allowing for telemetry gaps and clock/recording differences. Request end time derived from start plus duration is an estimate, not a separately logged lifecycle event.
4. Query dependencies for the same operation, reporting duration, category and success only when records exist. Check that the dependency table contains data in a broader comparable window before interpreting an empty result. Missing dependency spans do not prove that database or storage calls did not occur.

## Test competing explanations

| Explanation | Evidence needed to support it | What does **not** establish it |
| --- | --- | --- |
| Function execution deadline | Effective timeout in the deployed host configuration, any environment overrides and hosting-plan limits, plus a host deadline-expiry record for this invocation. | Exception class name or invocation duration alone. |
| Worker interruption or crash | Channel-close/abort record tied to the request and instance; for a **crash** claim, worker exit code, crash/OOM diagnostics or an equivalent process-failure record. | A shutdown message alone: orderly host shutdown can also close a worker channel. |
| Host lifecycle change | Same-instance host stop and listener teardown; search app-wide for replacement/startup records grouped by instance. To name the **trigger**, correlate scale-controller decisions, platform maintenance, deployment or restart evidence. | A nearby stop/start event alone, or an empty management Activity Log. |
| Downstream wait | Operation-linked dependency durations, database lock/connection waits or storage diagnostics aligned with the failure. | A possible call in source code with no evidence that the invocation reached it. |

Check resource-scoped and plan/configuration Activity Logs for management writes and restart operations; check the hosting plan's own deployment records, particularly the Flex Consumption publish path. Activity Logs do not cover every platform or data-plane lifecycle event. Review available resource-health history and instance-count metrics, including minimum and maximum at the finest available resolution. An `Unknown` health result or a stable minute-level instance count cannot rule out brief worker replacement, scale activity or maintenance. If a source is unavailable, explicitly list its coverage or access gap rather than treating it as a negative finding.

## Verified source-code map in this repository

- The [`sync_budget_ledger` timer](../../function_app.py#L179) runs on a five-minute schedule. It creates a repository, calls [`roll_forward_budgets`](../../function_app.py#L201) and [`roll_forward_gateway_application_budgets`](../../function_app.py#L211), and only then checks the [ledger-sync flag and endpoint](../../function_app.py#L220). Its PostgreSQL implementation uses a [transaction and advisory lock](../../turnstile_core/persistence/repository_budgets.py#L328) for the first roll-forward and a [transactional insert](../../turnstile_core/persistence/repository_applications.py#L1156) for the second. These are *possible* wait points, not proof that a particular invocation waited there.
- Once ledger sync is enabled, this path constructs a [`TableStorageLedger`](../../function_app.py#L238) without a timeout argument. That client's [default HTTP timeout is 10 seconds](../../turnstile_core/integrations/ledger.py#L218). The explicit two-second `AtomicTableLedger` timeouts in [other entry points](../../function_app.py#L59) do **not** apply to this timer path.
- The exported [host configuration](../../host.json) does not explicitly set `functionTimeout`; it does enable Application Insights sampling and exclude Request telemetry from that sampling configuration. Neither fact establishes the *effective* host timeout or complete dependency instrumentation in a running environment.

This repository is a deployment-package source snapshot. Its Git commit and exported configuration do not establish which package, settings or hosting state were active for a historical invocation. Match a historical invocation to deployment metadata and effective configuration before applying these source observations to it.

## Report the result

Separate **observed event and scope**, **supported proximal failure mechanism**, **hypothesized upstream trigger**, **disconfirming evidence**, and **missing records**. If the worker channel closed during a failed invocation but no scale, deployment, maintenance, timeout-expiry or crash record identifies the initiator, report: *shutdown-associated abort; initiating cause undetermined*. Do not claim recovery without post-event health and traffic evidence.
