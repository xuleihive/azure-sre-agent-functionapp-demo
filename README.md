# Azure Functions source for an Azure SRE Agent demo

This repository contains an owner-approved public sample source snapshot recovered
from an Azure Functions deployment package on **2026-12-17**. It provides code
context for an Azure SRE Agent investigation. It is the application being
investigated, **not an implementation of Azure SRE Agent**.

The sample uses Python 3.11 and the Azure Functions Python programming model v2.
It includes shared Turnstile budget and telemetry components.

## What is included

```text
function_app.py       Timer and Event Hub function entry points
host.json             Exported Azure Functions host configuration
requirements.txt      Original package's dependency declarations
turnstile_core/       Shared domain, storage, integration and service code
```

The 102 first-party source files are preserved byte-for-byte from the downloaded
package. Third-party dependencies, caches, Azure application settings, publishing
profiles, credentials and environment-specific export metadata are not included.
The locally reviewed credential-pattern matches contained no credential values;
this is not an exhaustive security assurance.

## Function entry points

| Function | Trigger | Purpose |
| --- | --- | --- |
| `settle_budget_requests` | Timer | Settle pending budget requests and recover outstanding work. |
| `process_usage_events` | Event Hub | Process usage events. |
| `reconcile_stream_usage` | Timer | Reconcile usage information missing from streamed responses. |
| `sync_budget_ledger` | Timer | Roll budgets forward and synchronize the budget ledger. |

This is a recovered source snapshot rather than the original development
repository. It does not contain the original Git history, complete build inputs,
deployment pipeline or environment configuration. `requirements.txt` is preserved
as exported; it is not proof that all runtime dependencies can be recreated from
that file alone. No deployment workflow is configured. Do not deploy this snapshot
over an existing application without reviewing and testing the build.

## 在 Azure SRE Agent 中接入这份代码

1. 在官方 SRE Agent 门户打开需要使用的 Agent。
2. 进入 **Build + configure → Context → Code access**。部分版本显示为
   **Build + setup → Context → Code access**。
3. 选择 GitHub，完成门户提供的账号授权，只选择
   **`xuleihive/azure-sre-agent-functionapp-demo`**。权限以组织策略和门户提示为准。
4. 保存连接，确认仓库已出现在 Code access 中，然后回到原调查会话。
5. 把这份源码与实际 Function App 关联，使用下面的只读问题。使用部署环境中的
   真实资源名，不要让 Agent 从这个仓库推断订阅、凭据或有效应用设置。

```text
请先核实能否读取已接入的
xuleihive/azure-sre-agent-functionapp-demo 仓库。

这是从部署包导出的源码快照。请把它作为代码参考，不能仅凭本仓库的提交时间，
认定它就是故障发生时部署的版本。

围绕原调查中的 sync_budget_ledger：
1. 定位函数入口及主要调用路径，引用仓库文件路径与行号。
2. 检查 host.json 是否显式定义 functionTimeout，说明还需要哪些环境覆盖证据。
3. 沿 sync_budget_ledger 的实际调用路径核对超时和取消设置。
   其他函数的两秒超时设置不能直接归因到这条调用路径。
4. 将代码证据与原操作 ID、UTC 时间窗和运行日志分开列出。
   区分事实、假设和缺失证据，不读取密钥，不修改资源、代码或部署。
```

能引用本仓库中的实际文件与行号，才说明代码读取链路已经验证。代码连接成功本身
不等于根因已被确认，也不授予 Agent 修改业务资源的权限。

## Investigation boundaries

- The exported `host.json` does **not** explicitly define `functionTimeout`.
  An effective environment override or the hosting plan can still affect behavior.
- `sync_budget_ledger` is defined in `function_app.py`. Other entry points in that
  module pass a two-second timeout to a ledger client. Those settings are not
  automatically evidence for a timeout in `sync_budget_ledger`.
- A source snapshot cannot establish which revision and effective configuration
  were active during a historical incident. Correlate deployment records and
  runtime logs separately.
- Missing dependency telemetry does not establish that no dependency calls occurred.
- A query failure, a failed business request and an exception record are distinct
  events. Correlate them using actual operation/span identifiers and timestamps.

## Static validation

All 96 Python files were parsed using Python 3.11 syntax settings without importing
or running them. The original deployment package and the source files were checked
for CRC and hash consistency locally. These checks do not replace application
tests, deployment validation or a security review.

## References

- [Azure SRE Agent: connect source code](https://learn.microsoft.com/azure/sre-agent/connect-source-code)
- [Azure Functions host.json reference](https://learn.microsoft.com/azure/azure-functions/functions-host-json)
- [Azure Functions hosting and execution timeouts](https://learn.microsoft.com/azure/azure-functions/functions-scale)

No license is added or inferred by this snapshot.
