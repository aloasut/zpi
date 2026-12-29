# Zpi ACP v1 (`--mode acp`)

Zpi's `--mode acp` speaks the Agent Client Protocol v1 over stdio NDJSON. This
note covers the session modes, Plan Mode approval, and the read-only mode added
on top of the baseline ACP surface (model selection, streaming updates, session
load, permissions, and slash commands).

## Session modes

`session/new` and `session/load` return `modes.availableModes` and a
`mode`-category `configOptions` entry. Both `session/set_mode` and
`session/set_config_option` (`configId: "mode"`) accept every id below and emit
`current_mode_update`. A new or loaded session always starts in `default`.

| Mode id | Name | Tools | Notes |
| --- | --- | --- | --- |
| `default` | Default | All selected tools | Subject to `--security` and OS sandbox policy |
| `plan` | Plan | `read`, `grep`, `find`, `ls`, `get_content`, `web_fetch`, `todo`, `ask_user`, `exit_plan` (with plan approval) | Planning only; `exit_plan` presents the plan for approval |
| `read-only` | Read-only | `read`, `grep`, `find`, `ls`, `web_fetch`, `web_search`, `get_content`, `context_search`, `context_read` (when enabled) | No writes, shell, `todo`, `ask_user`, `exit_plan`, subagents, code mode, MCP, or skill tools |

Entering `read-only` also narrows the OS sandbox to `read-only` when a sandbox
backend is available, restoring the previous sandbox mode (and full-access
state) when leaving the mode. Attempts to call a write or exec tool while in
`plan` or `read-only` fail closed through the tool gate. While `read-only` is
active, `/plan` does not change modes; `/plan status` and other `/plan` forms
report that the session must switch to `default` with `session/set_mode` before
using Plan Mode.

## Plan Mode approval (`ExitPlanMode`)

`exit_plan` is advertised only in `plan` mode, and only while a plan approval
callback is registered. ACP prompts register one; `--unattended` installs an
auto-approving callback at startup. Interactive TUI, print, JSON, and RPC
sessions without `--unattended` have no approval callback, so their plan mode
omits `exit_plan`. Its schema is:

```json
{"type":"object","properties":{"plan":{"type":"string","minLength":1,"maxLength":65536}},"required":["plan"],"additionalProperties":false}
```

When the model calls `exit_plan`, zpi sends `session/request_permission`:

```json
{
  "jsonrpc": "2.0",
  "id": "perm-1",
  "method": "session/request_permission",
  "params": {
    "sessionId": "/path/to/session.jsonl",
    "toolCall": {
      "toolCallId": "perm-1",
      "title": "ExitPlanMode",
      "kind": "switch_mode",
      "status": "pending",
      "content": [{"type": "content", "content": {"type": "text", "text": "<plan>"}}],
      "rawInput": {"plan": "<plan>"}
    },
    "options": [
      {"optionId": "plan_approve", "name": "Approve plan", "kind": "allow_once"},
      {"optionId": "plan_reject", "name": "Reject plan", "kind": "reject_once"}
    ]
  }
}
```

The client replies with a standard JSON-RPC result:

```json
{"jsonrpc":"2.0","id":"perm-1","result":{"outcome":{"outcome":"selected","optionId":"plan_approve"}}}
```

- `plan_approve`: the tool succeeds (`Plan approved...`), the session switches
  to `default`, and zpi emits `current_mode_update` with `currentModeId:
  "default"`. A later `session/set_mode {"modeId":"default"}` is idempotent.
- `plan_reject`, cancellation, timeout, or any other option: the tool fails and
  the session stays in `plan`.
- `--security secure` capability prompts still use
  `session/request_permission` with capability titles (for example
  `filesystem_write`); clients distinguish plan approval by
  `toolCall.title == "ExitPlanMode"`.
- Non-ACP sessions without an approval callback (interactive TUI, print, JSON,
  RPC) do not advertise `exit_plan` in `plan` mode, so the model cannot call it.
- Under `--unattended`, an auto-approving callback is installed at startup, so
  `exit_plan` is advertised in `plan` mode and never blocks or sends
  `session/request_permission`. After the tool's normal policy authorization it
  auto-approves, switches to `default`, emits `current_mode_update` with
  `currentModeId: "default"`, and (when `--audit-log` is configured) records an
  authorization event with `reason: "unattended-plan-approved"`.

Clients that parse Plan Mode requests the Kimi/Antumi way can read the plan text
from the first `content` text block (or `rawInput.plan`, which carries the same
text) and match options whose `optionId` starts with `plan_`.

## Unattended permission policy

`--unattended` requires a headless mode (including `--mode acp`) and disables
all interactive waiting. The server never sends `session/request_permission`
for capability grants, unsandboxed bash escalation, or plan approval.

| Invocation | Behavior | Audit (`--audit-log`) |
| --- | --- | --- |
| `--unattended --security compatibility` | Requires an active OS sandbox (`workspace-write` default; fails closed without a backend) with strict confinement. Sandboxed tools run. A sandbox-escape request (`bash` with `unsandboxed: true`) or out-of-workspace file operation auto-denies and fail-stops. No policy file; audit optional. | Records compatibility allows (`compatibility-implicit-allow`), `unattended-escalation-denied` denials, and operation `denied`/`failed` outcomes. |
| `--unattended --security secure --security-policy PATH --audit-log PATH` | Requires the explicit private policy, audit log, sandbox, and strict env. Policy allows run; missing/denied grants auto-deny and fail-stop with `missing-grant` / `explicit-deny`. | Full authorization/operation trail. |
| `--unattended --full-access` | Both flags must be explicit. Compatibility security with sandbox off and inherited child env; tools run without approval. | Optional; records compatibility allows. |

Fail-stop over ACP: the worker stops immediately after the denial (a denied
tool is not executed and later tool calls in that turn do not run, including
bridged `zpi.call(...)` tools inside `code_exec`). The client receives
`session/update` `agent_message_chunk` text `Turn failed: <error>` followed by
the `session/prompt` response with `stopReason: "refusal"`; `<error>` is
`CapabilityDenied` for a policy denial or auto-denied escalation, and the
original error name (`PathOutsideWorkspace`, `SandboxWriteDenied`) for a
workspace or sandbox boundary violation. No permission request is pending and
the process stays ready for subsequent requests. Interactive TUI sessions
reject `--unattended`.
