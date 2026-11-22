---
name: ssh-ops
description: Operate remote Linux/Unix servers over SSH through natural conversation — execute commands, upload/download files, manage multiple named servers, with dangerous-command interception and mandatory confirmation. Use when the user asks to check a server, run a remote command, deploy or fetch a file, inspect logs, restart a service, or generally "operate the server" in chat. Do NOT use for local machine commands.
agent_created: true
---

# SSH Ops

## When to use (and when not to)

Use this skill **only when the work actually involves a remote Linux/Unix server**: running a remote command, deploying or fetching a file, inspecting logs, restarting a service, or diagnosing a server problem. In a multi-skill workflow (e.g. project-manager / orchestrator), invoke it only when that stage has real server work — remote deployment, file transfer, or host inspection. Skipping it when there is no server involved is the correct decision. Do **not** call it just to make every skill in a pipeline "get used".

Do not use it for local-machine commands, content writing, document editing, or anything that can be done on the current host without SSH.

## Overview

This skill turns natural-language requests into safe, audited SSH operations against the user's remote servers. It provides a single Python engine (`scripts/ssh_ops.py`) that classifies command risk, refuses dangerous operations without exact confirmation, and logs every action. The agent's job is to translate the user's intent into engine calls and to gate high-risk actions behind explicit human approval.

## Prerequisites

- Python 3 with `paramiko` installed. If an import error appears, install with `python -m pip install paramiko` and inform the user.
- At least one server registered (see First-Time Setup).

All engine commands emit one JSON object on stdout. Check the `ok` field before reporting success. Engine path convention below uses `<ENGINE>` = `scripts/ssh_ops.py` relative to this skill directory; always invoke with the skill directory as working directory or an absolute path.

## Core Workflow

### Step 1 — Understand intent and identify the target

Map the user's request to one of: run a command, upload a file, download a file, manage server aliases, diagnose a problem. Determine which server alias to use. If ambiguous and more than one server exists, ask the user which one.

### Step 2 — Register a server (first-time setup)

When no servers are configured, or the user wants to add one, gather host / port / user / auth type and run:

```bash
# Key authentication (recommended)
python <ENGINE> server add --name <alias> --host <ip> --port 22 --user <user> --auth key --key-path <path>

# Password authentication — prefer an environment variable over inline password
python <ENGINE> server add --name <alias> --host <ip> --user <user> --auth password --password-env SSH_PW_<ALIAS>
```

Warn the user that inline `--password` is stored in plaintext; recommend `--password-env` or key auth. Verify with `python <ENGINE> server test --name <alias>`.

### Step 3 — Classify before executing (MANDATORY for every command)

Before running any command, call:

```bash
python <ENGINE> check --command "<the exact command>"
```

Read the returned `risk` (`low` / `medium` / `high` / `critical`) and `requires_confirm`.

### Step 4 — Execute with the correct safety gate

- **low / medium**: execute directly.
  ```bash
  python <ENGINE> exec --server <alias> --command "<command>"
  ```
- **high / critical**: you MUST first show the user the exact command, explain the risk and `reasons`, and get an explicit "yes/go ahead". Only then execute with an exact confirmation string:
  ```bash
  python <ENGINE> exec --server <alias> --command "<command>" --confirm "<command>"
  ```
  The `--confirm` value must be character-for-character the same command. Never fabricate, shorten, or paraphrase it. Never supply `--confirm` without the user's explicit approval — even if the user previously approved a similar action.

Report `stdout`, `stderr`, and `exit_code` back to the user concisely. For diagnostic tasks, interpret the output rather than dumping it raw.

### Step 5 — File transfer

```bash
python <ENGINE> upload   --server <alias> --local <local_path> --remote <remote_path>
python <ENGINE> download --server <alias> --remote <remote_path> --local <local_path>
```

Transfers targeting sensitive system paths (`/etc/`, `~/.ssh/`, `/root/`, cron, `/bin/`, `/sbin/`, `/boot/`) are classified `high` and require the same confirmation gate as Step 4.

## Safety Rules (NON-NEGOTIABLE)

1. Never run `check` and skip it for "obvious" commands — classification is deterministic and always runs first.
2. Never execute a `high`/`critical` command without a fresh, explicit user confirmation in the current turn.
3. Never write the `--confirm` text yourself from a guess; copy the exact command string.
4. If the engine returns `blocked: true`, stop and explain to the user why; do not try to bypass with reworded commands.
5. Never disable, edit, or delete the audit log (`audit.log`) or the safety rules in `ssh_ops.py`.
6. When a request is destructive and the user's instruction is vague (e.g. "clean up the server"), ask for the exact scope before classifying and confirming.
7. Prefer read-only inspection commands first when diagnosing. Do not escalate to a restart/kill/delete unless the user asks or it is clearly required and confirmed.
8. Every action is audit-logged with timestamp, server, command, risk, and confirmation status. Mention this to the user only if relevant.

## 执行回执（部署归档要用）

每次 `exec` / `upload` / `download` 之后，给调用方一份**结构化回执**，而不是一段"已完成"：

```text
server: prod-app-01   risk: medium   confirmed: no
command: systemctl restart app
exit: 0   time: 2027-01-18 22:14:03
stdout(尾3行): ...
判读: 成功｜需人工确认｜失败（原因）
```

三条要求：

1. **命令原文照抄**，包括参数。回滚时要靠它复原现场。
2. **退出码与关键输出片段都要有**，只给退出码看不出业务是否正常。
3. **一次部署跨多条命令时，按顺序累计，最后一次交完整回执**，不要挑成功的那几条报。

这份回执是 `06-build/release-record.md` 里「操作与结果」「冒烟证据」两节的原始材料。**不要把它润色成"部署成功"**——没跑通的步骤要原样留下，那正是复盘和回滚的依据。

## 与部署流程的分工

| | 负责 |
|---|---|
| 部署技能（`deployment`） | 发布方式、部署前检查、三层冒烟标准、回滚判定 |
| 本技能（`ssh-ops`） | 实际执行、风险分级与拦截、强制确认、审计留痕 |

**高风险动作（生产发布、删数据、改系统配置）永远要用户当轮明确确认**，任何上层流程都不能替人点头——包括"项目流程已经批准上线"这种说法。批准上线 ≠ 批准这条命令。

---

## Common Task Recipes

- **Check server health**: `exec` with `uptime && df -h && free -h && systemctl is-failed --failed` (low risk).
- **Read logs**: `exec` with `journalctl -u <service> -n 100 --no-pager` or `tail -n 100 <path>`.
- **Restart a service**: `check` → `systemctl restart <svc>` is `medium` → execute; if user asks to stop/disable, that is `high` → confirm.
- **Deploy a file**: `upload` to a non-sensitive path (low), then `exec` to move/chmod if needed (confirm if high).
- **Inspect then act**: always separate the read-only diagnosis from the mutating action, and confirm the latter.

## References

- `references/safety.md` — full risk-tier tables, confirmation protocol, and threat model notes.
- `references/usage.md` — complete command/flag reference and authentication setup details.
