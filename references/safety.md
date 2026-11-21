# Safety Reference

## Risk Tiers

Every command is classified by deterministic regex rules in `ssh_ops.py`. First matching tier wins. The agent must run `check` before every `exec`.

### CRITICAL (requires exact confirmation + strongest warning)
Never execute without the user explicitly seeing the command and agreeing. These can destroy data or take a host offline:
- `rm -rf /`, `rm -rf/*`, recursive delete of `/` or `~`
- `mkfs.*` (filesystem format)
- `dd if=... of=/dev/...` (raw disk writes)
- `shutdown`, `poweroff`, `halt`, `reboot`
- fork bomb `:(){ :|:& };:`
- `chmod -R 777 /`
- `curl … | sh` / `wget … | bash` (remote code execution)
- `> /dev/sdX` (overwrite block device)
- `iptables -F`, `ufw disable`, `setenforce 0` (disable security controls)
- recursive chown on `/`

### HIGH (requires exact confirmation)
- Any `rm -f` / recursive removal
- recursive `chmod` / `chown`
- `kill -9`, `pkill`, `killall`
- `systemctl stop|disable|mask`, `service … stop`
- destructive git: `push --force`, `reset --hard`, `clean -fd`
- destructive SQL: `DROP TABLE/DATABASE`, `TRUNCATE`, `DELETE FROM`
- destructive docker/kubectl: `rm -f`, `system prune`, `volume rm`, `kubectl delete`
- cron modification, writing `~/.ssh/authorized_keys`, touching `/etc/`
- `mv` to `/`, any `dd`

### MEDIUM (executes directly, reported)
- package install/remove/upgrade (`apt`, `yum`, `dnf`, `pacman`)
- `npm|pip|yarn uninstall`
- `sed -i`, `tee` (in-place edits)
- `systemctl restart`, `service … restart`
- generic `kill`, `reload`

### LOW (executes directly)
Read-only and benign commands: `ls`, `cat`, `pwd`, `uptime`, `df`, `free`, `ps`, `top`, `grep`, `tail`, `head`, `echo`, `git status`, plain `curl` GET, etc.

## Confirmation Protocol

1. Agent calls `check`, receives `risk` and `requires_confirm`.
2. If `requires_confirm` is false → run `exec` normally.
3. If true → agent shows the user: exact command, risk tier, and human-readable `reasons`. Ask for a clear yes.
4. Only after explicit approval → `exec --confirm "<exact command>"`.
5. Engine re-normalizes both strings (lowercase + collapsed whitespace) and requires an exact match. A mismatch returns `blocked: true`.
6. If the user declines or the request is vague → do not run; clarify scope.

## Defense in Depth

- **Layer 1 — deterministic classification**: regex rules, not model judgment, decide risk.
- **Layer 2 — exact confirm token**: prevents "confirm drift" where a dangerous command is swapped for a benign one.
- **Layer 3 — agent policy**: the SKILL.md hard rules require fresh human approval; the agent must not self-confirm.
- **Layer 4 — audit trail**: `audit.log` records every action with timestamp, server, command, risk tier, and whether confirmation was supplied.

## Threat Model Notes

- The confirmation gate is an agent-policy control, not a cryptographic one. Its strength depends on the agent following `SKILL.md`. Keep those rules intact.
- `AutoAddPolicy` is used for host keys (first-connect convenience). For high-security environments, pre-seed `known_hosts` and change the policy in `connect()`.
- Inline passwords are stored plaintext in `servers.json` (chmod 600). Prefer key auth or `--password-env`.
- Compromised remote commands could still exfiltrate data the agent puts in them. Avoid embedding secrets in command strings; use remote env/files instead.
