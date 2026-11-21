# Usage Reference

All commands: `python <skill-dir>/scripts/ssh_ops.py <command> ...`
Each call prints exactly one JSON object. `ok: true` means success; on failure `error` explains why. Exit code 0 = success, 1 = failure/blocked.

## Server management

```bash
# Add with SSH key (recommended)
python ssh_ops.py server add --name prod --host 1.2.3.4 --port 22 --user deploy \
  --auth key --key-path ~/.ssh/id_ed25519 --description "production web"

# Key with passphrase (env indirection avoids storing the passphrase)
python ssh_ops.py server add --name prod2 --host host --user root --auth key \
  --key-path ~/.ssh/id_rsa --key-passphrase env:KEY_PASSPHRASE

# Password via environment variable (recommended over inline)
python ssh_ops.py server add --name staging --host 10.0.0.5 --user admin \
  --auth password --password-env SSH_PW_STAGING

# List (passwords/key-passphrases are masked as ***)
python ssh_ops.py server list

# Connectivity probe
python ssh_ops.py server test --name prod --timeout 20

# Remove
python ssh_ops.py server remove --name staging
```

Config lives at `~/.workbuddy/ssh-ops/servers.json` (mode 0600). Override the directory with env `SSH_OPS_HOME`.

## Risk check

```bash
python ssh_ops.py check --command "rm -rf /tmp/build"
# -> {"ok": true, "command": "...", "risk": "high", "reasons": [...], "requires_confirm": true}
```

## Execute

```bash
# Low/medium risk — direct
python ssh_ops.py exec --server prod --command "uptime && df -h"

# With a working directory
python ssh_ops.py exec --server prod --command "git pull" --workdir /srv/app

# High/critical — must pass exact confirmation after user approval
python ssh_ops.py exec --server prod --command "systemctl restart nginx" \
  --confirm "systemctl restart nginx"

# Custom timeout (seconds)
python ssh_ops.py exec --server prod --command "long-task" --timeout 120
```

Response fields: `ok`, `exit_code`, `stdout`, `stderr`. A nonzero `exit_code` sets `ok: false` but `stdout`/`stderr` are still returned — relay them to the user.

## File transfer

```bash
python ssh_ops.py upload   --server prod --local ./app.tar.gz --remote /tmp/app.tar.gz
python ssh_ops.py download --server prod --remote /var/log/app.log --local ./app.log
python ssh_ops.py download --server prod --remote /etc/nginx/nginx.conf --local ./nginx.conf \
  --confirm "transfer to /etc/nginx/nginx.conf"
```

Parent directories of `--local` on download are created automatically. Sensitive remote paths require confirmation.

## Paths

```bash
python ssh_ops.py config
# -> config_path, audit_path, home
```

## Authentication notes

- **key**: `--key-path` is required; paramiko uses it directly. Add `--key-passphrase` (or `env:VAR`) for encrypted keys.
- **password**: provide `--password` (plaintext in config) or `--password-env VAR` (reads `os.environ[VAR]` at connect time). Password auth needs no `sshpass`.
- `allow_agent` and `look_for_keys` are disabled so the configured method is always used deterministically.
- Host keys are auto-added on first connect (`AutoAddPolicy`).

## Troubleshooting

- `No module named paramiko` → `python -m pip install paramiko`.
- `Unknown server` → run `server list`; check alias spelling.
- `No password available` → the `env:` variable is unset or inline password missing.
- `Authentication failed` → verify credentials, key permissions, and that the user allows SSH login.
- `Confirmation text does not match` → `--confirm` must be byte-for-byte the executed command (case and whitespace normalized only).
