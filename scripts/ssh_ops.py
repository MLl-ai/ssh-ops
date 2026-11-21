#!/usr/bin/env python3
"""ssh_ops.py - SSH operations engine for the ssh-ops skill.

All commands emit a single JSON object to stdout so an agent can parse them
deterministically. Exit code is 0 on logical success, 1 on failure.

Safety model (defense in depth):
  1. Deterministic regex classification of every command into risk tiers.
  2. HIGH / CRITICAL commands are refused unless --confirm is an EXACT
     re-statement of the command about to run (prevents confirm drift).
  3. Skill instructions require the agent to obtain explicit user approval
     in conversation before supplying --confirm.
  4. Every action is appended to an audit log.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shlex
import stat
import sys
from pathlib import Path
from typing import Any

try:
    import paramiko
except ImportError:  # pragma: no cover
    print(json.dumps({
        "ok": False,
        "error": "paramiko not installed. Run: python -m pip install paramiko",
    }, ensure_ascii=False))
    sys.exit(1)


# --------------------------------------------------------------------------- #
# Paths & config
# --------------------------------------------------------------------------- #
def home_dir() -> Path:
    override = os.environ.get("SSH_OPS_HOME")
    return Path(override).expanduser() if override else Path.home() / ".workbuddy" / "ssh-ops"


CONFIG_PATH = home_dir() / "servers.json"
AUDIT_PATH = home_dir() / "audit.log"
CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(CONFIG_PATH.parent, 0o700)
except OSError:
    pass


def emit(obj: dict[str, Any], code: int = 0) -> None:
    print(json.dumps(obj, ensure_ascii=False))
    sys.exit(code)


def load_servers() -> dict[str, Any]:
    if not CONFIG_PATH.exists():
        return {}
    try:
        return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        emit({"ok": False, "error": f"Failed to read config: {exc}"}, 1)


def save_servers(data: dict[str, Any]) -> None:
    CONFIG_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass


def audit(entry: dict[str, Any]) -> None:
    rec = {"ts": _dt.datetime.now().astimezone().isoformat(timespec="seconds"), **entry}
    try:
        with AUDIT_PATH.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Danger classification
# --------------------------------------------------------------------------- #
# Order matters: first match wins. Patterns are matched against a normalized
# command (lowercased, whitespace collapsed) using search.
CRITICAL_RULES: list[tuple[str, str]] = [
    (r"\brm\s+(-[a-z]*[rR][a-z]*\s+).{0,4}(/|\*|~)\s*$", "recursive delete of root/home"),
    (r"\brm\s+-rf?\s+/\s", "recursive delete at filesystem root"),
    (r"\bmkfs(\.|\s|$)", "filesystem format (mkfs)"),
    (r"\bdd\b.*\bof\s*=\s*/dev/", "raw disk write via dd"),
    (r"\b(shutdown|poweroff|halt|reboot)\b", "host shutdown/reboot"),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;", "fork bomb"),
    (r"\bchmod\s+-r\s+777\s+/", "world-writable root"),
    (r"\b(curl|wget)\b.*\|\s*(ba)?sh\b", "pipe remote content into shell"),
    (r">\s*/dev/(sd|nvme|hd)[a-z0-9]*", "overwrite raw block device"),
    (r"\biptables\s+-f\b|\bufw\s+disable\b|setenforce\s+0", "disable firewall / SELinux"),
    (r"\bchown\s+-r\b.*\s/\s*$", "recursive chown on root"),
]

HIGH_RULES: list[tuple[str, str]] = [
    (r"\brm\s+-[a-z]*[rf]", "forced/recursive removal"),
    (r"\b(chmod|chown)\s+-r\b", "recursive permission/owner change"),
    (r"\bkill\s+-9\b|\bpkill\b|\bkillall\b", "force kill processes"),
    (r"\bsystemctl\s+(stop|disable|mask)\b|\bservice\s+\S+\s+stop\b", "stop/disable service"),
    (r"\bgit\s+push\b.*--force|\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-fd", "destructive git operation"),
    (r"\b(drop\s+(table|database)|truncate\s+table|delete\s+from)\b", "destructive SQL"),
    (r"\bdocker\s+(rm|system\s+prune|volume\s+rm|image\s+rm)\b", "destructive docker operation"),
    (r"\bkubectl\s+delete\b", "delete Kubernetes resource"),
    (r"\b(crontab\s+-r|>>?\s*~?/\.ssh/authorized_keys|/etc/)", "modify cron/SSH keys/system config"),
    (r"\bmv\b.*\s/\s*$", "move to root path"),
    (r"\bdd\b", "raw copy (dd)"),
]

MEDIUM_RULES: list[tuple[str, str]] = [
    (r"\b(apt(-get)?|yum|dnf|pacman)\s+(install|remove|purge|update|upgrade)\b", "package management"),
    (r"\b(npm|pip|yarn)\s+uninstall\b", "package uninstall"),
    (r"\bsed\s+-i\b|\btee\b", "in-place file edit"),
    (r"\bsystemctl\s+restart\b|\bservice\s+\S+\s+restart\b", "service restart"),
    (r"\b(kill|reload)\b", "signal process / reload"),
]

SENSITIVE_REMOTE_PATHS = re.compile(
    r"(/etc/|/\.ssh/|authorized_keys|/root/|crontab|/var/spool/cron|/usr/(bin|sbin)/|/bin/|/sbin/|/boot/)",
    re.IGNORECASE,
)


def normalize(cmd: str) -> str:
    return re.sub(r"\s+", " ", cmd.strip().lower())


def classify(command: str) -> dict[str, Any]:
    """Return {risk, reasons} with risk in critical|high|medium|low."""
    norm = normalize(command)
    for tier, rules in (("critical", CRITICAL_RULES), ("high", HIGH_RULES), ("medium", MEDIUM_RULES)):
        reasons = [desc for pat, desc in rules if re.search(pat, norm)]
        if reasons:
            return {"risk": tier, "reasons": reasons}
    return {"risk": "low", "reasons": []}


def check_confirm(command: str, confirm: str | None, risk: str) -> str | None:
    """Return an error string if confirmation is missing/invalid, else None."""
    if risk in ("high", "critical"):
        if confirm is None:
            return (
                f"This command is classified '{risk}'. Refusing to run without explicit "
                f"confirmation. Re-run with --confirm containing the EXACT command string."
            )
        if normalize(confirm) != normalize(command):
            return (
                "Confirmation text does not match the command to be executed. "
                "The --confirm value must be byte-for-byte the same command."
            )
    return None


# --------------------------------------------------------------------------- #
# Connection helpers
# --------------------------------------------------------------------------- #
def resolve_secret(value: str | None) -> str | None:
    """Support env:VARNAME indirection so secrets need not be stored in config."""
    if not value:
        return None
    if value.startswith("env:"):
        return os.environ.get(value[4:])
    return value


def connect(server: dict[str, Any], timeout: int = 20) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    # AutoAddPolicy for first-connect convenience on user-managed hosts.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    auth = server.get("auth", "key")
    kwargs: dict[str, Any] = {
        "hostname": server["host"],
        "port": int(server.get("port", 22)),
        "username": server["user"],
        "timeout": timeout,
        "allow_agent": False,
        "look_for_keys": False,
    }
    if auth == "key":
        key_path = server.get("key_path")
        if not key_path:
            raise ValueError("auth=key requires key_path")
        kwargs["key_filename"] = str(Path(key_path).expanduser())
        passphrase = resolve_secret(server.get("key_passphrase"))
        if passphrase:
            kwargs["password"] = passphrase
    elif auth == "password":
        password = resolve_secret(server.get("password"))
        if password is None:
            raise ValueError(
                "No password available (config value/env var missing). "
                "Set 'password' or use 'env:VARNAME'."
            )
        kwargs["password"] = password
    else:
        raise ValueError(f"Unknown auth type: {auth}")
    client.connect(**kwargs)
    return client


def get_server(servers: dict[str, Any], name: str) -> dict[str, Any]:
    if name not in servers:
        emit({"ok": False, "error": f"Unknown server '{name}'. Use 'server list' to see aliases."}, 1)
    return servers[name]


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def cmd_server(args: argparse.Namespace) -> None:
    servers = load_servers()
    action = args.action

    if action == "add":
        entry: dict[str, Any] = {
            "host": args.host,
            "port": args.port,
            "user": args.user,
            "auth": args.auth,
            "description": args.description or "",
        }
        if args.auth == "key":
            if not args.key_path:
                emit({"ok": False, "error": "--auth key requires --key-path"}, 1)
            entry["key_path"] = str(Path(args.key_path).expanduser())
            if args.key_passphrase:
                entry["key_passphrase"] = args.key_passphrase
        else:
            if not args.password and not args.password_env:
                emit({"ok": False, "error": "--auth password requires --password or --password-env"}, 1)
            entry["password"] = f"env:{args.password_env}" if args.password_env else args.password
        servers[args.name] = entry
        save_servers(servers)
        audit({"action": "server_add", "server": args.name})
        emit({"ok": True, "action": "server_add", "server": args.name,
              "warning": "Passwords stored inline are plaintext. Prefer --password-env." if
                         (args.auth == "password" and not args.password_env) else None})

    elif action == "list":
        safe_view = {}
        for name, srv in servers.items():
            view = {k: v for k, v in srv.items() if k != "password" and k != "key_passphrase"}
            view["password"] = "***" if srv.get("password") else None
            safe_view[name] = view
        emit({"ok": True, "action": "server_list", "servers": safe_view,
              "config_path": str(CONFIG_PATH)})

    elif action == "remove":
        if args.name not in servers:
            emit({"ok": False, "error": f"Unknown server '{args.name}'"}, 1)
        del servers[args.name]
        save_servers(servers)
        audit({"action": "server_remove", "server": args.name})
        emit({"ok": True, "action": "server_remove", "server": args.name})

    elif action == "test":
        srv = get_server(servers, args.name)
        try:
            client = connect(srv, timeout=args.timeout)
            stdin, stdout, stderr = client.exec_command("echo __SSH_OPS_OK__", timeout=args.timeout)
            out = stdout.read().decode(errors="replace")
            status = stdout.channel.recv_exit_status()
            client.close()
            ok = status == 0 and "__SSH_OPS_OK__" in out
            audit({"action": "server_test", "server": args.name, "ok": ok})
            emit({"ok": ok, "action": "server_test", "server": args.name,
                  "message": "Connection OK" if ok else "Connected but probe failed"})
        except Exception as exc:
            audit({"action": "server_test", "server": args.name, "ok": False, "error": str(exc)})
            emit({"ok": False, "action": "server_test", "server": args.name,
                  "error": f"{type(exc).__name__}: {exc}"}, 1)


def cmd_check(args: argparse.Namespace) -> None:
    result = classify(args.command)
    emit({"ok": True, "action": "check", "command": args.command, **result,
          "requires_confirm": result["risk"] in ("high", "critical")})


def cmd_exec(args: argparse.Namespace) -> None:
    servers = load_servers()
    srv = get_server(servers, args.server)
    verdict = classify(args.command)
    err = check_confirm(args.command, args.confirm, verdict["risk"])
    if err:
        audit({"action": "exec_blocked", "server": args.server, "command": args.command,
               "risk": verdict["risk"], "reason": err})
        emit({"ok": False, "action": "exec", "blocked": True, "risk": verdict["risk"],
              "reasons": verdict["reasons"], "error": err}, 1)

    command = args.command
    if args.workdir:
        command = f"cd {shlex.quote(args.workdir)} && {command}"

    try:
        client = connect(srv, timeout=args.timeout)
        stdin, stdout, stderr = client.exec_command(command, timeout=args.timeout)
        out = stdout.read().decode(errors="replace")
        errtxt = stderr.read().decode(errors="replace")
        code = stdout.channel.recv_exit_status()
        client.close()
        audit({"action": "exec", "server": args.server, "command": args.command,
               "risk": verdict["risk"], "confirmed": verdict["risk"] in ("high", "critical"),
               "exit_code": code})
        emit({"ok": code == 0, "action": "exec", "server": args.server,
              "command": args.command, "exit_code": code,
              "stdout": out, "stderr": errtxt}, 0 if code == 0 else 1)
    except Exception as exc:
        audit({"action": "exec", "server": args.server, "command": args.command,
               "risk": verdict["risk"], "error": str(exc)})
        emit({"ok": False, "action": "exec", "server": args.server,
              "error": f"{type(exc).__name__}: {exc}"}, 1)


def cmd_transfer(args: argparse.Namespace) -> None:
    servers = load_servers()
    srv = get_server(servers, args.server)
    upload = args.action == "upload"
    remote = args.remote if upload else args.remote
    risk, reasons = "low", []
    if SENSITIVE_REMOTE_PATHS.search(remote):
        risk, reasons = "high", ["target is a sensitive system path"]
    err = check_confirm(f"transfer to {remote}", args.confirm, risk)
    if err:
        audit({"action": f"{args.action}_blocked", "server": args.server, "remote": remote, "reason": err})
        emit({"ok": False, "action": args.action, "blocked": True, "risk": risk,
              "reasons": reasons, "error": err}, 1)

    try:
        client = connect(srv, timeout=args.timeout)
        sftp = client.open_sftp()
        if upload:
            local = Path(args.local).expanduser()
            if not local.exists():
                raise FileNotFoundError(f"Local file not found: {local}")
            sftp.put(str(local), remote)
            result = {"local": str(local), "remote": remote, "bytes": local.stat().st_size}
        else:
            local = Path(args.local).expanduser()
            local.parent.mkdir(parents=True, exist_ok=True)
            sftp.get(remote, str(local))
            result = {"local": str(local), "remote": remote, "bytes": local.stat().st_size}
        sftp.close()
        client.close()
        audit({"action": args.action, "server": args.server, "remote": remote,
               "risk": risk, "confirmed": risk == "high"})
        emit({"ok": True, "action": args.action, "server": args.server, **result})
    except Exception as exc:
        audit({"action": args.action, "server": args.server, "remote": remote, "error": str(exc)})
        emit({"ok": False, "action": args.action, "server": args.server,
              "error": f"{type(exc).__name__}: {exc}"}, 1)


def cmd_config(args: argparse.Namespace) -> None:
    emit({"ok": True, "config_path": str(CONFIG_PATH), "audit_path": str(AUDIT_PATH),
          "home": str(CONFIG_PATH.parent)})


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ssh_ops.py", description="SSH operations engine")
    sub = p.add_subparsers(dest="command", required=True)

    ps = sub.add_parser("server", help="Manage server aliases")
    ssub = ps.add_subparsers(dest="action", required=True)
    pa = ssub.add_parser("add")
    pa.add_argument("--name", required=True)
    pa.add_argument("--host", required=True)
    pa.add_argument("--port", type=int, default=22)
    pa.add_argument("--user", required=True)
    pa.add_argument("--auth", choices=["key", "password"], default="key")
    pa.add_argument("--key-path")
    pa.add_argument("--key-passphrase")
    pa.add_argument("--password")
    pa.add_argument("--password-env")
    pa.add_argument("--description")
    pa.set_defaults(func=cmd_server)
    pl = ssub.add_parser("list"); pl.set_defaults(func=cmd_server)
    pr = ssub.add_parser("remove"); pr.add_argument("--name", required=True); pr.set_defaults(func=cmd_server)
    pt = ssub.add_parser("test"); pt.add_argument("--name", required=True)
    pt.add_argument("--timeout", type=int, default=20); pt.set_defaults(func=cmd_server)

    pc = sub.add_parser("check", help="Classify a command's risk without executing")
    pc.add_argument("--command", required=True); pc.set_defaults(func=cmd_check)

    pe = sub.add_parser("exec", help="Execute a remote command")
    pe.add_argument("--server", required=True)
    pe.add_argument("--command", required=True)
    pe.add_argument("--confirm", help="Exact re-statement of --command, required for high/critical")
    pe.add_argument("--workdir")
    pe.add_argument("--timeout", type=int, default=60)
    pe.set_defaults(func=cmd_exec)

    for action in ("upload", "download"):
        pf = sub.add_parser(action, help=f"{action.capitalize()} a file over SFTP")
        pf.add_argument("--server", required=True)
        pf.add_argument("--local", required=True, help="Local path (source for upload, target for download)")
        pf.add_argument("--remote", required=True, help="Remote path")
        pf.add_argument("--confirm")
        pf.add_argument("--timeout", type=int, default=30)
        pf.set_defaults(func=cmd_transfer, action=action)

    pcfg = sub.add_parser("config", help="Show config/audit paths")
    pcfg.set_defaults(func=cmd_config)
    return p


def main() -> None:
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
