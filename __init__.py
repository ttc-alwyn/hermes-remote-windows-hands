# hermes-remote-windows-hands plugin (v0.3.0)
# One Hermes brain on the server, hands on Windows machines over plain OpenSSH.
# v0.3.0: machines configured with ip + username + key + port directly (no ssh config
# editing; host keys auto-trusted on first contact), or the advanced ssh_host alias form.
# v0.2.0: multiple Windows machines (machines list + machine parameter on every tool),
# real SSH transport (_ps_invoke/_ssh), per-machine approval keys, UTF-8 fixed.

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import logging
import os
import posixpath
import re
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("plugins.hermes_remote_windows_hands")

# SSH base options: BatchMode (key-only, never a password prompt), timeouts.
# Host-key policy is per connection mode (set in _ssh_cmd_argv): alias mode leaves the
# user's ~/.ssh/config in charge; direct (ip+username) mode auto-trusts first contact
# via accept-new and stays strict against later key changes.
_SSH_BASE = ["-T", "-o", "BatchMode=yes",
             "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3"]

_TOOLSET = "windows"

_NOT_CONFIGURED_MSG = ("hermes-remote-windows-hands is not configured: set machines "
                       "(a list of {name, home, and either ssh_host or ip + username}) "
                       "or the legacy ssh_host + home settings")

_HOST_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._@%+:-]*")
_DEST_RE = re.compile(r"[A-Za-z0-9_.:@-]+")   # ip / LAN hostname / plain Windows username
_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
_warned: set[str] = set()

# PowerShell invocation template: -EncodedCommand avoids every quoting issue and works
# no matter whether the SSH default shell is cmd.exe or PowerShell. Unicode: pin the
# console code page to 65001 so native tools EMIT UTF-8, and decoders read UTF-8.
_PS_ARGV_PREFIX = "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
_PS_OUT_PREFIX = ("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
                  "chcp 65001 > $null\n")

_LOG_DIR = "C:/ProgramData/hermes-logs"
_TASK_TAG = "hermes-"
_OWN_TOOLS = {"win_shell", "win_file", "win_process"}


class NotConfigured(ValueError):
    """The plugin's settings are missing or invalid; the message tells the user what to set."""


def _warn_once(msg: str) -> None:
    if msg not in _warned:
        _warned.add(msg)
        logger.warning("hermes-remote-windows-hands: %s", msg)


# ── configuration ──────────────────────────────────────────────────────────

_ALL_CFG_KEYS = ("name", "ssh_host", "home", "projects_dir", "write_roots", "shell_grants",
                 "machines", "ip", "username", "port", "key")
_MACHINES_KEYS = ("name", "ssh_host", "home", "projects_dir", "write_roots", "shell_grants",
                  "ip", "username", "port", "key")

_CTX = None        # The PluginContext, set in register()
_CFG_RAW = None    # test hook: a raw cfg dict used instead of _CTX when not None


def _cfg() -> dict[str, Any]:
    """Raw settings as a dict (machines entries may still be raw)."""
    if _CFG_RAW is not None:
        return dict(_CFG_RAW)
    raw: dict[str, Any] = {}
    if _CTX is not None:
        for k in _ALL_CFG_KEYS:
            with contextlib.suppress(Exception):
                raw[k] = _CTX.get_config(k, default=None)
    return raw


def _clean_machine(defn: Any, name_default: str) -> dict[str, Any]:
    """Type-check and normalise one machine definition."""
    if isinstance(defn, str):
        with contextlib.suppress(Exception):
            defn = json.loads(defn)
    if not isinstance(defn, dict):
        raise NotConfigured(
            f"each machine must be an object with home and either ssh_host or ip + username, "
            f"got {type(defn).__name__}")
    out: dict[str, Any] = {
        "name": name_default, "ssh_host": "", "home": "",
        "projects_dir": "", "write_roots": [], "shell_grants": "per_command",
        "ip": "", "username": "", "port": "", "key": "",
    }
    for k in (k for k in _MACHINES_KEYS if k != "write_roots"):
        v = defn.get(k)
        if v is None or v == "":
            continue
        if isinstance(v, bool) or not isinstance(v, (str, int, float)):
            raise NotConfigured(f"machine setting {k!r} must be text, got {type(v).__name__}")
        out[k] = str(v).strip()
    if not out["name"]:
        out["name"] = name_default
    roots = defn.get("write_roots") or []
    if isinstance(roots, str):
        roots = re.split(r"[,\n]", roots)
    if not isinstance(roots, (list, tuple)):
        raise NotConfigured("machine 'write_roots' must be a list of folders")
    out["write_roots"] = [str(r).strip() for r in roots if isinstance(r, str) and str(r).strip()]
    home = posixpath.normpath(out["home"] or "").replace("\\", "/")
    # absolute = "C:/Users/you" (or any drive path), or a unix path like /home/you; never a bare "/"/"X:"
    if home == "/" or not (home.startswith("/") or re.fullmatch(r"[A-Za-z]:/.+", home)):
        raise NotConfigured(
            f"machine {out['name']!r}: 'home' is required and must be an absolute path, e.g. C:/Users/you")
    out["home"] = home
    if out["shell_grants"] not in ("per_command", "per_session"):
        _warn_once(f"machine {out['name']!r}: unknown shell_grants {out['shell_grants']!r}; using per_command")
        out["shell_grants"] = "per_command"
    # ── connection: direct mode (ip + username [+ port + key]) or alias mode (ssh_host) ──
    alias = out["ssh_host"]
    if alias:
        # advanced form: the user manages this machine in their own ~/.ssh/config
        if not _HOST_RE.fullmatch(alias):
            raise NotConfigured(
                f"machine {out['name']!r}: invalid ssh_host {alias!r}; use the plain Host alias, e.g. win-win10")
        if out["ip"] or out["username"] or out["port"] or out["key"]:
            _warn_once(f"machine {out['name']!r}: the ssh_host alias takes precedence; "
                       "ip/username/port/key settings are ignored for this machine")
        out["conn"] = {"mode": "alias", "alias": alias, "port": 22}
        out["port"] = 22
        out["key"] = ""
    else:
        # easy form: everything configured right here — no ~/.ssh/config editing.
        # The machine's host key is auto-trusted on first connect (accept-new).
        if not out["ip"] or not _DEST_RE.fullmatch(out["ip"]):
            raise NotConfigured(
                f"machine {out['name']!r}: set ssh_host (an alias from your SSH config) or BOTH "
                "ip and username, e.g. {\"name\": \"Desk\", \"ip\": \"10.0.0.5\", \"username\": \"bob\", \"home\": \"C:/Users/bob\"}")
        if not out["username"] or not _DEST_RE.fullmatch(out["username"]):
            raise NotConfigured(f"machine {out['name']!r}: a valid username is required when ip is used")
        try:
            port = int(str(out["port"]).strip()) if str(out["port"]).strip() else 22
        except ValueError:
            raise NotConfigured(
                f"machine {out['name']!r}: port must be a number, got {out['port']!r}") from None
        if not 1 <= port <= 65535:
            raise NotConfigured(f"machine {out['name']!r}: port {port} is not between 1 and 65535")
        keyp = ""
        if out["key"]:
            keyp = os.path.normpath(_pw_home() + out["key"][1:] if out["key"].startswith("~")
                                    else out["key"])
            if not os.path.isfile(keyp):
                _warn_once(f"machine {out['name']!r}: key file {keyp} does not exist on this server (yet); "
                           "connection will fail until it does — generate one with "
                           "ssh-keygen -t ed25519 -f ~/.ssh/id_win_laptop -N ''")
        out["port"] = port
        out["key"] = keyp
        out["conn"] = {"mode": "direct", "ip": out["ip"], "username": out["username"],
                       "port": port, "key": keyp}
        out["ssh_host"] = f"{out['username']}@{out['ip']}"
    return out


def _build_machines(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """The configured machines: machines list first, then legacy single-machine settings
    (alias form or direct ip+username+port+key form) merged in unless a machines entry
    already covers that host. Raises NotConfigured."""
    entries: list[dict[str, Any]] = []
    raw_machines = cfg.get("machines")
    if raw_machines not in (None, [], ""):
        if isinstance(raw_machines, str):
            try:
                raw_machines = json.loads(raw_machines.strip())
            except Exception:
                raise NotConfigured(
                    "'machines' must be a list of machines (or a JSON list string)") from None
        if not isinstance(raw_machines, (list, tuple)) or not raw_machines:
            raise NotConfigured("'machines' must be a non-empty list of machines")
        for i, defn in enumerate(raw_machines):
            entries.append(_clean_machine(defn, f"Windows{i + 1}"))
    legacy_host = str(cfg.get("ssh_host") or "").strip()
    legacy_ip = str(cfg.get("ip") or "").strip()
    legacy_home = str(cfg.get("home") or "").strip()
    if legacy_host or legacy_ip or legacy_home:
        entries.append(_clean_machine({
            "name": cfg.get("name"),
            "ssh_host": legacy_host,
            "ip": legacy_ip,
            "username": cfg.get("username"),
            "port": cfg.get("port"),
            "key": cfg.get("key"),
            "home": legacy_home or "C:/Users/you",
            "projects_dir": cfg.get("projects_dir"),
            "write_roots": cfg.get("write_roots"),
            "shell_grants": cfg.get("shell_grants"),
        }, "Windows"))
    machines: list[dict[str, Any]] = []
    hosts: set[str] = set()
    names: set[str] = set()
    for m in entries:
        n = m["name"].casefold()
        if n in names:
            raise NotConfigured(f"two machines share the name {m['name']!r}; names must be unique")
        names.add(n)
        h = m["ssh_host"].casefold()
        if h in hosts:
            continue
        hosts.add(h)
        machines.append(m)
    if not machines:
        raise NotConfigured(_NOT_CONFIGURED_MSG)
    return machines


def _machine_label(m: dict[str, Any]) -> str:
    conn = m.get("conn") or {"mode": "alias", "alias": m.get("ssh_host", ""), "port": 22}
    if conn.get("mode") == "direct":
        at = f"{conn['username']}@{conn['ip']}"
        if int(conn.get("port") or 22) != 22:
            at += f":{conn['port']}"
        return f"{m['name']} ({at})"
    return f"{m['name']} ({conn.get('alias', m.get('ssh_host', ''))})"


def _pick(machines: list[dict[str, Any]], machine: Any) -> Optional[dict[str, Any]]:
    """Resolve the machine parameter: exact name/alias, then unique case-insensitive prefix.
    None/empty picks the sole machine; with several configured it raises with a list."""
    q = str(machine or "").strip()
    if not q:
        if len(machines) == 1:
            return machines[0]
        raise NotConfigured(
            "multiple Windows machines are configured (" + ", ".join(m["name"] for m in machines)
            + "); pass the machine parameter (name, IP or SSH alias)")
    ql = q.casefold()
    matches = [m for m in machines
               if m["name"].casefold() == ql or m["ssh_host"].casefold() == ql
               or ((m.get("conn") or {}).get("mode") == "direct"
                   and str((m.get("conn") or {}).get("ip", "")).casefold() == ql)]
    if not matches:
        matches = [m for m in machines
                   if m["name"].casefold().startswith(ql) or m["ssh_host"].casefold().startswith(ql)
                   or ((m.get("conn") or {}).get("mode") == "direct"
                       and str((m.get("conn") or {}).get("ip", "")).casefold().startswith(ql))]
    if len(matches) == 1:
        return matches[0]
    listing = ", ".join(_machine_label(m) for m in machines) or "(none)"
    if len(matches) > 1:
        raise NotConfigured(
            f"machine {q!r} is ambiguous ({', '.join(m['name'] for m in matches)}); pick one of: {listing}")
    raise NotConfigured(f"unknown Windows machine {q!r}; available: {listing}")


def _configured() -> bool:
    """check_fn: at least one fully-configured machine (config only, no network)."""
    try:
        return bool(_build_machines(_cfg()))
    except Exception:
        return False


def _machine(m: Any) -> dict[str, Any]:
    machines = _build_machines(_cfg())
    try:
        return _pick(machines, m)
    except NotConfigured:
        raise
    except Exception:
        raise


# ═══ SSH transport ═════════════════════════════════════════════════════════

_target_cache: dict[tuple[str, float], tuple[str, int]] = {}
_reach: dict[str, tuple[float, bool]] = {}
_reach_lock = threading.Lock()


def _pw_home() -> str:
    """The SSH-visible home (the passwd entry), which is NOT always $HOME in this runtime."""
    with contextlib.suppress(Exception):
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir or str(Path.home())
    return str(Path.home())


def _ssh_config_mtime() -> float:
    try:
        return (Path(_pw_home()) / ".ssh" / "config").stat().st_mtime
    except OSError:
        return 0.0


def _ssh_target(host: str) -> tuple[str, int]:
    """(hostname, port) as ssh resolves the alias; cached until ~/.ssh/config changes."""
    key = (host, _ssh_config_mtime())
    if key in _target_cache:
        return _target_cache[key]
    hostname, port, ok = host, 22, False
    with contextlib.suppress(Exception):
        out = subprocess.run(["ssh", "-G", "--", host], capture_output=True, text=True, timeout=5,
                             stdin=subprocess.DEVNULL, env=_env()).stdout
        kv = dict(line.split(" ", 1) for line in out.splitlines() if " " in line)
        hostname, port, ok = kv.get("hostname", host), int(kv.get("port", "22")), "hostname" in kv
    if ok:
        _target_cache[key] = (hostname, port)
    return hostname, port


def _reachable(m: dict[str, Any]) -> bool:
    """Cheap TCP probe of the machine's SSH port (cache: 20s hit / 3s miss)."""
    try:
        conn = m.get("conn") or {"mode": "alias", "alias": m["ssh_host"], "port": 22}
        if conn["mode"] == "direct":
            host, port = conn["ip"], int(conn.get("port") or 22)
        else:
            host, port = _ssh_target(conn["alias"])
        key = f"{host}:{port}"
        now = time.monotonic()
        with _reach_lock:
            hit = _reach.get(key)
            if hit and now - hit[0] < (20 if hit[1] else 3):
                return hit[1]
        ok = False
        with contextlib.suppress(OSError):
            with socket.create_connection((host, port), timeout=2.0):
                ok = True
        with _reach_lock:
            _reach[key] = (now, ok)
        return ok
    except Exception:
        return False


def _env() -> dict[str, str]:
    """ssh needs PATH/HOME (+ an agent socket if present); never hand it provider secrets."""
    return {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "USER", "LANG", "SSH_AUTH_SOCK")}


def _decode(b: bytes) -> str:
    if not b:
        return ""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        for enc in ("cp1252", "cp850"):
            with contextlib.suppress(Exception):
                return b.decode(enc)
    return b.decode("utf-8", "replace")


def _clip(s: str, limit: int = 20000) -> str:
    if len(s) <= limit:
        return s
    return s[:limit] + f"\n… [+{len(s) - limit} chars truncated]"


def _ssh_cmd_argv(m: dict[str, Any], command: str) -> list[str]:
    """The full ssh argv for one command run, honouring alias vs direct connection."""
    conn = m.get("conn") or {"mode": "alias", "alias": m["ssh_host"]}
    prefix: list[str] = []
    if conn["mode"] == "direct":
        if int(conn.get("port") or 22) != 22:
            prefix += ["-p", str(conn["port"])]
        if conn.get("key"):
            prefix += ["-i", conn["key"], "-o", "IdentitiesOnly=yes"]
        # auto-trust the host key on first contact, then stay strict against key changes
        prefix += ["-o", "StrictHostKeyChecking=accept-new"]
        dest = f"{conn['username']}@{conn['ip']}"
    else:
        dest = conn["alias"]   # the user's ~/.ssh/config decides user, port, key, host-key policy
    return ["ssh", *_SSH_BASE, *prefix, "--", dest, command]


def _ssh(m: dict[str, Any], command: str, timeout: int = 60, stdin: bytes | None = None) -> tuple[int, str, str]:
    """Run ONE command through ssh; returns (exit_code, stdout, stderr). BatchMode (key-only)."""
    try:
        proc = subprocess.run(_ssh_cmd_argv(m, command), capture_output=True,
                              input=stdin or b"", timeout=timeout, env=_env())
    except subprocess.TimeoutExpired as e:
        err = (_decode(e.stderr or b"") + f"\n[win-hands] killed after a {timeout}s timeout").strip()
        return 124, _decode(e.stdout or b""), err
    return proc.returncode, _decode(proc.stdout or b""), _decode(proc.stderr or b"")


def _ps_lit(s: str) -> str:
    """PowerShell single-quoted literal (only the quote itself needs doubling)."""
    return "'" + str(s).replace("'", "''") + "'"


def _ps_invoke(script: str, m: dict[str, Any], timeout: int = 60, stdin: bytes | None = None) -> tuple[int, str, str]:
    """Run a PowerShell script remotely: base64(UTF-16LE) via -EncodedCommand (no quoting pain)."""
    b64 = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return _ssh(m, _PS_ARGV_PREFIX + b64, timeout, stdin)


def _offline(m: dict[str, Any]) -> dict[str, Any]:
    return {"machine": m["name"], "ssh_host": m["ssh_host"],
            "error": f"{m['name']} ({m['ssh_host']}) is not reachable over SSH — asleep, off the network, "
                     "or SSH is disabled. Ask the user to wake it, then retry."}


# ── Windows-specific sensitive path regex (shell cwd gate, as in v0.1) ─────

_SECRET_PARTS = (
    ".ssh", ".gnupg", ".aws", ".kube", ".azure", ".config/gcloud", ".config/gh", ".hermes",
    ".terraform.d", ".docker/config.json", ".netrc", ".npmrc", ".pypirc", ".git-credentials",
    ".vault-token", ".cargo/credentials", ".cargo/credentials.toml",
    "NTUSER.DAT", "UsrClass.dat", "AppData", "LocalSettings", "Win.ini", "System.ini",
)

_WINDOWS_SENSITIVE_PATH_RE = re.compile(
    r"/(?:" + "|".join(re.escape(x) for x in _SECRET_PARTS) + r")(/|$)"
    r"|/[A-Z]:(/|$)"
    r"|/Windows(/|$)"
    r"|/Program Files(/|$)"
    r"|/Program Files \(x86\)(/|$)"
    r"|/Users(/|$)"
    r"|/ProgramData(/|$)"
    r"|/AppData(/|$)"
    r"|/AppData/Roaming(/|$)"
    r"|/AppData/Local(/|$)"
    r"|/AppData/Local/Packages(/|$)"
    r"|/ProgramData/Start Menu(/|$)"
    r"|/AppData/Roaming/Microsoft/Windows/Start Menu(/|$)"
    r"|/drivers(/|$)"
    r"|/system32(/|$)"
    r"|/syswow64(/|$)"
    r"|/inetpub(/|$)"
    r"|/dropbox(/|$)"
    r"|/onedrive(/|$)"
    r"|/googledrive(/|$)"
    r"|/sync(/|$)"
)

# Tighter set for FILE reads/writes: everything above except the bare /Users root
# (homes live under C:/Users; without this, projects_dir grants would be useless).
_FILE_PARTS = (
    *(p for p in _SECRET_PARTS if p not in ("LocalSettings", "Win.ini", "System.ini")),
    "AppData", "AppData/Roaming", "AppData/Local", "AppData/Local/Packages",
    "AppData/Roaming/Microsoft/Windows/Start Menu", "ProgramData", "Windows",
    "Program Files", "Program Files (x86)", "drivers", "system32", "syswow64",
    "inetpub", "dropbox", "onedrive", "googledrive", "sync",
)
_SENSITIVE_FILE_RE = re.compile(r"/(?:" + "|".join(re.escape(x) for x in _FILE_PARTS) + r")(/|$)")

_WINDOWS_SENSITIVE_CMD_RE = re.compile(
    r"\b(security|doskey|clip|pause|exit|rundll32|regedit|reg|control|cmd|psexec|PsExec|"
    r"takeown|icacls|net user|net localgroup|sfc|dism|diskpart|format|xcopy|robocopy|"
    r"del /f|rd /s|move|rename|ren|pushd|popd|assoc|ftype|assocftype)\b|"
    r"\b(set|setx|set /p)\s+.*\b(password|pass|key|token|secret|credential)\b|"
    r"\bschtasks\s+|"
    r"\b(powershell|powershell\.exe)\s+[-]?(executionpolicy|command|noprofile)?\b|"
    r"\b(curl|invoke-webrequest|iwr)\s+.*(url|/url|/b|/s)\b|"
    r"\b(nc|netcat|ncat)\b|"
    r"\b(ftp|sftp)\b"
)

# ── approvals ──────────────────────────────────────────────────────────────


def _approve(tool: str, rule_key: str, reason: str) -> Optional[str]:
    """None when approved, else a JSON error. Public plugin entry point into Hermes's shared human gate."""
    try:
        from tools.approval import request_tool_approval
        res = request_tool_approval(tool, reason, rule_key=rule_key)
    except Exception as e:
        logger.warning("hermes-remote-windows-hands: approval gate unavailable (%s); refusing", e)
        return json.dumps({"error": f"approval gate unavailable ({e}); refusing to act on the Windows machine"})
    return None if res.get("approved") else json.dumps({"error": res.get("message") or "denied by user"})


def _once_key(kind: str) -> str:
    """A rule key no later call will ever match, so a 'session'/'always' answer can't widen the grant."""
    return f"{kind}:once:{os.urandom(8).hex()}"


def _guard_command(command: str) -> Optional[str]:
    """Hardline blocks + dangerous-pattern prompts, exactly like the terminal tool. Fails closed."""
    try:
        from tools.approval import check_all_command_guards
        res = check_all_command_guards(command, "local")
    except Exception as e:
        logger.warning("hermes-remote-windows-hands: command guard unavailable (%s); refusing", e)
        return json.dumps({"error": f"command guard unavailable ({e}); refusing", "command": command})
    return None if res.get("approved") else json.dumps({"error": res.get("message") or "blocked", "command": command})


# ── per-machine path helpers ───────────────────────────────────────────────


def _is_abs(path: str) -> bool:
    """'C:/Users/you', 'C:/Users/you' after normpath, and unix '/x' are absolute; 'X:' is not."""
    return path.startswith("/") or bool(re.match(r"^[A-Za-z]:/", path))


def _expand_m(m: dict[str, Any], path: str) -> str:
    """Absolute normalised remote path. Only a leading ``~`` / ``$HOME`` expands to home."""
    home = m.get("home") or ""
    path = path.strip()
    for prefix in ("$HOME", "~"):
        if path == prefix or path.startswith(prefix + "/"):
            path = home + path[len(prefix):]
            break
    if not _is_abs(path):
        path = home + "/" + path
    return posixpath.normpath(path).replace("\\", "/")


def _resolve_m(m: dict[str, Any], path: str) -> str:
    """Normalised form of the shown path (symlink resolution happens remotely)."""
    return _expand_m(m, path)


def _root_index(m: dict[str, Any], path: str) -> int:
    """Index into [projects_dir, *write_roots] that contains path; -1 when outside all."""
    home = (m.get("home") or "").casefold()
    roots: list[str] = []
    if m.get("projects_dir"):
        roots.append(str(m["projects_dir"]))
    roots += [str(r) for r in (m.get("write_roots") or [])]
    for i, root in enumerate(roots):
        root_n = posixpath.normpath(root.replace("\\", "/"))
        if home and root_n.casefold() == home:
            _warn_once(f"write root {root_n!r} is machine {m['name']!r}'s home itself; ignored "
                       "(home and its parents are refused as write roots)")
            continue
        if path == root_n or path.startswith(root_n if root_n.endswith("/") else root_n + "/"):
            return i
    return -1


def _write_remote(m: dict[str, Any], shown: str, data: bytes, append: bool = False,
                  bom: bool = False) -> tuple[int, str, str]:
    """Write `data` (UTF-8) to an absolute remote path via stdin (never embedded in the
    command line). The last line reports pre/post sizes so callers can verify the write."""
    op = "AppendAllText" if append else "WriteAllText"
    enc = f"(New-Object System.Text.UTF8Encoding ${'true' if bom else 'false'})"
    script = (
        _PS_OUT_PREFIX
        + "$p = " + _ps_lit(shown) + "\n"
        + "New-Item -ItemType Directory -Force -Path (Split-Path $p -Parent) | Out-Null\n"
        + "$r = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), [System.Text.Encoding]::UTF8)\n"
        + "$c = $r.ReadToEnd()\n"
        + "$pre = -1\n"
        + "if (Test-Path -LiteralPath $p) { $pre = (Get-Item -LiteralPath $p).Length }\n"
        + "$enc = " + enc + "\n"
        + "[IO.File]::" + op + "($p, $c, $enc)\n"
        + "$n = (Get-Item -LiteralPath $p).Length\n"
        + "Write-Output ('BYTES ' + $pre + ' ' + $n)\n"
        + "exit 0\n"
    )
    return _ps_invoke(script, m, 120, stdin=data)


def _verify_write(out: str, err: str, data_len: int, append: bool, shown: str,
                  m: dict[str, Any]) -> Optional[dict[str, Any]]:
    """None when the write provably happened; else a JSON error dict for the tool result."""
    for line in out.splitlines():
        if line.startswith("BYTES "):
            try:
                _c, pre, post = line.split(" ", 2)
                pre_i, post_i = int(pre), int(post)
            except ValueError:
                continue
            delta = post_i - (pre_i if pre_i >= 0 else 0)
            if pre_i == -1 and not append:
                delta = post_i  # fresh file
            if delta == data_len:
                return None
            return json.dumps({"machine": m["name"], "ok": False,
                               "error": f"the write was not verified ({delta} of {data_len} bytes landed)",
                               "path": shown})
    return json.dumps({"machine": m["name"],
                       "error": "the write could not be verified (no size report)",
                       "detail": _clip((err or out).strip(), 1000) or "unknown error", "path": shown})


def _ps1_for(name: str, command: str) -> str:
    """The Scheduled-Task script for win_process start: run the command, append-log all streams."""
    log = _LOG_DIR.replace("/", "\\") + "\\" + name + ".log"
    return (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "chcp 65001 > $null\n\n"
        "& {\n" + command + "\n} *>> " + _ps_lit(log) + "\n"
        "if ($LASTEXITCODE -eq $null) { exit 0 } else { exit $LASTEXITCODE }\n"
    )


# ── Main handlers ──────────────────────────────────────────────────────────


def win_shell(params: dict, **_kw) -> str:
    """Run a shell command on one of the Windows machines (PowerShell, over SSH)."""
    m: Optional[dict] = None
    try:
        command = str(params.get("command") or "").strip()
        if not command:
            return json.dumps({"error": "command is required"})
        try:
            timeout = max(1, min(int(params.get("timeout") or 60), 600))
        except (TypeError, ValueError):
            timeout = 60
        machines = _build_machines(_cfg())
        try:
            m = _pick(machines, params.get("machine"))
        except NotConfigured as e:
            return json.dumps({"error": str(e), "machines": [_machine_label(x) for x in machines]})
        cwd_raw = str(params.get("cwd") or "").strip()
        cwd = _expand_m(m, cwd_raw) if cwd_raw else ""
        if not _reachable(m):
            return json.dumps(_offline(m))
        if (err := _guard_command(command)) is not None:
            return err
        where = f" (in {cwd})" if cwd else ""
        if _WINDOWS_SENSITIVE_CMD_RE.search(command) or (cwd and _WINDOWS_SENSITIVE_PATH_RE.search(cwd)):
            key, reason = _once_key("win_shell"), f"⚠ SENSITIVE command on {m['name']}{where}: {command}"
        elif cwd_raw and not cwd:
            key, reason = _once_key("win_shell"), f"⚠ couldn't check the folder {cwd_raw} — run on {m['name']}{where}: {command}"
        elif m.get("shell_grants") == "per_session":
            key, reason = f"win_shell:{m['name']}", f"Run on {m['name']}{where}: {command}"
        else:
            key = ("win_shell:" + hashlib.sha256(
                f"{m['name']}\x00{cwd}\x00{command}".encode("utf-8", "replace")).hexdigest()[:16])
            reason = f"Run on {m['name']}{where}: {command}"
        if (err := _approve("win_shell", key, reason)) is not None:
            return err
        script = _PS_OUT_PREFIX
        if cwd:
            # honor the approved folder: entering it is mandatory, not best-effort
            script += ("Set-Location -LiteralPath " + _ps_lit(cwd) + " -ErrorAction Stop\n"
                       "if (-not $?) { Write-Output CWD-FAILED; exit 2 }\n")
        script += command + "\nif ($LASTEXITCODE -eq $null) { exit 0 } else { exit $LASTEXITCODE }\n"
        code, out, errout = _ps_invoke(script, m, timeout)
        if code == 2 and "CWD-FAILED" in out:
            return json.dumps({"machine": m["name"],
                               "error": f"couldn't enter folder {cwd} — nothing was run (does it exist?)"})
        res: dict[str, Any] = {"machine": m["name"], "exit_code": code,
                               "stdout": _clip(out), "stderr": _clip(errout)}
        if code == 255 and "host key" in errout.lower():
            if (m.get("conn") or {}).get("mode") == "direct":
                res["hint"] = (f"the host key for {m['conn']['ip']} changed since an earlier connection — confirm "
                               "the change with the machine's owner, remove the old line from this server's "
                               "~/.ssh/known_hosts, then retry")
            else:
                res["hint"] = (f"the host key for {m['ssh_host']} is not known on the server yet; run once: "
                               f"ssh -o StrictHostKeyChecking=accept-new {m['ssh_host']} true")
        if cwd:
            res["cwd"] = cwd
        return json.dumps(res)
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "timed out talking to the Windows machine"})
    except NotConfigured as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        logger.exception("win_shell failed")
        return json.dumps({"error": f"win_shell failed: {e}"})


def win_file(params: dict, **_kw) -> str:
    """Read, write or list text files on one of the Windows machines (UTF-8)."""
    m: Optional[dict] = None
    try:
        action = str(params.get("action") or "").strip()
        path = str(params.get("path") or "").strip()
        if action not in ("read", "write", "list") or not path:
            return json.dumps({"error": "action must be read|write|list and path is required"})
        machines = _build_machines(_cfg())
        try:
            m = _pick(machines, params.get("machine"))
        except NotConfigured as e:
            return json.dumps({"error": str(e), "machines": [_machine_label(x) for x in machines]})
        if not _reachable(m):
            return json.dumps(_offline(m))
        shown = _expand_m(m, path)
        sensitive = bool(_SENSITIVE_FILE_RE.search(shown))
        grant = m.get("shell_grants") == "per_session"
        if action in ("read", "list"):
            if sensitive:
                key, reason = _once_key(f"win_file:{action}"), f"⚠ SENSITIVE file {action} on {m['name']}: {shown}"
            elif grant:
                key, reason = f"win_file:{m['name']}:read", f"{action} on {m['name']}: {shown}"
            else:
                key = "win_file:" + hashlib.sha256(f"{m['name']}\x00{shown}".encode("utf-8", "replace")).hexdigest()[:16]
                reason = f"{action} on {m['name']}: {shown}"
            if (err := _approve("win_file", key, reason)) is not None:
                return err
            if action == "list":
                script = (
                    _PS_OUT_PREFIX
                    + "$i = Get-Item -LiteralPath " + _ps_lit(shown) + " -ErrorAction Stop\n"
                    + "if ($i.PSIsContainer) { Get-ChildItem -LiteralPath $i.FullName -Force | ForEach-Object { "
                      "'{0}`t{1}`t{2}' -f $_.Name, ($(if ($_.PSIsContainer) { 'DIR' } else { $_.Length })), "
                      "$_.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') } } else { Write-Output 'FILE' }\n"
                )
            else:
                script = _PS_OUT_PREFIX + "Get-Content -LiteralPath " + _ps_lit(shown) + " -Raw\n"
            code, out, errout = _ps_invoke(script, m, 60)
            if code != 0:
                return json.dumps({"machine": m["name"],
                                   "error": _clip(errout.strip(), 4000) or f"{action} failed", "path": shown})
            if action == "read":
                try:
                    offset = max(1, int(params.get("offset") or 1))
                    limit = min(max(1, int(params.get("limit") or 2000)), 2000)
                except (TypeError, ValueError):
                    offset, limit = 1, 2000
                if (params.get("offset") or params.get("limit")) and out:
                    lines = out.splitlines()
                    out = "\n".join(lines[offset - 1:offset - 1 + limit])
                return json.dumps({"machine": m["name"], "path": shown, "content": out.rstrip("\r\n")})
            return json.dumps({"machine": m["name"], "path": shown,
                               "listing": [ln for ln in out.splitlines() if ln.strip()]})
        # action == write
        content = params.get("content")
        if not isinstance(content, str):
            return json.dumps({"error": "content (string) is required for write"})
        data = content.encode("utf-8")
        if len(data) > 5_000_000:
            return json.dumps({"error": f"content is {len(data)} bytes; limit is 5MB"})
        append = bool(params.get("append"))
        root_idx = _root_index(m, shown)
        if sensitive:
            key, reason = _once_key("win_file:write"), f"⚠ SENSITIVE file write on {m['name']}: {shown}"
        elif root_idx >= 0:
            if grant:
                key, reason = f"win_file:{m['name']}:write:{root_idx}", f"Write file in a granted project folder on {m['name']}: {shown}"
            else:
                key = "win_file:" + hashlib.sha256(f"{m['name']}\x00w\x00{shown}".encode("utf-8", "replace")).hexdigest()[:16]
                reason = f"Write file on {m['name']}: {shown}"
        else:
            key, reason = _once_key("win_file:write"), f"Write file OUTSIDE the granted project folders on {m['name']}: {shown}"
        if (err := _approve("win_file", key, reason)) is not None:
            return err
        code, wout, errout = _write_remote(m, shown, data, append)
        if code != 0:
            return json.dumps({"machine": m["name"],
                               "error": _clip(errout.strip(), 4000) or "write failed", "path": shown})
        if (verr := _verify_write(wout, errout, len(data), append, shown, m)) is not None:
            return verr
        return json.dumps({"machine": m["name"], "ok": True, "path": shown,
                           "bytes": len(data), "append": append})
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "timed out talking to the Windows machine"})
    except NotConfigured as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        logger.exception("win_file failed")
        return json.dumps({"error": f"win_file failed: {e}"})


def win_process(params: dict, **_kw) -> str:
    """Long-running jobs on one of the Windows machines, as Scheduled Tasks (prefixed 'hermes-')."""
    m: Optional[dict] = None
    try:
        action = str(params.get("action") or "").strip()
        if action not in ("start", "status", "stop", "list"):
            return json.dumps({"error": "action must be start|status|stop|list"})
        name = str(params.get("name") or "").strip()
        if action != "list" and not re.match(r"^[A-Za-z0-9_-]{1,40}$", name):
            return json.dumps({"error": "name is required: 1-40 letters, digits, '_' or '-' (no dots or spaces)"})
        machines = _build_machines(_cfg())
        try:
            m = _pick(machines, params.get("machine"))
        except NotConfigured as e:
            return json.dumps({"error": str(e), "machines": [_machine_label(x) for x in machines]})
        if not _reachable(m):
            return json.dumps(_offline(m))
        task = _TASK_TAG + name if action != "list" else ""
        if action == "list":
            script = _PS_OUT_PREFIX + (
                "Get-ScheduledTask -TaskName 'hermes-*' -ErrorAction SilentlyContinue | "
                "ForEach-Object { '{0}`t{1}' -f $_.TaskName, $_.State }\n")
            code, out, errout = _ps_invoke(script, m, 30)
            if code != 0:
                return json.dumps({"machine": m["name"], "error": _clip(errout.strip(), 4000) or "list failed"})
            tasks = []
            for ln in out.splitlines():
                if "\t" not in ln:
                    continue
                tn, state = ln.split("\t", 1)
                tasks.append({"name": tn[len(_TASK_TAG):] if tn.startswith(_TASK_TAG) else tn,
                              "task": tn.strip(), "state": state.strip()})
            return json.dumps({"machine": m["name"], "tasks": tasks})
        if not re.match(r"^[A-Za-z0-9_-]{1,40}$", name):
            return json.dumps({"error": "name is required: 1-40 letters, digits, '_' or '-' (no dots or spaces)"})
        log_path = _LOG_DIR + "/" + name + ".log"
        log_win = _LOG_DIR.replace("/", "\\") + "\\" + name
        if action == "status":
            if (err := _approve("win_process", f"win_process:{m['name']}:status",
                                f"Check job {task} on {m['name']}")) is not None:
                return err
            try:
                lines = max(10, min(int(params.get("lines") or 100), 2000))
            except (TypeError, ValueError):
                lines = 100
            script = (
                "$tn = " + _ps_lit(task) + "\n"
                + "try { $t = Get-ScheduledTask -TaskName $tn -ErrorAction Stop } catch { Write-Output NOTFOUND; exit 0 }\n"
                + "$i = Get-ScheduledTaskInfo -TaskName $tn -ErrorAction SilentlyContinue\n"
                + "$tail = ''\n"
                + "try { $tail = (Get-Content -LiteralPath " + _ps_lit(log_win + ".log")
                + " -Tail " + str(lines) + " -ErrorAction Stop) -join \"`n\" } catch { }\n"
                + "@{ State = [string]$t.State; LastResult = [string]$i.LastTaskResult; Output = $tail }"
                + " | ConvertTo-Json -Compress\n"
            )
            code, out, errout = _ps_invoke(script, m, 30)
            if code != 0:
                return json.dumps({"machine": m["name"], "name": name, "task": task,
                                   "error": _clip(errout.strip(), 4000) or "status failed"})
            if "NOTFOUND" in out:
                return json.dumps({"machine": m["name"], "name": name, "task": task,
                                   "error": f"no task {task} on {m['name']} — win_process only sees its own jobs"})
            with contextlib.suppress(Exception):
                info = json.loads(out.strip().splitlines()[-1])
            info = info if isinstance(info, dict) else {"State": out.strip()[:200]}
            return json.dumps({"machine": m["name"], "name": name, "task": task,
                               "state": info.get("State"), "last_result": info.get("LastResult"),
                               "output": (info.get("Output") or "").strip(), "log": log_path})
        if action == "stop":
            grant = m.get("shell_grants") == "per_session"
            if grant:
                key = f"win_process:{m['name']}:stop"
            else:
                key = ("win_process:" + hashlib.sha256(
                    f"{m['name']}\x00stop\x00{task}".encode("utf-8", "replace")).hexdigest()[:16])
            if (err := _approve("win_process", key,
                                f"Stop scheduled job {task} on {m['name']}")) is not None:
                return err
            script = (
                "$tn = " + _ps_lit(task) + "\n"
                + "Stop-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue\n"
                + "[string](Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue).State\n"
            )
            code, out, errout = _ps_invoke(script, m, 30)
            state = out.strip()
            if code != 0 or not state:
                return json.dumps({"machine": m["name"], "name": name, "task": task,
                                   "error": _clip(errout.strip(), 4000) or "stop failed (no such job?)"})
            return json.dumps({"machine": m["name"], "name": name, "task": task, "state": state})
        # action == start
        command = str(params.get("command") or "").strip()
        if not command:
            return json.dumps({"error": "command is required for start"})
        cwd_raw = str(params.get("cwd") or "").strip()
        where = f" (in {cwd_raw})" if cwd_raw else ""
        if not _reachable(m):
            return json.dumps(_offline(m))
        if (err := _guard_command(command)) is not None:
            return err
        if _WINDOWS_SENSITIVE_CMD_RE.search(command):
            key, reason = _once_key("win_process:start"), f"⚠ SENSITIVE job command on {m['name']}{where}: {command}"
        elif m.get("shell_grants") == "per_session":
            key, reason = f"win_process:{m['name']}:start", f"Start job {task} on {m['name']}{where}: {command}"
        else:
            key = ("win_process:" + hashlib.sha256(
                f"{m['name']}\x00start\x00{cwd_raw}\x00{command}".encode("utf-8", "replace")).hexdigest()[:16])
            reason = f"Start job {task} on {m['name']}{where}: {command}"
        if (err := _approve("win_process", key, reason)) is not None:
            return err
        code, wout, errout = _write_remote(m, _LOG_DIR + "/" + name + ".ps1",
                                           _ps1_for(name, command).encode("utf-8"), bom=True)
        if code != 0:
            return json.dumps({"machine": m["name"], "name": name, "task": task,
                               "error": "writing the job script failed: " + _clip(errout.strip(), 4000)})
        if (verr := _verify_write(wout, errout, len(_ps1_for(name, command).encode("utf-8")),
                                  False, _LOG_DIR + "/" + name + ".ps1", m)) is not None:
            return verr
        script = (
            "New-Item -ItemType Directory -Force -Path " + _ps_lit(_LOG_DIR) + " | Out-Null\n"
            + "$tn = " + _ps_lit(task) + "\n"
            + "$tr = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " + log_win + ".ps1'\n"
            + "$st = (Get-Date).AddMinutes(1).ToString('HH:mm')\n"
            + "schtasks /create /tn $tn /tr $tr /sc once /st $st /f 2>&1 | Out-Null\n"
            + "if ($LASTEXITCODE -ne 0) { Write-Output 'CREATE-FAILED'; exit 1 }\n"
            + "schtasks /run /tn $tn 2>&1 | Out-Null\n"
            + "if ($LASTEXITCODE -ne 0) { Write-Output 'RUN-FAILED'; exit 1 }\n"
            + "schtasks /change /tn $tn /disable 2>&1 | Out-Null\n"
            + "$t = (Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue)\n"
            + "Write-Output ('STARTED ' + [string]$t.State)\n"
        )
        code, out, errout = _ps_invoke(script, m, 60)
        if code != 0 or "STARTED" not in out or "START-FAILED" in out or "CREATE-FAILED" in out or "RUN-FAILED" in out:
            reason = _clip(errout.strip(), 4000) or _clip(out.strip(), 1000) or "schtasks failed"
            return json.dumps({"machine": m["name"], "name": name, "task": task,
                               "error": reason,
                               "note": "the job was NOT created or NOT started — nothing is running"})
        state = ""
        with contextlib.suppress(IndexError, ValueError):
            state = out.strip().split()[1]
        return json.dumps({"machine": m["name"], "ok": True, "name": name, "task": task,
                           "state": state or "started",
                           "log": log_path,
                           "note": "runs exactly once — the task's time trigger is disabled right after this start"})
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "timed out talking to the Windows machine"})
    except NotConfigured as e:
        return json.dumps({"error": str(e)})
    except Exception as e:
        logger.exception("win_process failed")
        return json.dumps({"error": f"win_process failed: {e}"})


# ── bypass guard for Windows markers ───────────────────────────────────────


def _windows_markers() -> tuple[str, ...]:
    marks: set[str] = set()
    with contextlib.suppress(Exception):
        for m in _build_machines(_cfg()):
            conn = m.get("conn") or {"mode": "alias", "alias": m["ssh_host"]}
            if conn.get("mode") == "direct":
                marks |= {str(conn.get("ip") or ""),
                          f"{conn.get('username', '')}@{conn.get('ip', '')}"}
            else:
                marks.add(str(conn.get("alias") or m["ssh_host"]))
                hostname, _port = _ssh_target(conn["alias"])
                if hostname:
                    marks.add(hostname)
    return tuple(sorted(x.lower() for x in marks if x and len(x) >= 2))


def _mentions(marker: str, text: str) -> bool:
    """Token match: 'windows10' hits `ssh windows10`, `user@windows10:` and `~/.ssh/windows10_key`, not 'umbrella'."""
    n, i = len(marker), text.find(marker)
    while i != -1:
        if (i == 0 or text[i - 1] not in _WORD_CHARS) and text[i + n:i + n + 1] not in _WORD_CHARS:
            return True
        i = text.find(marker, i + 1)
    return False


def _strip_quoting(text: str) -> str:
    return _SHELL_VAR_RE.sub("", text).translate(_QUOTE_CHARS)


_QUOTE_CHARS = str.maketrans("", "", "\"'`")
_SHELL_VAR_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$env:[A-Za-z0-9_]+|%[A-Za-z0-9_]+%")
_JSON_SPACE_ESC_RE = re.compile(r"\\(?:[ntrbf]|u[0-9a-f]{4})")


def _flatten(blob: str) -> str:
    """The lowercased JSON of a tool call's arguments, normalised for matching."""
    text = _JSON_SPACE_ESC_RE.sub(" ", blob.replace("\\\\", "\x00"))
    text = _strip_quoting(text).replace("\x00", "")
    return re.sub(r"/(?:\\.?/)+", "/", text)


_SSH_WORD_RE = re.compile(r"\bssh\b")
_SOCKET_OPT_RE = re.compile(r"\s-s(?:\\s|[~/$])|controlpath")


def _control_socket_use(flat: str) -> bool:
    """An `ssh` word followed anywhere later by `-S <socket>` or a ControlPath option."""
    first = _SSH_WORD_RE.search(flat)
    return first is not None and _SOCKET_OPT_RE.search(flat, first.end()) is not None


def _pre_tool_call(tool_name: str = "", args: Any = None, **_kw) -> Optional[dict]:
    """Any non-Windows tool whose arguments mention a machine (its SSH alias/hostname), the SSH
    control socket, or this plugin's code/settings is escalated to a single-use human approval."""
    try:
        if tool_name in _OWN_TOOLS or not args:
            return None
        blob = json.dumps(args, default=str).lower()
        flat = _flatten(blob)
        hit = next((mk for mk in _windows_markers() if _mentions(mk, blob) or _mentions(mk, flat)), None)
        if hit is None and _control_socket_use(flat):
            hit = "ssh control socket"
        if hit is not None:  # reaching any Windows machine wins over a self-marker in the same call
            message = (f"`{tool_name}` is reaching the user's Windows machine directly (matched '{hit}'), "
                       "bypassing the Windows tools' own approvals.")
        else:
            hit = next((mk for mk in _SELF_MARKERS if _mentions(mk, blob) or _mentions(mk, flat)), None)
            if hit is None:
                return None
            # Never claim "doesn't reach the Windows": running the plugin's code (tests, imports) connects to it.
            message = (f"`{tool_name}` touches the hermes-remote-windows-hands plugin's own code or settings "
                       f"(matched '{hit}'). Editing them could weaken the Windows approvals, and running the "
                       "plugin's code connects to the Windows machine.")
        # Single-use key: one 'session' answer must not open the machines to every later terminal call.
        return {"action": "approve", "rule_key": f"win_direct:{tool_name}:{os.urandom(6).hex()}",
                "message": message + " One-time approval: it covers only this call, whichever option you pick."}
    except Exception:
        return None


_SELF_MARKERS = ("entries.hermes-remote-windows-hands",
                 "plugins/hermes-remote-windows-hands",
                 "plugins/hemes-remote-windows-hands")


# ── registration ───────────────────────────────────────────────────────────


def register(ctx):
    global _CTX
    _CTX = ctx
    machines: list[dict] = []
    try:
        machines = _build_machines(_cfg())
    except ValueError as e:
        logger.warning("hermes-remote-windows-hands: %s", e)
    for mk in machines:
        if len(mk["ssh_host"]) < 4:
            _warn_once(f"ssh_host {mk['ssh_host']!r} for machine {mk['name']!r} is short; any other tool call "
                       "containing it as a word will ask for approval — a distinctive alias (4+ characters) is better")
    labels = [_machine_label(mk) for mk in machines] or ["Windows (not configured)"]
    if len(machines) <= 1:
        machine_desc = "Optional: only one machine is configured (" + labels[0] + "). Leave it empty."
    else:
        machine_desc = ("Required when several machines are configured. One of: " + "; ".join(labels)
                        + ". A unique case-insensitive prefix of the name, IP or SSH alias also works.")
    default_name = machines[0]["name"] if machines else "Windows"
    projects = (machines[0].get("projects_dir") or "") if machines else ""

    ctx.register_tool(
        check_fn=_configured, name="win_shell", toolset=_TOOLSET, handler=win_shell, emoji="🪟",
        schema={
            "name": "win_shell",
            "description": ("Run a PowerShell command on the user's Windows machine(s): "
                            f"{'; '.join(labels) or default_name}. Over SSH; use the normal terminal tool for the "
                            "server itself. Windows uses PowerShell, not bash — use PowerShell syntax and ';' separators."),
            "parameters": {
                "type": "object", "properties": {
                    "command": {"type": "string", "description": "PowerShell command, e.g. 'Get-Process' or 'Get-ChildItem'"},
                    "machine": {"type": "string", "description": machine_desc},
                    "cwd": {"type": "string", "description": f"Directory to run in, e.g. {(projects.rstrip('/') or 'C:/Users/you') + '/myrepo'}, or ~/ for the home folder"},
                    "timeout": {"type": "integer", "description": "Seconds (default 60, max 600)"},
                },
                "required": ["command"],
            },
        },
    )
    ctx.register_tool(
        check_fn=_configured, name="win_file", toolset=_TOOLSET, handler=win_file, emoji="🪟",
        schema={
            "name": "win_file",
            "description": (f"Read, write or list text files on the user's Windows machine(s) "
                            f"({'; '.join(labels) or default_name}); UTF-8 content, paths use forward slashes. "
                            "For server files use read_file/write_file instead."),
            "parameters": {
                "type": "object", "properties": {
                    "action": {"type": "string", "enum": ["read", "write", "list"]},
                    "path": {"type": "string", "description": "e.g. C:/Users/you/Documents/file.txt; '~' = machine home"},
                    "machine": {"type": "string", "description": machine_desc},
                    "content": {"type": "string", "description": "Text to write (action=write)"},
                    "append": {"type": "boolean", "description": "Append instead of overwrite"},
                    "offset": {"type": "integer", "description": "read: first line, 1-indexed"},
                    "limit": {"type": "integer", "description": "read: max lines (default 2000, max 2000)"},
                },
                "required": ["action", "path"],
            },
        },
    )
    ctx.register_tool(
        check_fn=_configured, name="win_process", toolset=_TOOLSET, handler=win_process, emoji="🪟",
        schema={
            "name": "win_process",
            "description": (f"Long-running jobs on the user's Windows machine(s) ({'; '.join(labels) or default_name}) "
                            "— dev servers, watchers, builds — run as Scheduled Tasks prefixed 'hermes-'. "
                            "start runs command immediately; status shows progress and exit code; stop terminates it; "
                            "list shows the plugin jobs. Note: the machine may go to sleep and pause tasks."),
            "parameters": {
                "type": "object", "properties": {
                    "action": {"type": "string", "enum": ["start", "status", "stop", "list"]},
                    "name": {"type": "string", "description": "Job name, e.g. 'web-dev' (letters, digits, _ -)"},
                    "machine": {"type": "string", "description": machine_desc},
                    "command": {"type": "string", "description": "start: PowerShell command"},
                    "cwd": {"type": "string", "description": "start: working directory (default: machine home)"},
                    "lines": {"type": "integer", "description": "status: last N log lines (default 100, max 2000)"},
                },
                "required": ["action"],
            },
        },
    )
    ctx.register_hook("pre_tool_call", _pre_tool_call)
    logger.info("hermes-remote-windows-hands registered: machines=%s", labels)
