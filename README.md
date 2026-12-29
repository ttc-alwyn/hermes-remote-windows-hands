# hermes-remote-windows-hands (v0.3.0)

One Hermes brain on the server; the tools drive Windows machines over plain OpenSSH.
No agent, no model, nothing to install on the Windows side.

Lineage: based on **hermes-remote-hands** (macOS counterpart) by
[Vishnu Aithal](https://github.com/Vishnu-Aithal/hermes-remote-hands) — same
hands-over-SSH design and approval architecture — rebuilt for Windows with a
different transport and tool set.

## Tools

| Tool | What it does |
|---|---|
| `win_shell`   | Run a PowerShell command on a machine (exit code, stdout, stderr) |
| `win_file`    | Read / write / list text files (UTF-8, 5MB write cap) |
| `win_process` | Start / status / stop / list long jobs as Scheduled Tasks (tasks are prefixed `hermes-`) |

All three take an optional **`machine`** parameter — the entry's `name`, its **IP**,
`username@ip`, or (alias mode) its SSH alias (case-insensitive; a unique prefix works).
With exactly one machine configured the parameter may be omitted; with several, omitting
it returns an error listing the machines.

## Adding a machine — the easy way (direct connection)

Configure everything right in the plugin settings (`config.yaml` →
`plugins.entries.hermes-remote-windows-hands.settings.machines`). **No `~/.ssh/config`
editing, no host-key footwork** — the first connection auto-trusts the machine's host
key, then stays strict against key changes (accept-new):

```yaml
machines:
  - name: My Laptop                         # how the tools address it
    ip: 192.168.1.50                           # IP or LAN hostname of the machine
    username: you                            # Windows account to log in with
    key: ~/.ssh/id_win_laptop        # private key file on THIS server (optional)
    port: 22                                   # optional, default 22
    home: C:/Users/you                       # the account's home on the machine
    projects_dir: D:/Projects                       # optional; file-write grants cover it
    write_roots: ["D:/Projects/Client Work"]    # optional, more granted folders
    shell_grants: per_session                  # per_command (default) or per_session
```

### Per machine you need (done on the server Hermes runs on)

1. **A key pair.** Generate one if needed: `ssh-keygen -t ed25519 -f ~/.ssh/id_win_laptop -N ""`,
   then put the **public** half into the Windows account's
   `%USERPROFILE%\.ssh\authorized_keys` (for **admin** accounts Windows instead reads
   `C:\ProgramData\ssh\administrators_authorized_keys` — its ACLs must be
   `SYSTEM + Administrators` only or OpenSSH silently ignores it).
2. **SSH server on** (Windows: Settings → Apps → Optional Features → OpenSSH Server),
   reachable on `ip:port`.
3. Add the entry above. Keys only — **passwords are not supported** (the plugin always
   runs `BatchMode=yes`, so a password prompt is a hard failure, never a hang).

The `key` file must be `chmod 600` on this server. Leave `key` empty to use the default
`~/.ssh/id_*` keys or an ssh agent (`SSH_AUTH_SOCK`).

## Advanced: alias mode

For machines whose connection you already manage in `~/.ssh/config`:

```yaml
  - name: Office Desktop
    ssh_host: WIN-OFFICE01        # Host alias from your ~/.ssh/config
    home: C:/Users/someone
```

That block in `~/.ssh/config` decides user, port, key, and host-key policy; the alias
must log in key-only (`ssh WIN-OFFICE01 true` succeeds without prompts). If the host key
isn't known yet, seed it once: `ssh -o StrictHostKeyChecking=accept-new <alias> true`.

Both forms mix freely in one `machines` list; the legacy single-machine keys
(`ssh_host`, `home`, `name`, `projects_dir`, `write_roots`, `shell_grants`) still work
and merge in as one machine unless a `machines` entry covers that alias. A JSON string
form of the list is accepted too.

## Approvals

Every call goes through Hermes's approval gate. What needs approving, exactly:
`win_shell` commands and `win_process` starts per exact text (or once per conversation
when `shell_grants: per_session`), file reads/writes per folder or exact path, task
status/stop per job, and the task list once per session — grants never cross machines.
Key material (`.ssh`), credential stores (`AppData`, `NTUSER.DAT`, …) and system
folders always prompt, whatever the mode. Any *other* tool whose arguments mention a machine
(its name, IP, username@ip or alias/hostname) is escalated to a one-time human approval
(bypass guard).

## Notes

- Commands run through the remote default shell inside
  `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand …`
  (UTF-16 base64) — no quoting escapes needed, works under cmd.exe or PowerShell defaults.
- `win_process` writes the job to `C:\ProgramData\hermes-logs\<name>.ps1`, logs to
  `C:\ProgramData\hermes-logs\<name>.log`, creates the task and starts it immediately —
  the task's time trigger is disabled right after, so a job runs exactly once.
- Unicode is preserved end to end: the console code page is pinned to UTF-8 (65001) in every script.
- Tests: `python3 tests/test_plugin.py` from the plugin directory.
