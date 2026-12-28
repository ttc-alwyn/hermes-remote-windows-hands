# tests/test_plugin.py — config parsing, machine resolution, path helpers.
# Run standalone: python3 tests/test_plugin.py   (also pytest-compatible)

import importlib.util
import json
import os
import pathlib

_HERE = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("winhands_plugin", _HERE / "__init__.py")
MOD = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MOD)


def _cfg(machines=None, **kw):
    c = {k: None for k in MOD._ALL_CFG_KEYS}
    if machines is not None:
        c["machines"] = machines
    c.update(kw)
    return c


def _machines(**kw):
    m = MOD._build_machines(_cfg(**kw))
    MOD._CFG_RAW = None
    return m


def _raise_or(exc, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc:
        return True
    raise AssertionError(f"expected {exc.__name__}, got none")


def test_legacy_single_machine():
    ms = _machines(ssh_host="TTC-Alwyn-Laptop", home="C:/Users/Alwyn",
                   name="Alwyn Laptop", shell_grants="per_session")
    assert len(ms) == 1 and ms[0]["name"] == "Alwyn Laptop"
    assert ms[0]["home"] == "C:/Users/Alwyn" and ms[0]["shell_grants"] == "per_session"


def test_machines_list_multi():
    ms = _machines(machines=[
        {"name": "Alwyn Laptop", "ssh_host": "TTC-Alwyn-Laptop", "home": "C:/Users/Alwyn"},
        {"name": "Office Desktop", "ssh_host": "WIN-OFFICE01", "home": "C:/Users/bob"},
    ])
    assert [m["name"] for m in ms] == ["Alwyn Laptop", "Office Desktop"]


def test_machines_as_json_string():
    ms = _machines(machines=json.dumps([
        {"name": "A", "ssh_host": "host-a", "home": "C:/Users/a"},
    ]))
    assert len(ms) == 1 and ms[0]["name"] == "A"


def test_unnamed_machines_get_default_names():
    ms = _machines(machines=[{"ssh_host": "host-a", "home": "C:/a"},
                             {"ssh_host": "host-b", "home": "C:/b"}])
    assert [m["name"] for m in ms] == ["Windows1", "Windows2"]


def test_legacy_merges_with_machines_and_dedupes():
    cfg = _cfg(machines=[{"name": "Lap", "ssh_host": "TTC-Alwyn-Laptop", "home": "C:/Users/Alwyn"}],
               ssh_host="TTC-Alwyn-Laptop2", home="C:/other", name="Desktop")
    ms = MOD._build_machines(cfg)
    MOD._CFG_RAW = None
    assert [m["ssh_host"] for m in ms] == ["TTC-Alwyn-Laptop", "TTC-Alwyn-Laptop2"]


def test_duplicate_host_dedupes():
    ms = _machines(machines=[{"ssh_host": "host-a", "home": "C:/a"},
                             {"ssh_host": "host-a", "home": "C:/a"}, {"ssh_host": "host-b", "home": "C:/b"}])
    assert len(ms) == 2


def test_duplicate_name_rejected():
    _raise_or(MOD.NotConfigured, _machines,
              machines=[{"name": "Same", "ssh_host": "h1", "home": "C:/a"},
                        {"name": "same", "ssh_host": "h2", "home": "C:/b"}])


def test_missing_home_rejected():
    _raise_or(MOD.NotConfigured, _machines, machines=[{"name": "A", "ssh_host": "h1"}])


def test_invalid_host_format_rejected():
    _raise_or(MOD.NotConfigured, _machines,
              machines=[{"name": "A", "ssh_host": "weird host!", "home": "C:/a"}])


def test_empty_config_not_configured():
    _raise_or(MOD.NotConfigured, _machines)


def _pick(ms, machine):
    try:
        return MOD._pick(ms, machine)
    finally:
        MOD._CFG_RAW = None


def test_pick_resolution():
    ms = _machines(machines=[{"name": "Alwyn Laptop", "ssh_host": "TTC-Alwyn-Laptop", "home": "C:/a"},
                             {"name": "B", "ssh_host": "host-b", "home": "C:/b"}])
    assert _pick(ms, "Alwyn Laptop") is ms[0]
    assert _pick(ms, "TTC-ALWYN-LAPTOP") is ms[0]       # alias, case-insensitive
    assert _pick(ms, "alwyn") is ms[0]                  # unique prefix
    assert _pick(ms, "host-b") is ms[1]


def test_pick_ambiguous_without_machine():
    ms = _machines(machines=[{"name": "A", "ssh_host": "h1", "home": "C:/a"},
                             {"name": "B", "ssh_host": "h2", "home": "C:/b"}])
    _raise_or(MOD.NotConfigured, _pick, ms, None)
    _raise_or(MOD.NotConfigured, _pick, ms, "h")  # prefix matches both


def test_pick_unknown_machine():
    ms = _machines(machines=[{"name": "A", "ssh_host": "h1", "home": "C:/a"}])
    _raise_or(MOD.NotConfigured, _pick, ms, "zzz")


def test_expand_per_machine_home():
    m = {"home": "C:/Users/Alwyn"}
    assert MOD._expand_m(m, "~") == "C:/Users/Alwyn"
    assert MOD._expand_m(m, "~/docs") == "C:/Users/Alwyn/docs"
    assert MOD._expand_m(m, "docs") == "C:/Users/Alwyn/docs"
    assert MOD._expand_m(m, "$HOME/x") == "C:/Users/Alwyn/x"


def test_root_index_and_sensitive_files():
    m = {"home": "C:/Users/Alwyn", "projects_dir": "D:/TTC",
         "write_roots": ["D:/TTC/Private Clients"]}
    assert MOD._root_index(m, "D:/TTC") == 0
    assert MOD._root_index(m, "D:/TTC/code/x.txt") == 0
    # inside BOTH roots (TTC contains Private Clients): first granted root wins
    assert MOD._root_index(m, "D:/TTC/Private Clients/notes.txt") == 0
    disjoint = {"home": "C:/Users/Alwyn", "projects_dir": "D:/Code", "write_roots": ["D:/Data"]}
    assert MOD._root_index(disjoint, "D:/Data/x.txt") == 1
    assert MOD._root_index(disjoint, "D:/Code/main.py") == 0
    assert MOD._root_index(m, "C:/Users/Alwyn/Desktop/x.txt") == -1
    assert MOD._root_index(m, "C:/") == -1
    assert MOD._SENSITIVE_FILE_RE.search("C:/Users/Alwyn/.ssh/config")
    assert MOD._SENSITIVE_FILE_RE.search("C:/Users/Alwyn/AppData/Local/x")
    assert MOD._SENSITIVE_FILE_RE.search("C:/ProgramData/hermes-logs/test.log")
    assert MOD._SENSITIVE_FILE_RE.search("C:/Users/Alwyn/notes.txt") is None
    assert MOD._SENSITIVE_FILE_RE.search("C:/Users") is None


def test_ps_lit_quotes():
    assert MOD._ps_lit("C:/Users/my work/x") == "'C:/Users/my work/x'"
    assert MOD._ps_lit("it's") == "'it''s'"


def test_direct_machine_minimal():
    ms = _machines(machines=[{"name": "Desk", "ip": "10.0.0.5", "username": "bob",
                              "home": "C:/Users/bob"}])
    m = ms[0]
    assert m["conn"]["mode"] == "direct" and m["conn"]["port"] == 22 and m["conn"]["key"] == ""
    assert m["ssh_host"] == "bob@10.0.0.5"
    assert MOD._machine_label(m) == "Desk (bob@10.0.0.5)"
    argv = MOD._ssh_cmd_argv(m, "echo hi")
    assert argv[-2:] == ["bob@10.0.0.5", "echo hi"] and argv[-3] == "--"
    assert "StrictHostKeyChecking=accept-new" in argv
    assert "-i" not in argv and "-p" not in argv
    assert "BatchMode=yes" in argv


def test_direct_machine_with_port_and_key():
    ms = _machines(machines=[{"name": "Desk", "ip": "10.0.0.5", "username": "bob",
                              "port": "2222", "key": "~/.ssh/id_win_key",
                              "home": "C:/Users/bob"}])
    m = ms[0]
    assert m["conn"]["port"] == 2222
    assert MOD._machine_label(m) == "Desk (bob@10.0.0.5:2222)"
    argv = MOD._ssh_cmd_argv(m, "cmd")
    assert argv[argv.index("-p") + 1] == "2222"
    assert "IdentitiesOnly=yes" in argv
    key_path = argv[argv.index("-i") + 1]
    assert key_path.endswith(os.path.join(".ssh", "id_win_key"))
    assert os.path.isabs(key_path)


def test_alias_machine_argv_untouched():
    ms = _machines(ssh_host="TTC-Alwyn-Laptop", home="C:/Users/Alwyn")
    argv = MOD._ssh_cmd_argv(ms[0], "hostname")
    assert argv[-2] == "TTC-Alwyn-Laptop"
    assert "StrictHostKeyChecking=accept-new" not in argv
    assert "-i" not in argv and "-p" not in argv


def test_pick_by_ip_and_username_at():
    ms = _machines(machines=[{"name": "A", "ip": "10.0.0.5", "username": "bob", "home": "C:/a"},
                             {"name": "B", "ssh_host": "host-b", "home": "C:/b"}])
    assert _pick(ms, "10.0.0.5") is ms[0]
    assert _pick(ms, "bob@10.0.0.5") is ms[0]
    assert _pick(ms, "10") is ms[0]          # unique ip prefix


def test_direct_requires_username():
    _raise_or(MOD.NotConfigured, _machines,
              machines=[{"name": "A", "ip": "10.0.0.5", "home": "C:/a"}])


def test_direct_port_range_rejected():
    _raise_or(MOD.NotConfigured, _machines,
              machines=[{"name": "A", "ip": "10.0.0.5", "username": "b", "port": "99999",
                         "home": "C:/a"}])


def test_direct_bad_port_rejected():
    _raise_or(MOD.NotConfigured, _machines,
              machines=[{"name": "A", "ip": "10.0.0.5", "username": "b", "port": "abc",
                         "home": "C:/a"}])


def test_alias_wins_when_ip_also_present():
    ms = _machines(machines=[{"name": "A", "ssh_host": "h-alias", "ip": "10.0.0.5",
                              "username": "bob", "home": "C:/a"}])
    assert ms[0]["conn"]["mode"] == "alias" and ms[0]["conn"]["alias"] == "h-alias"


def test_windows_markers_direct_only():
    MOD._CFG_RAW = _cfg(machines=[{"name": "Desk", "ip": "10.55.55.5", "username": "bob",
                                   "home": "C:/b"}])
    try:
        marks = MOD._windows_markers()
    finally:
        MOD._CFG_RAW = None
    assert "10.55.55.5" in marks and "bob@10.55.55.5" in marks
    assert not any("ssh " in x for x in marks)


def test_clip():
    assert len(MOD._clip("x" * 30000, 100)) <= 140


if __name__ == "__main__":
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    for n, f in fns:
        f()
        print(f"PASS {n}")
    print(f"ALL {len(fns)} TESTS PASSED")
