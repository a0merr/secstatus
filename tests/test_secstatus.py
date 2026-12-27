"""Tests for the parts of secstatus that don't need root, systemd or eBPF."""
import importlib
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture
def s(tmp_path, monkeypatch):
    """A fresh module whose files live in a temp folder and whose sensors are quiet."""
    sys.modules.pop("secstatus", None)
    m = importlib.import_module("secstatus")
    for name, path in {"RUN_DIR": tmp_path, "STATE_DIR": tmp_path, "BASELINE": tmp_path / "listeners",
                       "OUT_BASELINE": tmp_path / "outbound", "EVENTS": tmp_path / "events",
                       "GEO_DB": tmp_path / "none.mmdb", "STATUS": tmp_path / "status"}.items():
        monkeypatch.setattr(m, name, str(path))
    monkeypatch.setattr(m, "listeners", lambda: {})
    monkeypatch.setattr(m, "outbound", lambda: {})
    monkeypatch.setattr(m, "context", lambda pid, depth=3: "")
    (tmp_path / "outbound").write_text("#learn-until 0\nfirefox\n")  # learning is over
    return m


def field(m, key):
    return dict(l.split("=", 1) for l in open(m.STATUS).read().splitlines() if "=" in l)[key]


# ---------- threat level ----------

def test_quiet_host_is_green(s):
    s.render()
    assert field(s, "LEVEL") == "GREEN"


def test_unknown_outbound_program_is_yellow_and_a_known_one_is_not(s, monkeypatch):
    monkeypatch.setattr(s, "outbound", lambda: {"firefox": ("203.0.113.9:443", 1)})
    s.render()
    assert field(s, "LEVEL") == "GREEN"
    monkeypatch.setattr(s, "outbound", lambda: {"xmrig": ("203.0.113.9:443", 1)})
    s.render()
    assert field(s, "LEVEL") == "YELLOW" and field(s, "OUTBOUND").startswith("xmrig@203.0.113.9:443")


def test_approving_a_program_clears_the_alert(s, monkeypatch):
    monkeypatch.setattr(s, "outbound", lambda: {"rsync": ("203.0.113.9:873", 1)})
    s.render()
    s.cli(["approve"])
    s.render()
    assert field(s, "LEVEL") == "GREEN"


def test_five_recent_auth_failures_are_red(s):
    now = int(time.time() * 1e6)
    for _ in range(5):
        s.handle({"MESSAGE": "Failed password for root from 203.0.113.9 port 22 ssh2",
                  "SYSLOG_IDENTIFIER": "sshd", "__REALTIME_TIMESTAMP": str(now)})
    s.render()
    assert field(s, "LEVEL") == "RED" and "203.0.113.9" in field(s, "LAST_FAIL")


def test_only_listeners_the_network_can_reach_raise_the_level(s, monkeypatch):
    s.render()  # writes an empty baseline
    monkeypatch.setattr(s, "listeners", lambda: {"tcp 127.0.0.1:5432": ("postgres", 1)})
    s.render()
    assert field(s, "LEVEL") == "GREEN"
    monkeypatch.setattr(s, "listeners", lambda: {"tcp 0.0.0.0:4444": ("nc", 1)})
    s.render()
    assert field(s, "LEVEL") == "YELLOW" and "4444" in field(s, "NEW")


# ---------- process names are chosen by the process, so they are untrusted ----------

HOSTILE = ["${exec reboot}", "a\nLEVEL=GREEN", "x;y@1.2.3.4", "$cpu"]


def conky_outbound(m):
    return next(l for l in open(m.RUN_DIR + "/conky.txt").read().splitlines() if l.startswith("OUTBOUND"))


@pytest.mark.parametrize("evil", HOSTILE)
def test_a_hostile_name_cannot_run_in_conky_or_forge_the_status(s, monkeypatch, evil):
    monkeypatch.setattr(s, "outbound", lambda: {s.safe_name(evil): ("203.0.113.9:443", 1)})
    s.render()
    shown = conky_outbound(s).replace("${color #F1FA8C}", "").replace("${color}", "")
    assert "$" not in shown
    assert field(s, "LEVEL") == "YELLOW"
    assert ";" not in field(s, "OUTBOUND")


@pytest.mark.skipif(sys.platform != "linux", reason="needs /proc and prctl")
def test_proc_name_cleans_a_real_process_that_renamed_itself():
    code = ("import ctypes,sys;ctypes.CDLL(None).prctl(15,b'${exec reboot}',0,0,0);"
            "print('ready',flush=True);sys.stdin.read()")
    child = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        child.stdout.readline()
        assert open(f"/proc/{child.pid}/comm").read().strip() == "${exec reboot}"  # the kernel allows it
        assert importlib.import_module("secstatus").proc_name(child.pid, "?") == "__exec reboot_"
    finally:
        child.communicate()


def test_every_sensor_cleans_names(s, monkeypatch):
    name, peer, _ = s.parse_bpf_line("C|999999999|${exec reboot}|203.0.113.9|443")
    assert (name, peer) == ("__exec reboot_", "203.0.113.9:443")
    fresh = importlib.reload(s)
    line = 'tcp 0 0 192.0.2.5:50000 203.0.113.9:443 users:(("${exec reboot}",pid=4242,fd=3))'
    monkeypatch.setattr(fresh.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=line))
    assert list(fresh.outbound()) == ["__exec reboot_"]
    monkeypatch.setattr(fresh.subprocess, "run", lambda *a, **k: SimpleNamespace(
        stdout='tcp LISTEN 0 5 0.0.0.0:4444 0.0.0.0:* users:(("${exec reboot}",pid=7,fd=3))'))
    assert fresh.listeners() == {"tcp 0.0.0.0:4444": ("__exec reboot_", 7)}


@pytest.mark.parametrize("name", ["firefox", "Socket Thread", "kworker/0:1", "g++", "(sd-pam)", "python3.12"])
def test_ordinary_names_are_unchanged(s, name):
    assert s.safe_name(name) == name


# ---------- credentials never reach the log ----------

@pytest.mark.parametrize("args, hidden", [
    (["curl", "-u", "me:hunter2", "https://x.test"], "hunter2"),
    (["curl", "-ume:hunter2", "https://x.test"], "hunter2"),
    (["curl", "--user=me:hunter2", "https://x.test"], "hunter2"),
    (["curl", "-H", "Authorization: Bearer hunter2"], "hunter2"),
    (["curl", "-HAuthorization: Bearer hunter2"], "hunter2"),
    (["curl", "https://x.test/?api_key=hunter2&q=1"], "hunter2"),
    (["git", "clone", "https://me:hunter2@x.test/r.git"], "hunter2"),
])
def test_redact_hides_credentials(s, args, hidden):
    assert hidden not in " ".join(s.redact(args))


def test_redact_leaves_ordinary_arguments_alone(s):
    args = ["rsync", "-u", "src/", "host:/dst"]
    assert s.redact(args)[0] == "rsync" and s.redact(["ls", "-la", "/tmp"]) == ["ls", "-la", "/tmp"]


# ---------- parsing ----------

@pytest.mark.parametrize("line, expected", [
    ("C|999999999|curl|203.0.113.9|443", ("curl", "203.0.113.9:443", 999999999)),
    ("C|999999999|curl|2001:db8::1|443", ("curl", "[2001:db8::1]:443", 999999999)),
    ("C|999999999|curl|::ffff:203.0.113.9|80", ("curl", "203.0.113.9:80", 999999999)),
    ("C|999999999|curl|127.0.0.1|80", None),
    ("C|999999999|curl|::1|80", None),
    ("Attaching 1 probe...", None),
    ("C|notapid|curl|203.0.113.9|80", None),
])
def test_parse_bpf_line(s, line, expected):
    assert s.parse_bpf_line(line) == expected


@pytest.mark.parametrize("sock, local", [("tcp 127.0.0.1:631", True), ("tcp [::1]:631", True),
                                         ("tcp 0.0.0.0:22", False), ("tcp *:80", False), ("tcp [::]:22", False)])
def test_is_local_only(s, sock, local):
    assert s.is_local_only(sock) is local


def test_country_marks_private_addresses_and_survives_no_database(s):
    assert s.country("192.168.1.10") == "LAN"
    assert s.country("8.8.8.8") == ""
    assert s.country("not an ip") == ""
