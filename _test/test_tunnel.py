# -*- coding: utf-8 -*-
"""Offline test for vlan42_tunnel: playit is replaced by a small stand-in, so the tunnel
logic (find, make, wait for the address, reuse) is checked without an account."""
import ctypes
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vlan42_tunnel as T

OK = True


def check(name, cond):
    global OK
    print(("  OK  " if cond else "  FAIL ") + name)
    if not cond:
        OK = False


# ---------------------------------------------------------------- address choice
def test_address():
    tunnel = {"connect_addresses": [
        {"type": "ip4", "value": {"address": "1.2.3.4"}},
        {"type": "addr4", "value": {"address": "1.2.3.4:25565"}},
        {"type": "auto", "value": {"address": "cool.gl.at.ply.gg:25565"}}]}
    check("the playit name wins over a bare IP", T._address_of(tunnel) == "cool.gl.at.ply.gg:25565")
    check("a bare IP without a port is never shared", T._address_of(
        {"connect_addresses": [{"type": "ip4", "value": {"address": "1.2.3.4"}}]}) == "")


# ---------------------------------------------------------------- make vs reuse
class FakeAPI:
    def __init__(self, existing=None):
        self.existing = existing or []
        self.made = 0

    def __call__(self, secret, path, body=None):
        if path == "/v1/agents/rundata":
            return {"agent_id": "agent-1", "permissions": {"has_premium": True}}
        if path == "/v1/tunnels/list":
            rows = list(self.existing)
            if self.made:
                rows = [{"id": "t-new", "name": T.TUNNEL_NAME,
                         "connect_addresses": [{"type": "auto",
                                                "value": {"address": "v42.gl.at.ply.gg:4040"}}]}]
            return {"tunnels": rows}
        if path == "/v1/tunnels/create":
            self.made += 1
            assert body["protocol"]["details"]["port_type"] == "both"
            assert body["origin"]["data"]["config"]["fields"][1]["value"] == "4242"
            assert body["endpoint"]["details"]["region"] == "global"
            return {"id": "t-new"}
        raise AssertionError(path)


def test_make():
    api = FakeAPI()
    T._post, real = api, T._post
    try:
        addr = T.ensure_tunnel("secret", 4242, lambda line: None)
    finally:
        T._post = real
    check("a tunnel is made when the account has none", api.made == 1)
    check("its address comes back", addr == "v42.gl.at.ply.gg:4040")


def test_reuse():
    api = FakeAPI(existing=[{"id": "old", "name": T.TUNNEL_NAME,
                             "connect_addresses": [{"type": "auto",
                                                    "value": {"address": "old.gl.at.ply.gg:1"}}]}])
    T._post, real = api, T._post
    try:
        addr = T.ensure_tunnel("secret", 4242, lambda line: None)
    finally:
        T._post = real
    check("an existing tunnel is reused, not made again", api.made == 0)
    check("the old address is the one shared", addr == "old.gl.at.ply.gg:1")


def test_bad_key():
    def refuse(secret, path, body=None, timeout=25):
        raise RuntimeError("playit refused the secret key.")
    T._post, real = refuse, T._post
    try:
        try:
            T.ensure_tunnel("nope", 4242, lambda line: None)
            got = ""
        except RuntimeError as ex:
            got = str(ex)
    finally:
        T._post = real
    check("a refused key is a sentence, not a stack trace", "refused the secret key" in got)


def test_agent_location():
    check("the agent goes next to the settings, not beside the exe",
          os.path.dirname(T.agent_path()).endswith("V.Lan.42"))
    check("the downloaded program is playit's daemon, which reads --secret",
          T.agent_path().endswith("playitd-windows-x86_64.exe"))


# ---------------------------------------------------------------- checksum
TMP = tempfile.mkdtemp(prefix="v42tun_")
SRC = os.path.join(TMP, "source.bin")
with open(SRC, "wb") as f:
    f.write(os.urandom(1 << 20) + b"x" * 100000)          # over 1 MB, like the agent
GOOD = hashlib.sha256(open(SRC, "rb").read()).hexdigest()


def clean_state():
    for name in os.listdir(TMP):
        p = os.path.join(TMP, name)
        if name.startswith("playit-") or name.endswith(".part") or name.endswith(".sha256"):
            try:
                os.remove(p)
            except OSError:
                pass


REAL_STATE_DIR = T.state_dir
T.state_dir = lambda: TMP


def test_download_ok():
    clean_state()
    T._latest_agent_url, real = (lambda: ("file:///" + SRC.replace(os.sep, "/"), GOOD)), T._latest_agent_url
    try:
        path = T.download_agent(lambda line: None)
        ok = T.verify_agent(path)
    finally:
        T._latest_agent_url = real
    check("a matching checksum lets the agent through", ok)
    check("the expected checksum is kept next to the agent", os.path.exists(T.sha_path()))


def test_download_bad():
    clean_state()
    T._latest_agent_url, real = (lambda: ("file:///" + SRC.replace(os.sep, "/"), "0" * 64)), T._latest_agent_url
    try:
        try:
            T.download_agent(lambda line: None)
            msg = ""
        except RuntimeError as ex:
            msg = str(ex)
    finally:
        T._latest_agent_url = real
    check("a wrong checksum is refused", "checksum" in msg)
    check("and the bad file is deleted", not os.path.exists(T.agent_path()))


def test_download_no_hash():
    clean_state()
    T._latest_agent_url, real = (lambda: ("file:///" + SRC.replace(os.sep, "/"), "")), T._latest_agent_url
    try:
        try:
            T.download_agent(lambda line: None)
            got = False
        except RuntimeError:
            got = True
    finally:
        T._latest_agent_url = real
    check("no checksum means no download", got and not os.path.exists(T.agent_path()))


def test_tamper():
    clean_state()
    T._latest_agent_url, real = (lambda: ("file:///" + SRC.replace(os.sep, "/"), GOOD)), T._latest_agent_url
    try:
        T.download_agent(lambda line: None)
    finally:
        T._latest_agent_url = real
    with open(T.agent_path(), "ab") as f:
        f.write(b"tampered")
    check("a changed file fails the check", not T.verify_agent())
    return T.agent_path()


# ---------------------------------------------------------------- no child left behind
def alive(pid):
    """True while that pid is a running process. os.kill is not safe for this on Windows:
    it would end the process instead of looking at it."""
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x1000, False, pid)          # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    code = ctypes.c_ulong()
    ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
    k32.CloseHandle(h)
    return bool(ok) and code.value == 259            # STILL_ACTIVE


def wait_gone(pid, secs=8.0):
    end = time.time() + secs
    while time.time() < end and alive(pid):
        time.sleep(0.2)
    return not alive(pid)


# A fake agent: it waits for one line, then starts a child of its own and prints its pid.
# The job is assigned before that child exists, exactly as the app does with playit.
def test_output_reaches_the_box():
    p = subprocess.Popen([sys.executable, "-c",
                          "print('agent says hello'); print('agent says bye')"],
                         stdout=subprocess.PIPE)
    lines = []
    T._pump(p, lines.append)
    p.wait()
    check("what the agent prints reaches the report box", lines == ["agent says hello",
                                                                   "agent says bye"])


class FakeProc:
    """Stands in for a started agent: it lives, prints nothing and dies quietly."""
    _handle = 1

    def __init__(self):
        self.stdout = io.BytesIO(b"")

    def poll(self):
        return None

    def terminate(self):
        pass

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


def test_job_warning():
    lines = []
    tm = T.Tunnel(lines.append)
    keep = (T.ensure_tunnel, T.download_agent, T.verify_agent, T._job_for, T.subprocess.Popen)
    T.ensure_tunnel = lambda secret, port, log: "x.gl.at.ply.gg:1"
    T.download_agent = lambda log=None: "fake.exe"
    T.verify_agent = lambda path=None: True
    T._job_for = lambda proc: None
    T.subprocess.Popen = lambda *a, **k: FakeProc()
    try:
        tm.start("secret", 4242)
    finally:
        tm.stop()
        (T.ensure_tunnel, T.download_agent, T.verify_agent, T._job_for,
         T.subprocess.Popen) = keep
    check("a job that cannot be made is a warning on the screen",
          any("could not guard" in line for line in lines))


def test_direct_button():
    """The one-click way out: the tunnel window closes and the app hosts by itself."""
    import vplan42 as vp
    called = []

    class FakeTwin:
        def winfo_exists(self):
            return True

        def destroy(self):
            pass

    class FakeApp:
        tunnel = None
        twin = FakeTwin()

        def host_here(self):
            called.append(True)

    vp.App.tunnel_direct(FakeApp())
    check("the direct button starts hosting by itself", called == [True])


def test_secret_argument():
    argv = {}
    keep = (T.ensure_tunnel, T.download_agent, T.verify_agent, T._job_for, T.subprocess.Popen)
    T.ensure_tunnel = lambda secret, port, log: "x.gl.at.ply.gg:1"
    T.download_agent = lambda log=None: "fake.exe"
    T.verify_agent = lambda path=None: True
    T._job_for = lambda proc: None
    T.subprocess.Popen = lambda args, **kw: (argv.update(args=args), FakeProc())[1]
    tm = T.Tunnel(lambda line: None)
    try:
        tm.start("abc123", 4242)
    finally:
        tm.stop()
        (T.ensure_tunnel, T.download_agent, T.verify_agent, T._job_for,
         T.subprocess.Popen) = keep
    check("the daemon reads the key from --secret, not from the environment",
          argv.get("args", [])[1:] == ["--secret", "abc123"])


def test_free_plan():
    def api(secret, path, body=None):
        if path == "/v1/agents/rundata":
            return {"agent_id": "a", "permissions": {"has_premium": False}}
        raise AssertionError(path)
    T._post, real = api, T._post
    try:
        try:
            T.ensure_tunnel("secret", 4242, lambda line: None)
            got, kind = "", None
        except RuntimeError as ex:
            got, kind = str(ex), type(ex)
    finally:
        T._post = real
    check("a free account is told why TCP+UDP is refused", "Premium" in got)
    check("and the window can tell it apart from a real fault", kind is T.PlanError)


TREE = ("import subprocess, sys, time; print('ready', flush=True); sys.stdin.readline(); "
        "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        "print(c.pid, flush=True); time.sleep(60)")


def start_tree():
    p = subprocess.Popen([sys.executable, "-c", TREE], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    p.stdout.readline()                        # the fake agent is up, with no child yet
    return p


def child_of(p):
    p.stdin.write("go\n")
    p.stdin.flush()
    return int(p.stdout.readline().strip() or 0)


def test_stop_process():
    tm = T.Tunnel(lambda line: None)
    tm.proc = start_tree()
    tm.job = T._job_for(tm.proc)
    pid = tm.proc.pid
    kid = child_of(tm.proc)
    check("the fake agent has a child of its own", bool(kid) and alive(kid))
    tm.stop()
    check("Stop closes playit's process", tm.proc is None and tm.running is False)
    check("Stop closes the job handle too", tm.job is None)
    tm.stop()
    check("a second Stop does nothing", tm.proc is None)
    check("the process is gone, not only forgotten", wait_gone(pid))
    check("its child is gone as well", wait_gone(kid))


def test_crash_leaves_nothing():
    """A crash is a closed job handle: Windows then kills the whole tree."""
    proc = start_tree()
    job = T._job_for(proc)
    check("the agent is put in a kill-on-close job", bool(job))
    kid = child_of(proc)
    check("the fake agent has a child of its own", bool(kid) and alive(kid))
    T._close_job(job)
    check("the agent dies with the app", wait_gone(proc.pid))
    check("and the child the agent made dies too", wait_gone(kid))
    try:
        proc.kill()
    except Exception:
        pass


def test_start_refuses_tampered():
    tm = T.Tunnel(lambda line: None)
    (T.ensure_tunnel, T.download_agent), real = (
        (lambda secret, port, log: "x.gl.at.ply.gg:1"),
        (lambda log=None: T.agent_path())), (T.ensure_tunnel, T.download_agent)
    try:
        try:
            tm.start("secret", 4242)
            got = ""
        except RuntimeError as ex:
            got = str(ex)
    finally:
        T.ensure_tunnel, T.download_agent = real
    check("a tampered agent is never started", "checksum" in got and tm.proc is None)


def test_app_close_stops_tunnel():
    import vplan42 as vp
    tm = T.Tunnel(lambda line: None)
    tm.proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

    class FakeApp:
        tunnel = tm
        hangf = None
        closed = False

        def destroy(self):
            self.closed = True

    app = FakeApp()
    vp.App._finish_close(app)
    check("closing the app closes the tunnel", tm.proc is None and app.closed)


test_download_ok()
test_download_bad()
test_download_no_hash()
test_tamper()
test_start_refuses_tampered()
test_output_reaches_the_box()
test_secret_argument()
test_free_plan()
test_direct_button()
test_job_warning()
test_stop_process()
test_crash_leaves_nothing()
test_app_close_stops_tunnel()
T.state_dir = REAL_STATE_DIR
shutil.rmtree(TMP, ignore_errors=True)

test_address()
test_make()
test_reuse()
test_bad_key()
test_agent_location()
print("\nRESULT: " + ("tunnel logic works" if OK else "TUNNEL TEST FAILED"))
sys.exit(0 if OK else 1)
