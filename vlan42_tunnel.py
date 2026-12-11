# -*- coding: utf-8 -*-
"""
V.Lan.42 - the playit.gg tunnel.

Opening a port in the router is the one step most players cannot do: the router page is
in another language, the address changes, and a mobile network has no page at all. This
module removes that step. playit.gg keeps a public address and forwards it to the PC that
runs the network, so nobody forwards a port and no server of ours carries the traffic.

How it works, in the order it runs:

  1. The player makes a free playit.gg account and copies the *agent secret key* from
     https://playit.gg/account/agents. The key is kept in vlan42.json.
  2. playit's own daemon (playitd-windows-x86_64.exe, never our own tunnel code) is
     downloaded once to %LOCALAPPDATA%\\V.Lan.42. It renews its certificates and reconnects
     by itself.
  3. One tunnel is made with playit's API: TCP+UDP on one public port, pointing at
     127.0.0.1:4242 on this PC. The same tunnel is reused on the next start.
  4. The daemon is started as `playitd --secret <key>`: that is the flag it reads, checked
     against the real 2.0.1 binary. The address playit gave the tunnel is the one to type.

playit's free plan carries UDP only. A TCP or TCP+UDP tunnel is Premium, and this game
needs TCP for sign-in and chat, so the free plan is refused with a clear sentence before
anything is made. Premium (about $3 a month) or direct hosting by the player are the two
ways that work.

The API calls are playit's own (the same ones its website sends). Everything here fails
with a short sentence a player can read, never with a stack trace.

The agent runs inside a Windows *job object* that kills it, and every child it makes, the
moment this app dies - a normal close, a crash, even End Task. Nothing of playit stays
behind with a public address and no game behind it.
"""
import hashlib
import json
from collections import deque
import os
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

API = "https://api.playit.gg"
AGENT_NAME = "playitd-windows-x86_64.exe"       # the daemon; the other exe is only a CLI
AGENT_PAGE = "https://playit.gg/account/agents"
LATEST_URL = "https://api.github.com/repos/playit-cloud/playit-agent/releases/latest"
# used when GitHub cannot answer, so the download still works offline of the API
PINNED_AGENT = ("https://github.com/playit-cloud/playit-agent/releases/download/"
                "v2.0.1/playitd-windows-x86_64.exe")
# GitHub publishes the sha256 of every asset. This is the one of PINNED_AGENT, used when
# GitHub's API cannot answer, so the pinned download is checked as well.
PINNED_SHA256 = "353db667a5649eeea26f93a57a2a1703ad9dc27f243585089ba4e3c50bc469e9"
TUNNEL_NAME = "V-Lan-42"
UA = "V.Lan.42"


class PlanError(RuntimeError):
    """The key works, but playit's free plan does not carry this tunnel. The window offers
    direct hosting instead, which needs no account at all."""


def state_dir():
    base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    folder = os.path.join(base, "V.Lan.42")
    try:
        os.makedirs(folder, exist_ok=True)
        return folder
    except OSError:
        return tempfile.gettempdir()


def agent_path():
    return os.path.join(state_dir(), AGENT_NAME)


# ------------------------------------------------------------- kill with the app
_JOB_FLAGS = 0x2000                 # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
_JOB_INFO = 9                       # JobObjectExtendedLimitInformation


def _job_for(proc):
    """Put the agent in a job that dies with this process. Windows closes every handle
    when a process ends, and a closed job kills all of its processes, so a crash leaves
    no playit behind - including the children the agent starts itself."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class Counters(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in
                        ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                         "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", Basic),
                        ("IoInfo", Counters),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                                wintypes.LPVOID, wintypes.DWORD]
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = Extended()
        info.BasicLimitInformation.LimitFlags = _JOB_FLAGS
        if not k32.SetInformationJobObject(job, _JOB_INFO, ctypes.byref(info),
                                           ctypes.sizeof(info)):
            k32.CloseHandle(job)
            return None
        if not k32.AssignProcessToJobObject(job, int(proc._handle)):
            k32.CloseHandle(job)
            return None
        return job
    except Exception:
        return None


def _close_job(job):
    """Closing the job is what kills the agent and its children."""
    if not job or os.name != "nt":
        return
    try:
        import ctypes
        ctypes.windll.kernel32.CloseHandle(job)
    except Exception:
        pass


def sha_path():
    """The expected checksum of the agent, written next to it when it is downloaded."""
    return agent_path() + ".sha256"


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_agent(path=None):
    """True only when the file on disk still matches the checksum GitHub gave for it.
    A missing checksum counts as a failure: an unchecked exe is never started."""
    path = path or agent_path()
    try:
        with open(sha_path(), encoding="utf-8") as f:
            expected = f.read().strip().lower()
    except OSError:
        return False
    if len(expected) != 64:
        return False
    try:
        return sha256_of(path) == expected
    except OSError:
        return False


# -------------------------------------------------------------------- playit API
def _post(secret, path, body=None):
    """One API call. Returns the 'data' part, or raises RuntimeError with a readable line."""
    req = urllib.request.Request(
        API + path,
        data=json.dumps(body or {}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Agent-Key {secret}",
                 "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            raw = r.read()
    except urllib.error.HTTPError as ex:
        detail = ""
        try:
            detail = ex.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        if ex.code in (401, 403):
            raise RuntimeError("playit refused the secret key. Copy the key again from "
                               "playit.gg/account/agents.")
        if ex.code == 429:
            raise RuntimeError("playit asked us to slow down. Wait a minute and try again.")
        raise RuntimeError(f"playit answered {ex.code}. {detail}".strip())
    except Exception as ex:
        raise RuntimeError(f"playit could not be reached ({ex}).")
    try:
        answer = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        raise RuntimeError("playit sent an answer we could not read.")
    if str(answer.get("status", "")).lower() != "success":
        why = answer.get("data") or answer.get("status") or "unknown reason"
        raise RuntimeError(f"playit refused the request: {why}")
    return answer.get("data") or {}


def _address_of(tunnel):
    """The address to share, best first: playit's own name, then a plain IPv4."""
    got = {}
    for item in tunnel.get("connect_addresses") or []:
        addr = (item.get("value") or {}).get("address")
        if addr:
            got.setdefault(item.get("type"), addr)
    return next((got[k] for k in ("domain", "auto", "addr4", "addr6") if got.get(k)), "")


def ensure_tunnel(secret, port=4242, log=print):
    """Make (or find) one tunnel from playit to 127.0.0.1:port and return its address.

    A new tunnel has no address for the first seconds, so this asks playit six more times
    before it gives up. An empty answer is not an error: the tunnel is up and the player
    can read the address on playit.gg.
    """
    run = _post(secret, "/v1/agents/rundata")
    agent_id = run.get("agent_id")
    if not agent_id:
        raise RuntimeError("playit did not say which agent this key belongs to.")
    log("playit: agent found.")
    premium = (run.get("permissions") or {}).get("has_premium")
    if premium is False:
        raise PlanError("The free playit plan does not allow a TCP+UDP tunnel, and this "
                        "game needs both. Use playit Premium, or press Host directly "
                        "below - it needs no account.")
    tunnels = _post(secret, "/v1/tunnels/list").get("tunnels") or []
    mine = next((t for t in tunnels if t.get("name") == TUNNEL_NAME), None)
    if mine is None:
        log("playit: making a TCP+UDP tunnel to 127.0.0.1:%d..." % port)
        made = _post(secret, "/v1/tunnels/create", {
            "name": TUNNEL_NAME,
            "protocol": {"type": "raw-ports",
                         "details": {"port_type": "both", "port_count": 1,
                                     "software_description": TUNNEL_NAME}},
            "origin": {"type": "agent",
                       "data": {"agent_id": agent_id,
                                "config": {"fields": [
                                    {"name": "local_ip", "value": "127.0.0.1"},
                                    {"name": "local_port", "value": str(port)}]}}},
            "endpoint": {"type": "region", "details": {"region": "global", "port": None}},
            "enabled": True})
        mine = {"id": made.get("id")}
        log("playit: tunnel made.")
    tid = mine.get("id")
    if not tid:
        raise RuntimeError("playit made a tunnel but gave no id for it.")
    for wait in (0, 2, 3, 5, 10, 20, 40):
        time.sleep(wait)
        for t in (_post(secret, "/v1/tunnels/list").get("tunnels") or []):
            if t.get("id") == tid:
                addr = _address_of(t)
                if addr:
                    return addr
    return ""


# ----------------------------------------------------------------------- agent
def _latest_agent_url():
    """(download url, sha256) of the newest Windows agent, or the pinned pair."""
    try:
        req = urllib.request.Request(LATEST_URL, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        for asset in data.get("assets") or []:
            if asset.get("name") == AGENT_NAME and asset.get("browser_download_url"):
                digest = str(asset.get("digest") or "")
                sha = digest.split(":", 1)[1].strip().lower() if digest.startswith("sha256:") else ""
                return asset["browser_download_url"], sha
    except Exception:
        pass
    return PINNED_AGENT, PINNED_SHA256


def _remove(*paths):
    for p in paths:
        try:
            os.remove(p)
        except OSError:
            pass


def download_agent(log=print):
    """Put playit's own agent next to the settings, once, and check its checksum before
    it is ever run. Returns the exe path."""
    path = agent_path()
    if os.path.exists(path) and verify_agent(path):
        return path
    url, expected = _latest_agent_url()
    if not expected:
        raise RuntimeError("GitHub gave no checksum for the playit agent, so it was not "
                           "downloaded. Try again later.")
    log("Downloading the playit agent (about 9 MB)...")
    tmp = path + ".part"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=90) as r, open(tmp, "wb") as f:
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                f.write(chunk)
        if os.path.getsize(tmp) < 1 << 20:
            raise RuntimeError("the download was too small")
        got = sha256_of(tmp)
        if got != expected:
            raise RuntimeError("the checksum does not match. The file was thrown away "
                               "and will not be run. Try the download again.")
        os.replace(tmp, path)
        with open(sha_path(), "w", encoding="utf-8") as f:
            f.write(expected + "\n")
    except Exception as ex:
        _remove(tmp, path, sha_path())
        if isinstance(ex, RuntimeError):
            raise
        raise RuntimeError(f"The playit agent could not be downloaded ({ex}). "
                           "Check the internet connection and try again.")
    log("playit agent ready (checksum checked).")
    return path


def _pump(proc, log):
    """Copy what the agent prints to the report box, line by line, until it closes. The
    agent says why it stopped there, so the reason is on the screen and not in a pipe."""
    try:
        for raw in iter(proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip()
            if line:
                log(line)
    except Exception:
        pass


class Tunnel:
    """One running tunnel: playit's agent as a child process, plus its address."""

    def __init__(self, log=print):
        self.log = log
        self.proc = None
        self.job = None
        self.address = ""
        self.tail = deque(maxlen=20)      # the last lines, for the "stopped at once" error

    def start(self, secret, port=4242):
        secret = (secret or "").strip()
        if not secret:
            raise RuntimeError("Paste the playit agent secret key first.")
        self.address = ensure_tunnel(secret, port, self.log)
        exe = download_agent(self.log)
        if not verify_agent(exe):
            raise RuntimeError("The playit agent failed its checksum check, so it was not "
                               "started. Press Start again to download a clean copy.")
        kw = {"creationflags": 0x08000000} if os.name == "nt" else {}   # CREATE_NO_WINDOW
        try:
            self.proc = subprocess.Popen([exe, "--secret", secret], stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, **kw)
        except Exception as ex:
            raise RuntimeError(f"The playit agent did not start ({ex}).")
        self.job = _job_for(self.proc)      # from here on Windows kills it with the app
        if not self.job:
            self.log("Warning: Windows could not guard the playit process. If this app "
                     "crashes, close playit in Task Manager.")
        threading.Thread(target=_pump, args=(self.proc, self._keep), daemon=True).start()
        time.sleep(1.5)
        if self.proc.poll() is not None:
            raise RuntimeError("The playit agent stopped at once. " +
                               (" | ".join(list(self.tail)[-4:]) or "Check the secret key."))
        self.log(f"Tunnel is up. Share this address: {self.address or '(waiting for playit)'}")

    def _keep(self, line):
        self.tail.append(line)
        self.log(line)

    def stop(self):
        """Close playit's process and everything it started. Safe to call twice: the app
        calls it on exit and the Stop button calls it as well."""
        proc, job = self.proc, self.job
        self.proc, self.job = None, None
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        _close_job(job)                     # children the parent left behind die here too
        self.log("Tunnel stopped.")

    @property
    def running(self):
        return self.proc is not None and self.proc.poll() is None
