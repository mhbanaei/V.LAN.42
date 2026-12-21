# -*- coding: utf-8 -*-
"""
VLan host-based core.

One player creates a room and becomes the host. The host owns membership,
assigns virtual IPs, runs the Wintun adapter and forwards every LAN packet
between members (star topology). No central server is used.

Wire format: V42H | kind(1) | uid(4) | nonce(12) | AES-GCM ciphertext
kind b"C" is control JSON, kind b"D" is one raw IPv4 packet.
"""

import base64
import ctypes
import hashlib
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.request

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import vlan42_sig as vsig

APP_NAME = "VLan"
IFACE = "VLan"
BG, CARD, CARD2, LINE = "#0b0a09", "#131110", "#1d1915", "#2f2820"
ACC, ACC_H, ACC_TXT = "#f5a623", "#ffbb3d", "#1a1000"
TXT, MUTED = "#f6f1e7", "#a39a8c"
GREEN, YELLOW, RED, GRAY, BLUE = "#3ecf8e", "#f5a623", "#ef5f5f", "#6f675e", "#e8a33a"
SIDE, GOLD_DIM, GOLD_LINE = "#100e0c", "#7a5a18", "#4a3a1c"
MAGIC = b"V42H"
INV_PREFIX = "V42-"
ROOM_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ"
ROOM_CODE_LEN = 5
DISCOVER_MAGIC = b"V42Q"
DISCOVER_REPLY = b"V42I"
DEFAULT_PORT = 42420
DEFAULT_MTU = 1280
LOOKUP_URL = "https://ntfy.sh"
LOOKUP_URLS = ("https://ntfy.sh", "https://ntfy.envs.net",
               "https://ntfy.adminforge.de", "https://ntfy.mzte.de")
LOOKUP_TOPIC_PREFIX = "v42-rdv-"
LOOKUP_MAX_AGE = 3600.0
LOOKUP_CLOCK_SKEW = 900.0   # PC clocks can differ; tolerate up to 15 minutes
LOOKUP_PUBLISH_EVERY = 30.0
PUNCH_MAX_AGE = 15.0
PUNCH_EVERY = 2.0
STUN_SERVERS = (("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478),
                ("stun.nextcloud.com", 3478), ("stun.sipgate.net", 3478))
STUN_COOKIE = 0x2112A442
MAX_CLIENTS = 253

if getattr(sys, "frozen", False):
    APP_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    APP_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))


def log_quiet(*_a, **_k):
    pass


def run(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30).returncode == 0
    except Exception:
        return False


def bigbuf(sock):
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, 4 << 20)
        except OSError:
            pass


def local_ips():
    out = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            out.append(s.getsockname()[0])
        finally:
            s.close()
    except Exception:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in out:
                out.append(ip)
    except Exception:
        pass
    return [ip for ip in out if not ip.startswith("127.")]


def pick_subnet():
    """Pick a /24 that does not overlap the host's own local networks."""
    busy = set()
    for ip in local_ips():
        try:
            busy.add((struct.unpack("!I", socket.inet_aton(ip))[0] >> 8) & 0xFFFFFF)
        except OSError:
            pass
    for second in range(42, 60):
        if ((10 << 16) | (second << 8)) not in busy:
            return f"10.{second}.0", 24
    return "10.42.0", 24


# ------------------------------------------------------------------ Wintun adapter
def wintun_dll():
    cands = [os.path.join(APP_DIR, "wintun.dll"),
             os.path.join(os.path.dirname(os.path.abspath(__file__)), "wintun.dll")]
    if getattr(sys, "_MEIPASS", None):
        cands.insert(1, os.path.join(sys._MEIPASS, "wintun.dll"))
    for p in cands:
        if os.path.isfile(p):
            return os.path.abspath(p)
    raise OSError("wintun.dll was not found. Keep it next to VLan.exe.")


class Tun:
    """Wintun layer-3 virtual adapter."""

    def __init__(self, dll, name=IFACE):
        self.name = name
        self.w = ctypes.WinDLL(dll, use_last_error=True)
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        c_void_p, c_uint32, c_wchar_p = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p
        ptr32 = ctypes.POINTER(c_uint32)
        sigs = {
            "WintunOpenAdapter": ([c_wchar_p], c_void_p),
            "WintunCreateAdapter": ([c_wchar_p, c_wchar_p, c_void_p], c_void_p),
            "WintunStartSession": ([c_void_p, c_uint32], c_void_p),
            "WintunGetReadWaitEvent": ([c_void_p], c_void_p),
            "WintunReceivePacket": ([c_void_p, ptr32], c_void_p),
            "WintunReleaseReceivePacket": ([c_void_p, c_void_p], None),
            "WintunAllocateSendPacket": ([c_void_p, c_uint32], c_void_p),
            "WintunSendPacket": ([c_void_p, c_void_p], None),
            "WintunEndSession": ([c_void_p], None),
            "WintunCloseAdapter": ([c_void_p], None),
        }
        for fname, (args, restype) in sigs.items():
            fn = getattr(self.w, fname)
            fn.argtypes = args
            fn.restype = restype
        self.k32.WaitForSingleObject.argtypes = [c_void_p, c_uint32]
        self.k32.WaitForSingleObject.restype = c_uint32
        self.ad = self.w.WintunOpenAdapter(name) or self.w.WintunCreateAdapter(name, "VLan", None)
        if not self.ad:
            raise OSError("Could not create the virtual adapter. Run the app as Administrator.")
        self.ses = self.w.WintunStartSession(self.ad, 0x400000)
        if not self.ses:
            self.w.WintunCloseAdapter(self.ad)
            raise OSError("Could not open the virtual adapter session.")
        self.ev = self.w.WintunGetReadWaitEvent(self.ses)
        self.lock = threading.Lock()
        self.alive = True

    def configure(self, ip, prefix=24):
        if not configure_adapter(self.name, ip, prefix, verify=lambda: wait_for_ip(ip)):
            raise OSError(f"Could not set virtual IP {ip} on adapter {self.name}. Run the app as Administrator.")

    def read_loop(self, cb):
        size = ctypes.c_uint32()
        while self.alive:
            p = self.w.WintunReceivePacket(self.ses, ctypes.byref(size))
            if p:
                data = ctypes.string_at(p, size.value)
                self.w.WintunReleaseReceivePacket(self.ses, p)
                try:
                    cb(data)
                except Exception:
                    pass
            elif ctypes.get_last_error() == 259:
                self.k32.WaitForSingleObject(self.ev, 500)
            else:
                time.sleep(0.05)

    def write(self, data):
        if not self.alive:
            return
        with self.lock:
            p = self.w.WintunAllocateSendPacket(self.ses, len(data))
            if p:
                ctypes.memmove(p, data, len(data))
                self.w.WintunSendPacket(self.ses, p)

    def close(self):
        self.alive = False
        try:
            self.w.WintunEndSession(self.ses)
            self.w.WintunCloseAdapter(self.ad)
        except Exception:
            pass


def adapter_commands(name, ip, prefix=24):
    mask = "255.255.255.0" if prefix == 24 else "255.255.0.0"
    return [
        f'netsh interface ip set address name="{name}" static {ip} {mask}',
        f'netsh interface ipv4 set subinterface "{name}" mtu={DEFAULT_MTU} store=active',
        f'netsh interface ipv4 set interface "{name}" metric=5',
    ]


def ip_ready(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


def wait_for_ip(ip, timeout=8.0):
    """Windows applies an adapter IP asynchronously. Wait until it is usable."""
    end = time.time() + timeout
    while time.time() < end:
        if ip_ready(ip):
            return True
        time.sleep(0.2)
    return False


def configure_adapter(name, ip, prefix=24, runner=run, sleeper=time.sleep, verify=None):
    """Assign the virtual IP, MTU and route metric. Return False if the IP fails."""
    cmds = adapter_commands(name, ip, prefix)
    ok = False
    for i in range(12):
        if runner(cmds[0]):
            ok = True
            break
        sleeper(0.4 + 0.2 * i)
    if not ok:
        return False
    runner(cmds[1])
    runner(cmds[2])
    if verify is not None and not verify():
        return False
    return True


FIREWALL_NAMES = ("VLan", "VLan-out", "VLan-LAN-TCP",
                  "VLan-LAN-UDP", "VLan-LAN-PING")
OLD_FIREWALL_NAMES = ("V-Lan-42", "V-Lan-42-out", "V-Lan-42-LAN-TCP",
                      "V-Lan-42-LAN-UDP", "V-Lan-42-LAN-PING")


def firewall_commands(exe, subnet="10.0.0.0/8"):
    add = "netsh advfirewall firewall add rule"
    return [
        f'{add} name="VLan" dir=in action=allow program="{exe}" protocol=UDP',
        f'{add} name="VLan-out" dir=out action=allow program="{exe}"',
        f'{add} name="VLan-LAN-TCP" dir=in action=allow protocol=TCP localport=1024-65535 remoteip={subnet} profile=any',
        f'{add} name="VLan-LAN-UDP" dir=in action=allow protocol=UDP localport=1024-65535 remoteip={subnet} profile=any',
        f'{add} name="VLan-LAN-PING" dir=in action=allow protocol=icmpv4:8,any remoteip={subnet} profile=any',
    ]


def firewall_rules(log=log_quiet, runner=run, flag=None, exe=None):
    """One-time Windows Firewall rules for the app and the virtual subnet."""
    exe = exe or sys.executable
    flag_dir = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "VLan")
    os.makedirs(flag_dir, exist_ok=True)
    flag = flag or os.path.join(flag_dir, ".v42_fw_host")
    sig = f"{exe}|10.0.0.0/8"
    try:
        if open(flag, "r", encoding="utf-8").read().strip() == sig:
            return True
    except OSError:
        pass
    log("Setting up Windows Firewall rules (one time only)...")
    for name in FIREWALL_NAMES + OLD_FIREWALL_NAMES:
        runner(f'netsh advfirewall firewall delete rule name="{name}"')
    if not all(runner(cmd) for cmd in firewall_commands(exe)):
        log("Windows Firewall setup failed. Run the app as Administrator.")
        return False
    try:
        open(flag, "w", encoding="utf-8").write(sig)
    except OSError:
        pass
    return True


# ------------------------------------------------------------------ packets
def seal(key, kind, uid, payload):
    nonce = os.urandom(12)
    pt = json.dumps(payload, separators=(",", ":")).encode() if isinstance(payload, dict) else bytes(payload)
    aad = MAGIC + kind + struct.pack("!I", uid)
    ct = AESGCM(key).encrypt(nonce, pt, aad)
    return MAGIC + kind + struct.pack("!I", uid) + nonce + ct


def unseal(key, data):
    if len(data) < 37 or not data.startswith(MAGIC):
        return None, None, None
    kind = data[4:5]
    uid = struct.unpack("!I", data[5:9])[0]
    try:
        pt = AESGCM(key).decrypt(data[9:21], data[21:], MAGIC + kind + struct.pack("!I", uid))
    except Exception:
        return None, None, None
    return kind, uid, pt


def ctrl_packet(key, uid, msg):
    return seal(key, b"C", uid, msg)


def is_lan_broadcast(dst, base_ip):
    if dst in ("255.255.255.255", f"{base_ip}.255"):
        return True
    return 224 <= int(dst.split(".")[0]) <= 239


def valid_ipv4(pkt):
    return len(pkt) >= 20 and pkt[0] >> 4 == 4


def sendto(sock, data, addr):
    try:
        sock.sendto(data, addr)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ invite code
def encode_invite(payload):
    raw = json.dumps(payload, separators=(",", ":")).encode()
    return INV_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def parse_invite(code):
    code = (code or "").strip()
    if not code.upper().startswith(INV_PREFIX):
        raise ValueError("Room code must be 5 English letters.")
    body = code[len(INV_PREFIX):]
    body += "=" * (-len(body) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(body.encode()).decode())
    except Exception:
        raise ValueError("Room code is incomplete. Get it again and try.")
    if payload.get("v") != 1 or not payload.get("r") or not payload.get("k") or not payload.get("e"):
        raise ValueError("Room code is incomplete. Get it again and try.")
    return payload


def normalize_code(code):
    code = (code or "").strip().upper()
    return "".join(ch for ch in code if ch.isalpha())


def valid_room_code(code):
    code = normalize_code(code)
    return len(code) == ROOM_CODE_LEN and all(ch in ROOM_CODE_ALPHABET for ch in code)


def new_room_code():
    return "".join(secrets.choice(ROOM_CODE_ALPHABET) for _ in range(ROOM_CODE_LEN))


def _lookup_topic(code):
    key = normalize_code(code)
    return LOOKUP_TOPIC_PREFIX + hashlib.sha256(("vlan42:" + key).encode()).hexdigest()[:20]


def _lookup_bases(base=None):
    return [str(base).rstrip("/")] if base else list(LOOKUP_URLS)


def publish_lookup(code, payload, base=None, timeout=6.0, log=log_quiet):
    """Publish a room record under its 5-letter code on all lookup servers."""
    bases = _lookup_bases(base)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    topic = _lookup_topic(code)
    results = []
    lock = threading.Lock()

    def send(b):
        req = urllib.request.Request(f"{b}/{topic}", data=body, method="POST",
                                     headers={"Content-Type": "text/plain"})
        ok = False
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                ok = 200 <= r.status < 300
        except Exception as ex:
            log(f"Publish to {b} failed: {ex}")
            ok = False
        if ok:
            log(f"Published room code to {b}")
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=send, args=(b,), daemon=True) for b in bases]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 1.0)
    return any(results)


def _fresh_record(ts, now):
    """True when a record timestamp is usable, even if the two PC clocks differ."""
    return (ts - now <= LOOKUP_CLOCK_SKEW) and (now - ts <= LOOKUP_MAX_AGE + LOOKUP_CLOCK_SKEW)


def _lookup_once(code, base, timeout, log=log_quiet):
    url = f"{base}/{_lookup_topic(code)}/raw?poll=1&since=1h"
    with urllib.request.urlopen(url, timeout=timeout) as r:
        text = r.read().decode("utf-8", "replace")
    best = None
    now = time.time()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        if not isinstance(msg, dict) or msg.get("t") != "room" or msg.get("c") != code:
            continue
        inv = msg.get("inv")
        try:
            ts = float(msg.get("ts") or 0)
        except (TypeError, ValueError):
            log(f"Record on {base} ignored: bad time value")
            continue
        if not (isinstance(inv, dict) and inv.get("r") and inv.get("k") and inv.get("e")):
            log(f"Record on {base} ignored: invite data is incomplete")
            continue
        if not _fresh_record(ts, now):
            log(f"Record on {base} ignored: record time is {int(now - ts)}s away from this PC clock")
            continue
        if best is None or ts > best[0]:
            best = (ts, inv)
    return best


def lookup_room(code, base=None, timeout=4.0, log=log_quiet):
    """Find the newest room record for a 5-letter code on the internet."""
    code = normalize_code(code)
    bases = _lookup_bases(base)
    deadline = time.time() + max(1.5, float(timeout))
    outcome = {}
    lock = threading.Lock()

    def ask(b):
        try:
            res = _lookup_once(code, b, max(0.8, min(timeout, 4.0)), log=log)
            if res is not None:
                log(f"Room {code} found on {b}")
            else:
                log(f"No record for room {code} on {b}")
            with lock:
                outcome[b] = (res, None)
        except Exception as ex:
            log(f"Lookup {code} on {b} failed: {ex}")
            with lock:
                outcome[b] = (None, ex)

    threads = [threading.Thread(target=ask, args=(b,), daemon=True) for b in bases]
    for t in threads:
        t.start()
    for t in threads:
        left = deadline - time.time()
        if left <= 0:
            break
        t.join(left)
    with lock:
        vals = list(outcome.values())
    hits = [res for res, _err in vals if res is not None]
    if hits:
        return dict(max(hits, key=lambda x: x[0])[1])
    if any(err is None for _res, err in vals):
        raise OSError(f"Room with code {code} was not found. Check the code and try again.")
    raise OSError("Could not reach the room lookup service. Check your internet connection and try again.")


def lookup_punches(code, base=None, since="20s", timeout=3.0):
    """Read waiting client addresses (hole punch requests) from all lookup topics."""
    code = normalize_code(code)
    bases = _lookup_bases(base)
    found = []
    lock = threading.Lock()

    def ask(b):
        url = f"{b}/{_lookup_topic(code)}/raw?poll=1&since={since}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                text = r.read().decode("utf-8", "replace")
        except Exception:
            return
        now = time.time()
        local = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if not isinstance(msg, dict) or msg.get("t") != "punch" or msg.get("c") != code:
                continue
            eps = msg.get("e")
            try:
                ts = float(msg.get("ts") or 0)
            except (TypeError, ValueError):
                continue
            if not isinstance(eps, list) or not eps or not _fresh_record(ts, now):
                continue
            try:
                ip, port = str(eps[0][0]), int(eps[0][1])
            except Exception:
                continue
            local.append((ts, str(msg.get("id") or ""), ip, port))
        with lock:
            found.extend(local)

    threads = [threading.Thread(target=ask, args=(b,), daemon=True) for b in bases]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 0.5)
    out, seen = [], set()
    with lock:
        items = sorted(found, key=lambda x: -x[0])
    for item in items:
        key = (item[1], item[2], item[3])
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def lookup_relays(code, base=None, since="20s", timeout=3.0):
    """Map punch ids -> relay addresses offered by waiting clients.

    A relayed client includes a ``relay`` field in its punch record so the host
    can open a TURN channel to it before the join even arrives.
    """
    code = normalize_code(code)
    bases = _lookup_bases(base)
    found = {}
    lock = threading.Lock()

    def ask(b):
        url = f"{b}/{_lookup_topic(code)}/raw?poll=1&since={since}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                text = r.read().decode("utf-8", "replace")
        except Exception:
            return
        now = time.time()
        local = {}
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if not isinstance(msg, dict) or msg.get("t") != "punch" or msg.get("c") != code:
                continue
            rel = msg.get("relay")
            if not (isinstance(rel, (list, tuple)) and len(rel) == 2):
                continue
            pid = str(msg.get("id") or "")
            if not pid:
                continue
            try:
                ts = float(msg.get("ts") or 0)
            except (TypeError, ValueError):
                continue
            if not _fresh_record(ts, now):
                continue
            try:
                ip, port = str(rel[0]), int(rel[1])
            except Exception:
                continue
            local[pid] = (ip, port)
        with lock:
            found.update(local)

    threads = [threading.Thread(target=ask, args=(b,), daemon=True) for b in bases]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout + 0.5)
    return found


def discover_room(code, port=DEFAULT_PORT, timeout=4.0, lookup=True, lookup_base=None,
                  log=log_quiet):
    """Find the host for a 5-letter room code on the LAN, then on the internet."""
    code = normalize_code(code)
    if not valid_room_code(code):
        raise ValueError("Room code must be exactly 5 English letters.")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        except OSError:
            pass
        s.settimeout(0.25)
        pkt = DISCOVER_MAGIC + json.dumps({"code": code}).encode()
        targets = {("255.255.255.255", port), ("127.0.0.1", port)}
        for ip in local_ips():
            p = ip.split(".")
            if len(p) == 4:
                targets.add((f"{p[0]}.{p[1]}.{p[2]}.255", port))
        end = time.time() + (min(timeout, 1.6) if lookup else timeout)
        while time.time() < end:
            for addr in targets:
                sendto(s, pkt, addr)
            try:
                while True:
                    data, addr = s.recvfrom(65535)
                    if not data.startswith(DISCOVER_REPLY):
                        continue
                    try:
                        payload = json.loads(data[len(DISCOVER_REPLY):].decode())
                    except Exception:
                        continue
                    if payload.get("c") == code:
                        payload.pop("c", None)
                        payload["e"] = [[addr[0], addr[1]]] + [list(e) for e in payload.get("e", [])]
                        log("Room found on the local network")
                        return payload
            except socket.timeout:
                continue
            except OSError:
                break
    finally:
        s.close()
    if lookup:
        return lookup_room(code, base=lookup_base, timeout=max(2.0, min(timeout, 5.0)),
                           log=log)
    raise OSError(f"Room with code {code} was not found. Check the code and try again.")


def pw_hash(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest() if password else ""


# ------------------------------------------------------------------ STUN
def stun_parse(data):
    """Parse a STUN/TURN success indication. Return (txid, ip, port) or None.

    Prefers XOR-MAPPED-ADDRESS (0x0020) and falls back to the legacy
    MAPPED-ADDRESS (0x0001). The address attribute's first byte is the family
    (0 = IPv4, 1 = IPv6) and the second byte is reserved; some servers (Google's)
    put a 1 in the reserved byte, so we key on the family byte instead of the
    reserved one, and only return an IPv4 result (the app is IPv4-only).
    """
    if len(data) < 20:
        return None
    typ, length, cookie = struct.unpack("!HHI", data[:8])
    if typ != 0x0101 or cookie != STUN_COOKIE:
        return None
    txid = data[8:20]
    pos, end = 20, min(len(data), 20 + length)
    while pos + 4 <= end:
        atype, alen = struct.unpack("!HH", data[pos:pos + 4])
        val = data[pos + 4:pos + 4 + alen]
        if atype in (0x0020, 0x0001) and len(val) >= 8:
            family = val[0]
            if family in (0, 1):  # both Google and some other STUN servers use 1 for IPv4
                # App is IPv4-only: treat both 0 and 1 as IPv4
                port = struct.unpack("!H", val[2:4])[0]
                raw_ip = struct.unpack("!I", val[4:8])[0]
                if atype == 0x0020:
                    port ^= 0x2112
                    raw_ip ^= STUN_COOKIE
                return txid, socket.inet_ntoa(struct.pack("!I", raw_ip)), port
            # Other family: keep scanning attributes
        pos += 4 + alen + ((4 - alen % 4) % 4)
    return None


def stun_request(txid):
    return struct.pack("!HHI", 0x0001, 0, STUN_COOKIE) + txid


# ------------------------------------------------------------------ HOST
class HostRoom:
    """Room server on the host PC: membership, IP allocation and forwarding."""

    OFFLINE_KEEP = 120.0

    def __init__(self, room_name="Room", host_name="Host", password="", tun=None,
                 port=DEFAULT_PORT, advertise=None, log=log_quiet, ev=None,
                 stun=True, bind_host="0.0.0.0", setup_firewall=True, iface=IFACE, discover=True,
                 rendezvous=True, lookup_base=None, lookup_interval=LOOKUP_PUBLISH_EVERY,
                 relay=None, signaling=True, brokers=None, map_port=True):
        self.discover = discover
        self.rendezvous = rendezvous
        self.lookup_base = lookup_base
        self.lookup_interval = lookup_interval
        self.relay = relay          # optional RelaySession; None = P2P only
        self.signaling = signaling  # MQTT presence + relay (P2PLAN style)
        self.brokers = brokers
        self.map_port = map_port    # UPnP / NAT-PMP / PCP on the room UDP port
        self.sig = None
        self.mqtt_ep = None         # router-mapped public endpoint
        self.spray = None           # (ip, lo, hi) when symmetric NAT is detected
        self._sig_clients = {}      # cid -> {"eps": [...], "spray": [...], "seen": ts}
        self._map_started = False
        self.room_name = (room_name or "Room").strip()[:32] or "Room"
        self.host_name = (host_name or "Host").strip()[:20] or "Host"
        self.log = log
        self.ev = ev or (lambda _e: None)
        self.tun = tun
        self.advertise = advertise
        self.use_stun = stun
        self.bind_host = bind_host
        self.setup_firewall = setup_firewall
        self.iface = iface
        self.requested_port = port
        self.port = port
        self.pw_hash = pw_hash((password or "").strip())
        self.room_code = new_room_code()
        self.room_id = base64.b32encode(secrets.token_bytes(4)).decode().rstrip("=")[:6]
        self.key = secrets.token_bytes(32)
        self.base_ip, self.prefix = pick_subnet()
        self.host_vip = f"{self.base_ip}.1"
        self.members = {}
        self.tokens = {}
        self.lock = threading.RLock()
        self.running = False
        self.closed = False
        self.sock = None
        self.public = None
        self.forwarded = 0
        self.hb = {}
        self._stun_pending = {}
        self._state_dirty = True
        self._last_state = 0.0
        self._resources_closed = False
        self._lookup_ok = None
        self._relay_peers = set()

    # ---- invite / state
    def invite_payload(self):
        if self.advertise:
            eps = []
            for entry in self.advertise:
                entry = str(entry).strip()
                host, port = entry, self.port
                if ":" in entry:
                    h, p = entry.rsplit(":", 1)
                    try:
                        port = int(p)
                        host = h
                    except ValueError:
                        host, port = entry, self.port
                if host:
                    eps.append([host, port])
        else:
            eps = [[self.public[0], self.public[1]]] if self.public else []
            # NAT may translate the port: also offer the public IP on our listen
            # port, so a forwarded UDP port works without a manual address.
            if self.public and self.public[1] != self.port:
                eps.append([self.public[0], self.port])
            # UPnP / NAT-PMP / PCP mapped endpoint (another way in for clients)
            if self.mqtt_ep:
                mep = [self.mqtt_ep[0], self.mqtt_ep[1]]
                if mep not in eps:
                    eps.insert(0, mep)
            eps += [[ip, self.port] for ip in local_ips()]
            if not eps:
                eps.append(["127.0.0.1", self.port])
        payload = {
            "v": 1, "r": self.room_id, "n": self.room_name, "h": self.host_name,
            "k": base64.urlsafe_b64encode(self.key).decode(), "e": eps, "p": self.pw_hash,
            "c": self.room_code,
        }
        # The relay address only helps a joining client when the host is actually
        # running a TURN relay; it is a fallback transport, never the primary path.
        if self.relay is not None:
            payload["relay"] = [self.relay.local_relay[0], self.relay.local_relay[1]]
        return payload

    def invite_code(self):
        return encode_invite(self.invite_payload())

    def set_password(self, new_password):
        self.pw_hash = pw_hash((new_password or "").strip())
        code = self.invite_code()
        self.log("Room password changed - a new invitation code is ready")
        self.ev({"t": "invite", "code": code})
        return code

    def members_list(self):
        with self.lock:
            return [{"uid": uid, "name": m["name"], "vip": m["vip"],
                     "online": bool(m["online"]), "rtt": m.get("rtt")}
                    for uid, m in sorted(self.members.items())]

    # ---- lifecycle
    def start(self):
        if self.setup_firewall:
            firewall_rules(self.log)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bigbuf(self.sock)
        self.sock.settimeout(0.3)
        try:
            self.sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except Exception:
            pass
        try:
            self.sock.bind((self.bind_host, self.requested_port))
        except OSError as ex:
            self._close_resources()
            raise OSError(f"UDP port {self.requested_port} could not be opened: {ex}. "
                          "Another app is using this port. Close it and try again.") from ex
        self.port = self.sock.getsockname()[1]
        self.running = True
        try:
            self._spawn("host-recv", self._recv_loop)
            if self.tun is None:
                self.log("Preparing virtual adapter...")
                self.tun = Tun(wintun_dll(), self.iface)
                self.tun.configure(self.host_vip, self.prefix)
            if self.use_stun and not self.advertise:
                self._discover_stun(wait=2.0)
            self._spawn("host-tun", lambda: self.tun.read_loop(self.on_tun_packet))
            self._spawn("host-timer", self._timer_loop)
            if self.use_stun and not self.advertise:
                self._spawn("host-stun", self._stun_loop)
            if self.rendezvous_enabled():
                self.log("Publishing room code for internet lookup...")
                threading.Thread(target=self._rdv_loop, daemon=True, name="host-rdv").start()
            if self.relay is not None:
                self.relay.open()
                self._spawn("host-relay", self._relay_loop)
                self.log("TURN relay fallback is active for players behind CGNAT/symmetric NAT")
                # republish so the room record carries the relay address right now;
                # the first rdv publish may have raced ahead of relay.open().
                if self.rendezvous_enabled():
                    threading.Thread(target=self._publish_lookup, daemon=True,
                                     name="host-relay-pub").start()
            if self.sig_enabled():
                self._spawn("host-sig", self._sig_loop)
        except Exception:
            self.running = False
            self._close_resources()
            raise
        self.log(f"Room '{self.room_name}' is live | ID {self.room_id} | virtual IP {self.host_vip}/{self.prefix}")
        self.ev({"t": "started", "room": self.room_id, "invite": self.invite_code(),
                 "vip": self.host_vip, "port": self.port})
        return self

    def rendezvous_enabled(self):
        if not getattr(self, "rendezvous", False):
            return False
        if self.lookup_base:
            return True
        return self.bind_host not in ("127.0.0.1", "localhost")

    def _publish_lookup(self, verbose=False):
        if not self.rendezvous_enabled():
            return False
        payload = {"t": "room", "c": self.room_code, "ts": time.time(),
                   "inv": self.invite_payload()}
        ok = publish_lookup(self.room_code, payload, base=self.lookup_base,
                            log=self.log if verbose else log_quiet)
        if ok:
            self.hb["rdv"] = time.time()
        return ok

    def _rdv_loop(self):
        last_pub = 0.0
        while self.running:
            now = time.time()
            if now - last_pub >= max(5.0, float(getattr(self, "lookup_interval", LOOKUP_PUBLISH_EVERY))):
                last_pub = now
                try:
                    ok = self._publish_lookup(verbose=self._lookup_ok is not True)
                except Exception:
                    ok = False
                if ok != self._lookup_ok:
                    self._lookup_ok = ok
                    if ok:
                        self.log("Room code is online - friends can join by code")
                    else:
                        self.log("Could not publish room code - check the internet connection")
            try:
                self._punch_clients()
            except Exception:
                pass
            try:
                self._relay_waiters()
            except Exception:
                pass
            time.sleep(1.0)

    def _punch_clients(self):
        """Send a UDP packet to waiting clients so the host NAT opens for them."""
        if not self.rendezvous_enabled():
            return
        for ts, _pid, ip, port in lookup_punches(self.room_code, base=self.lookup_base, timeout=2.0):
            if time.time() - ts <= PUNCH_MAX_AGE:
                sendto(self.sock, ctrl_packet(self.key, 0, {"t": "punch"}), (ip, port))

    def _relay_waiters(self):
        """Open a TURN channel to each waiting relayed client so its join can route here.

        TURN channel data is only delivered to a receiver that has a channel
        bound to the sender, so the host must proactively bind to the relay
        address each client offers in its punch record.
        """
        if not (self.rendezvous_enabled() and self.relay is not None):
            return
        for relay_addr in lookup_relays(self.room_code, base=self.lookup_base).values():
            if relay_addr in self._relay_peers:
                continue
            try:
                self.relay.open_channel(relay_addr)
                self._relay_peers.add(relay_addr)
                self.log(f"Relay channel open to waiting client at {relay_addr[0]}:{relay_addr[1]}")
            except Exception as ex:
                self.log(f"[relay] could not open channel to {relay_addr[0]}:{relay_addr[1]}: {ex}")

    # ---- signaling (MQTT presence + relay) and router port mapping
    def sig_enabled(self):
        if not getattr(self, "signaling", True) or not getattr(self, "rendezvous", True):
            return False
        if not self.room_code:
            return False
        if self.lookup_base:
            return True
        return self.bind_host not in ("127.0.0.1", "localhost")

    def _start_port_map(self):
        if self._map_started or not self.map_port or self.advertise:
            return
        self._map_started = True

        def mapped(mapping):
            if mapping.ip:
                self.mqtt_ep = (mapping.ip, mapping.eport)
            if self.mqtt_ep and self.running:
                self.ev({"t": "invite", "code": self.invite_code()})

        threading.Thread(target=vsig.run_port_mapping, args=(self.port, self.log),
                         kwargs={"running": lambda: self.running, "on_mapped": mapped},
                         daemon=True, name="host-portmap").start()

    def _sig_loop(self):
        self._start_port_map()
        self.sig = vsig.SigLink(self.room_code, "host", brokers=self.brokers, log=self.log,
                                on_presence=self._on_sig_presence,
                                on_packet=self._on_sig_packet)
        self.sig.start()
        last_pub = 0.0
        while self.running:
            now = time.time()
            if now - last_pub >= vsig.PRESENCE_EVERY or last_pub == 0.0:
                last_pub = now
                try:
                    self._publish_sig()
                except Exception:
                    pass
            try:
                self._punch_sig_clients()
            except Exception:
                pass
            time.sleep(1.0)
        try:
            self.sig.stop()
        except Exception:
            pass

    def _sig_endpoints(self):
        eps = []
        if self.mqtt_ep:
            eps.append([self.mqtt_ep[0], self.mqtt_ep[1]])
        if self.public:
            for ep in ([self.public[0], self.public[1]], [self.public[0], self.port]):
                if ep not in eps:
                    eps.append(ep)
        for ip in local_ips():
            ep = [ip, self.port]
            if ep not in eps:
                eps.append(ep)
        return eps

    def _publish_sig(self):
        if self.sig is None:
            return
        self.sig.presence = {
            "t": "host", "id": self.sig.cid, "eps": self._sig_endpoints(),
            "spray": list(self.spray) if self.spray else None,
            "inv": self.invite_payload(), "ts": round(time.time(), 1),
        }
        self.sig.publish_presence()

    def _on_sig_presence(self, info):
        if info.get("t") != "client":
            return
        cid = str(info.get("id") or "")
        if len(cid) != 8:
            return
        eps = []
        for e in (info.get("eps") or []):
            try:
                ip, port = str(e[0]), int(e[1])
            except Exception:
                continue
            if 0 < port < 65536 and (ip, port) not in eps:
                eps.append((ip, port))
        sp = info.get("spray")
        with self.lock:
            self._sig_clients[cid] = {"eps": eps, "spray": sp, "seen": time.time()}

    def _punch_sig_clients(self):
        """Send UDP punches to every waiting client seen on signaling."""
        now = time.time()
        with self.lock:
            items = [(cid, dict(v)) for cid, v in self._sig_clients.items()
                     if now - v["seen"] <= 15.0]
            for cid in [c for c, v in self._sig_clients.items() if now - v["seen"] > 40.0]:
                self._sig_clients.pop(cid, None)
        if not items:
            return
        pkt = ctrl_packet(self.key, 0, {"t": "punch"})
        for _cid, v in items:
            for addr in v["eps"]:
                sendto(self.sock, pkt, addr)
            sp = v.get("spray")
            if isinstance(sp, (list, tuple)) and len(sp) == 3:
                try:
                    sip, lo, hi = str(sp[0]), int(sp[1]), int(sp[2])
                    if 0 < lo <= hi < 65536 and hi - lo <= 120:
                        for port in range(lo, hi + 1):
                            sendto(self.sock, pkt, (sip, port))
                except Exception:
                    pass

    def _on_sig_packet(self, cid, data):
        """Sealed packet from a client that came through the MQTT relay."""
        if not self.running or not data.startswith(MAGIC):
            return
        kind, uid, pt = unseal(self.key, data)
        if kind is None:
            return
        if kind == b"C":
            try:
                msg = json.loads(pt)
            except Exception:
                return
            self._on_control(msg, None, mqtt_id=cid, uid_hint=uid)
        elif kind == b"D" and valid_ipv4(pt):
            self._on_data(uid, pt)

    def _spawn(self, name, fn):
        def run_thread():
            while self.running:
                try:
                    fn()
                    if not self.running:
                        return
                    self.log(f"[watchdog] {name} exited, restarting")
                except Exception:
                    if self.running:
                        self.log(f"[watchdog] {name} error: {traceback.format_exc(limit=2)}")
                time.sleep(1.5)
        threading.Thread(target=run_thread, daemon=True, name=name).start()

    def _close_resources(self):
        if self._resources_closed:
            return
        self._resources_closed = True
        if self.sock is not None:
            try:
                self.sock.close()
            except Exception:
                pass
        if self.tun is not None:
            try:
                self.tun.close()
            except Exception:
                pass
        if self.relay is not None:
            try:
                self.relay.close()
            except Exception:
                pass
        if self.sig is not None:
            try:
                self.sig.stop()
            except Exception:
                pass

    def stop(self, reason="Host closed the room"):
        with self.lock:
            if self.closed:
                return
            self.closed = True
        if self.running:
            with self.lock:
                targets = [dict(m) for m in self.members.values() if m["online"]]
            for m in targets:
                self._xmit_to(m, ctrl_packet(self.key, 0, {"t": "closed", "reason": reason}))
            time.sleep(0.15)
        self.running = False
        self._close_resources()
        with self.lock:
            self.members.clear()
            self.tokens.clear()
        self.log("Room closed")
        self.ev({"t": "closed", "reason": reason})

    # ---- STUN
    def _discover_stun(self, wait=2.0):
        result = {"seen": []}

        def ask():
            for host, port in STUN_SERVERS:
                try:
                    txid = os.urandom(12)
                    self._stun_pending[txid] = result
                    sendto(self.sock, stun_request(txid), (socket.gethostbyname(host), port))
                except Exception:
                    pass
        threading.Thread(target=ask, daemon=True).start()
        end = time.time() + wait
        # wait for two different answers so symmetric NAT can be detected
        while time.time() < end and len(result["seen"]) < 2:
            time.sleep(0.05)
        self._stun_pending.clear()
        seen = result.get("seen") or []
        if seen:
            old = self.public
            self.public = seen[0]
            ports = [p for _ip, p in seen]
            ips = {ip for ip, _p in seen}
            if len(seen) > 1 and len(ips) == 1:
                self.spray = (seen[0][0], min(ports), max(ports) + 24)
                if not getattr(self, "_sym_warned", False):
                    self._sym_warned = True
                    self.log("Symmetric NAT detected: port prediction is enabled")
            else:
                self.spray = None
            self.log(f"Public endpoint discovered: {self.public[0]}:{self.public[1]}")
            self.ev({"t": "invite", "code": self.invite_code()})
            if self.public != old and self.rendezvous_enabled():
                threading.Thread(target=self._publish_lookup, daemon=True).start()
            return True
        self.log("STUN did not answer - invitation contains local addresses only")
        return False

    def _stun_loop(self):
        while self.running:
            time.sleep(25)
            if self.running:
                self._discover_stun(wait=2.0)

    # ---- receive / control
    def _recv_loop(self):
        while self.running:
            self.hb["recv"] = time.time()
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self.running:
                    time.sleep(0.2)
                continue
            if data.startswith(DISCOVER_MAGIC):
                try:
                    q = json.loads(data[len(DISCOVER_MAGIC):].decode())
                except Exception:
                    q = {}
                if self.discover and q.get("code") == self.room_code:
                    payload = self.invite_payload()
                    payload["c"] = self.room_code
                    sendto(self.sock, DISCOVER_REPLY + json.dumps(payload, separators=(",", ":")).encode(), addr)
                continue
            if not data.startswith(MAGIC):
                parsed = stun_parse(data)
                if parsed:
                    txid, ip, port = parsed
                    pending = self._stun_pending.get(txid)
                    if pending is not None:
                        seen = pending.setdefault("seen", [])
                        if (ip, port) not in seen:
                            seen.append((ip, port))
                continue
            kind, uid, pt = unseal(self.key, data)
            if kind == b"C":
                try:
                    msg = json.loads(pt)
                except Exception:
                    continue
                self._on_control(msg, addr, uid_hint=uid)
            elif kind == b"D" and valid_ipv4(pt):
                self._on_data(uid, pt)

    def _on_control(self, msg, addr, relay_addr=None, mqtt_id=None, uid_hint=None):
        if msg.get("t") == "join":
            self._join(msg, addr, relay_addr=relay_addr, mqtt_id=mqtt_id)
            return
        with self.lock:
            uid = next((u for u, m in self.members.items()
                        if (mqtt_id is not None and m.get("mqtt_id") == mqtt_id)
                        or (addr is not None and m.get("addr") == addr)), None)
            if uid is None and uid_hint and uid_hint in self.members:
                uid = uid_hint
            m = self.members.get(uid)
            if not m:
                return
            m["last"] = time.time()
            m["rtt"] = msg.get("rtt")
            if addr is not None:
                if m.get("mqtt_id") and not m.get("addr"):
                    self.log(f"Direct path established with {m['name']}")
                    m.pop("mqtt_id", None)
                m["addr"] = addr
            elif mqtt_id is not None and not m.get("addr"):
                m["mqtt_id"] = mqtt_id
            if relay_addr is not None:
                m["relay"] = relay_addr
            if not m["online"]:
                m["online"] = True
                m.pop("offline_since", None)
                self._state_dirty = True
                self.log(f"{m['name']} is back online")
        t = msg.get("t")
        if t == "ping":
            self._xmit_to(m, ctrl_packet(self.key, 0, {"t": "pong", "ts": msg.get("ts")}))
        elif t == "leave":
            self._xmit_to(m, ctrl_packet(self.key, 0, {"t": "closed", "reason": "You left the room"}))
            self._remove_member(uid, "left the room")

    def _join(self, msg, addr, relay_addr=None, mqtt_id=None):
        target = {"addr": addr, "relay": relay_addr, "mqtt_id": mqtt_id}
        if msg.get("room") != self.room_id:
            self._xmit_to(target, ctrl_packet(self.key, 0, {"t": "error", "err": "Incorrect room code"}))
            return
        name = (msg.get("name") or "Player").strip()[:20] or "Player"
        token = (msg.get("token") or "").strip()
        if not 8 <= len(token) <= 80:
            token = secrets.token_hex(8)
        # a known token can reconnect even after the host changed the password
        if token not in self.tokens and (msg.get("pw") or "") != self.pw_hash:
            self._xmit_to(target, ctrl_packet(self.key, 0, {
                "t": "error", "err": "Incorrect room code or it is no longer valid"}))
            return
        now = time.time()
        with self.lock:
            uid = self.tokens.get(token)
            if uid in self.members:
                m = self.members[uid]
                m.update(name=name, last=now, online=True)
                m.pop("offline_since", None)
                if addr is not None:
                    m["addr"] = addr
                    m.pop("mqtt_id", None)
                elif mqtt_id is not None:
                    m["mqtt_id"] = mqtt_id
                if relay_addr is not None:
                    m["relay"] = relay_addr
            else:
                uid = next((u for u in range(1, MAX_CLIENTS + 1) if u not in self.members), None)
                if uid is None:
                    self._xmit_to(target, ctrl_packet(self.key, 0, {"t": "error",
                                                                    "err": "Room is full (254 devices max)"}))
                    return
                m = {"uid": uid, "name": name, "vip": f"{self.base_ip}.{uid + 1}",
                     "token": token, "addr": addr, "last": now, "online": True, "rtt": None}
                if mqtt_id is not None and addr is None:
                    m["mqtt_id"] = mqtt_id
                if relay_addr is not None:
                    m["relay"] = relay_addr
                self.members[uid] = m
                self.tokens[token] = uid
            self._state_dirty = True
        welcome = {"t": "welcome", "uid": uid, "vip": m["vip"], "host_vip": self.host_vip,
                   "base": self.base_ip, "prefix": self.prefix, "token": token,
                   "room": self.room_id, "room_name": self.room_name, "host_name": self.host_name}
        if not self._xmit_to(m, ctrl_packet(self.key, 0, welcome)):
            return
        if relay_addr is not None:
            via = "TURN relay"
        elif m.get("mqtt_id") and not m.get("addr"):
            via = "signaling relay"
        else:
            via = f"{addr[0]}"
        self.log(f"{name} joined via {via} - virtual IP {m['vip']}")
        self.ev({"t": "join", "uid": uid, "name": name, "vip": m["vip"],
                 "members": self.members_list(), "invite": self.invite_code()})
        self._broadcast_state()

    def _send_state(self, m):
        self._xmit_to(m, ctrl_packet(self.key, 0, {
            "t": "state", "room_name": self.room_name, "host_name": self.host_name,
            "host_vip": self.host_vip, "base": self.base_ip, "prefix": self.prefix,
            "members": self.members_list()}))

    def _broadcast_state(self):
        with self.lock:
            targets = [dict(m) for m in self.members.values() if m["online"]]
        for m in targets:
            self._send_state(m)
        self._last_state = time.time()
        self._state_dirty = False

    def _remove_member(self, uid, why):
        with self.lock:
            m = self.members.pop(uid, None)
            if not m:
                return
            self.tokens.pop(m["token"], None)
            self._state_dirty = True
        self.log(f"{m['name']} {why} - virtual IP {m['vip']} released")
        self.ev({"t": "leave", "uid": uid, "name": m["name"]})
        self._broadcast_state()

    def kick(self, uid, reason="Host kicked you from the room"):
        with self.lock:
            m = self.members.get(uid)
        if not m:
            return False
        self._xmit_to(m, ctrl_packet(self.key, 0, {"t": "kicked", "reason": reason}))
        self._remove_member(uid, "was kicked")
        return True

    def _timer_loop(self):
        while self.running:
            self.hb["timer"] = time.time()
            time.sleep(1.0)
            if not self.running:
                return
            now = time.time()
            changed, expired = False, []
            with self.lock:
                for uid, m in self.members.items():
                    if m["online"] and now - m["last"] > 10:
                        m.update(online=False, offline_since=now, rtt=None)
                        changed = True
                        self.log(f"{m['name']} timed out")
                        self.ev({"t": "offline", "uid": uid, "name": m["name"]})
                    elif not m["online"] and now - m.get("offline_since", now) > self.OFFLINE_KEEP:
                        expired.append(uid)
            for uid in expired:
                self._remove_member(uid, "expired")
            if changed or self._state_dirty or now - self._last_state > 3:
                self._broadcast_state()

    # ---- forwarding
    def _write_tun(self, pkt):
        if self.tun is not None:
            try:
                self.tun.write(pkt)
            except Exception:
                pass

    # ---- transport (direct UDP, or TURN relay for relayed members)
    def _xmit_to(self, m, data):
        """Send sealed bytes to member m over whichever transport it joined with."""
        relay_addr = m.get("relay")
        if relay_addr and self.relay is not None:
            try:
                self.relay.send(relay_addr, data)
                return True
            except Exception as ex:
                self.log(f"[relay] send to {relay_addr[0]}:{relay_addr[1]} failed: {ex}")
                return False
        mqtt_id = m.get("mqtt_id")
        if mqtt_id and self.sig is not None:
            if self.sig.send_relay(mqtt_id, data):
                return True
        if m.get("addr"):
            return sendto(self.sock, data, m["addr"])
        return False

    def _relay_loop(self):
        """Drain inbound TURN channel data and feed it to the same handlers.

        The bytes are the exact ``seal()``-encrypted packets a direct client
        would have sent, so the existing control/data dispatch is unchanged;
        only the arrival path (TURN channel instead of NAT socket) differs.
        """
        while self.running and self.relay is not None:
            got = self.relay.recv(timeout=0.5)
            if got is None:
                continue
            peer, data = got
            if not data.startswith(MAGIC):
                continue
            kind, uid, pt = unseal(self.key, data)
            if kind is None:
                continue
            if kind == b"C":
                try:
                    msg = json.loads(pt)
                except Exception:
                    continue
                self._on_control(msg, peer, relay_addr=peer, uid_hint=uid)
            elif kind == b"D" and valid_ipv4(pt):
                self._on_data(uid, pt, relay_addr=peer)

    def _forward(self, sender_uid, pkt):
        if not valid_ipv4(pkt):
            return
        src = socket.inet_ntoa(pkt[12:16])
        dst = socket.inet_ntoa(pkt[16:20])
        with self.lock:
            if sender_uid == 0:
                if src not in (self.host_vip, "0.0.0.0"):
                    return
            else:
                sender = self.members.get(sender_uid)
                if not sender or not sender["online"] or src not in (sender["vip"], "0.0.0.0"):
                    return
            targets = [dict(m) for uid, m in self.members.items()
                       if m["online"] and uid != sender_uid]
            target = next((dict(m) for uid, m in self.members.items()
                           if uid != sender_uid and m["online"] and m["vip"] == dst), None)
        if is_lan_broadcast(dst, self.base_ip):
            if sender_uid != 0:
                self._write_tun(pkt)          # remote broadcast reaches the host game too
            if targets:
                raw = seal(self.key, b"D", sender_uid, pkt)
                for m in targets:
                    self._xmit_to(m, raw)
            self.forwarded += 1
        elif dst == self.host_vip:
            if sender_uid != 0:
                self._write_tun(pkt)
                self.forwarded += 1
        elif target:
            self._xmit_to(target, seal(self.key, b"D", sender_uid, pkt))
            self.forwarded += 1

    def _on_data(self, uid, pkt, relay_addr=None):
        with self.lock:
            m = self.members.get(uid)
            if not m:
                return
            m["last"] = time.time()
            if relay_addr is not None:
                m["relay"] = relay_addr
            if not m["online"]:
                m.update(online=True)
                m.pop("offline_since", None)
                self._state_dirty = True
        self._forward(uid, pkt)

    def on_tun_packet(self, pkt):
        if self.running:
            self._forward(0, pkt)


# ------------------------------------------------------------------ CLIENT
class LanClient:
    """Room member: connects directly to the host over UDP."""

    def __init__(self, invite, username="Player", token=None, tun=None,
                 log=log_quiet, ev=None, host_timeout=10.0, rejoin_interval=1.2,
                 setup_firewall=True, iface=IFACE, discover_port=DEFAULT_PORT,
                 lookup=True, lookup_base=None, relay=None,
                 signaling=True, brokers=None, map_port=True):
        self.lookup = lookup
        self.lookup_base = lookup_base
        self.relay = relay          # optional RelaySession; None = P2P only
        self.host_relay = None      # host's TURN relayed address, from the invite
        self.signaling = signaling  # MQTT presence + relay (P2PLAN style)
        self.brokers = brokers
        self.map_port = map_port
        self.sig = None
        self.mqtt_ep = None         # router-mapped public endpoint
        self.public_ep = None       # STUN public endpoint of our UDP socket
        self.spray = None           # (ip, lo, hi) when symmetric NAT is detected
        self._mqtt_relay = False    # connected to the host through MQTT relay
        self._sig_host = None       # newest host presence from signaling
        self._join_t0 = 0.0
        self._map_started = False
        self.log = log
        self.ev = ev or (lambda _e: None)
        self.code = None
        self.invite = None
        self.room_id = ""
        self.room_name = "Room"
        self.host_name = "Host"
        self.key = b""
        self.pw_hash = ""
        self.endpoints = []
        self.discover_port = discover_port
        if isinstance(invite, str) and not invite.strip().upper().startswith(INV_PREFIX):
            code = normalize_code(invite)
            if not valid_room_code(code):
                raise ValueError("Room code must be exactly 5 English letters.")
            self.code = code
        else:
            self._apply_invite(parse_invite(invite) if isinstance(invite, str) else invite)
        self.username = (username or "Player").strip()[:20] or "Player"
        self.token = token or secrets.token_hex(8)
        self.tun = tun
        self.host_timeout = host_timeout
        self.rejoin_interval = rejoin_interval
        self.setup_firewall = setup_firewall
        self.iface = iface
        self.sock = None
        self.running = False
        self.joined = threading.Event()
        self.uid = None
        self.vip = None
        self.host_vip = None
        self.base_ip = None
        self.prefix = 24
        self.host_addr = None
        self.members = []
        self.rtt = None
        self.last_host = 0.0
        self.host_online = False
        self._last_ping = 0.0
        self._last_join = 0.0
        self._want_join = False
        self._reported_down = False
        self._resources_closed = False
        self._stun_pending = {}
        self._punch_id = secrets.token_hex(6)
        self.error = None

    def _apply_invite(self, invite):
        self.invite = invite
        self.room_id = invite["r"]
        self.room_name = invite.get("n") or "Room"
        self.host_name = invite.get("h") or "Host"
        code = invite.get("c")
        if isinstance(code, str) and valid_room_code(code):
            self.code = normalize_code(code)
        self.key = base64.urlsafe_b64decode(invite["k"] + "=" * (-len(invite["k"]) % 4))
        self.pw_hash = invite.get("p") or ""
        self.endpoints = [(str(e[0]), int(e[1])) for e in invite["e"]]
        rel = invite.get("relay")
        if isinstance(rel, (list, tuple)) and len(rel) == 2:
            try:
                self.host_relay = (str(rel[0]), int(rel[1]))
            except (ValueError, TypeError):
                self.host_relay = None
        else:
            self.host_relay = None

    def start(self, timeout=12):
        if self.code and not self.endpoints:
            self.log(f"Looking for room {self.code}...")
            if self.sig_enabled():
                self.sig = vsig.SigLink(self.code, "client", brokers=self.brokers, log=self.log,
                                        on_presence=self._on_sig_presence,
                                        on_packet=self._on_sig_packet)
                self.sig.start()
            payload = self._find_room(timeout)
            self._apply_invite(payload)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        bigbuf(self.sock)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(0.25)
        try:
            self.sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except Exception:
            pass
        self.running = True
        self._want_join = True
        self._join_t0 = time.time()
        self._spawn(self._recv_loop)
        self._spawn(self._ping_loop)
        if self.sig_enabled():
            if self.sig is None:
                self.sig = vsig.SigLink(self.code, "client", brokers=self.brokers, log=self.log,
                                        on_presence=self._on_sig_presence,
                                        on_packet=self._on_sig_packet)
                self.sig.start()
            self._spawn(self._sig_loop)
        if self.code and self.lookup:
            self._spawn(self._punch_loop)
        if self.relay_active():
            # Fall back to the TURN relay when the NATs cannot be punched through.
            try:
                self.relay.open()
            except Exception as ex:
                self.log(f"[relay] could not allocate relayed address: {ex}")
            self._spawn(self._relay_loop)
            self.log(f"Host relay address {self.host_relay[0]}:{self.host_relay[1]}")
        end = time.time() + timeout
        while time.time() < end and not self.joined.is_set() and self.running and not self.error:
            time.sleep(0.05)
        if not self.joined.is_set():
            err = self.error
            self.stop(send_leave=False)
            raise OSError(err or "Could not reach the host. Check the room code and try again.")
        try:
            if self.tun is None:
                if self.setup_firewall:
                    firewall_rules(self.log)
                self.log("Preparing virtual adapter...")
                self.tun = Tun(wintun_dll(), self.iface)
            self.tun.configure(self.vip, self.prefix)
            self._spawn(lambda: self.tun.read_loop(self.on_tun_packet))
        except Exception:
            self.stop(send_leave=True)
            raise
        self.log(f"Connected to {self.host_name} | your virtual IP: {self.vip}")
        return self

    # ---- signaling (MQTT presence + relay) and router port mapping
    def sig_enabled(self):
        if not getattr(self, "signaling", True) or not getattr(self, "lookup", True):
            return False
        return bool(self.code)

    def _find_room(self, timeout):
        """Find the host: LAN broadcast, then ntfy lookup and MQTT signaling together."""
        last_err = None
        try:
            return discover_room(self.code, port=self.discover_port, timeout=1.6,
                                 lookup=False, log=self.log)
        except OSError as ex:
            last_err = ex
        result = {}
        done = threading.Event()
        if self.lookup:
            def via_ntfy():
                try:
                    p = discover_room(self.code, port=self.discover_port, timeout=4.0,
                                      lookup=True, lookup_base=self.lookup_base, log=self.log)
                    if not done.is_set():
                        result["payload"] = p
                        done.set()
                except Exception as ex:
                    result["err"] = ex
                    done.set()
            threading.Thread(target=via_ntfy, daemon=True, name="client-lookup").start()
        end = time.time() + min(max(timeout, 2.0), 12.0)
        ntfy_done = False
        while time.time() < end:
            info = self._sig_host_info()
            if info:
                self.log("Room found on the signaling network")
                return info["inv"]
            if not ntfy_done and done.wait(0.2):
                ntfy_done = True
                if "payload" in result:
                    return result["payload"]
                last_err = result.get("err") or last_err
                if self.sig is None:
                    break
            elif self.sig is None and not self.lookup:
                break
        info = self._sig_host_info()
        if info:
            self.log("Room found on the signaling network")
            return info["inv"]
        raise last_err or OSError(f"Room with code {self.code} was not found. Check the code and try again.")

    def _sig_host_info(self):
        h = self._sig_host
        if isinstance(h, dict) and isinstance(h.get("inv"), dict):
            inv = h["inv"]
            if inv.get("r") and inv.get("k") and inv.get("e"):
                return h
        return None

    def _on_sig_presence(self, info):
        if info.get("t") != "host" or not isinstance(info.get("inv"), dict):
            return
        inv = info["inv"]
        if inv.get("r") and inv.get("k") and inv.get("e"):
            self._sig_host = info

    def _on_sig_packet(self, _cid, data):
        """Sealed packet from the host that came through the MQTT relay."""
        if not self.running or not data.startswith(MAGIC):
            return
        kind, uid, pt = unseal(self.key, data)
        if kind is None:
            return
        if kind == b"C":
            try:
                msg = json.loads(pt)
            except Exception:
                return
            self._on_control(msg, None, via_relay=True)
        elif kind == b"D" and valid_ipv4(pt):
            self.last_host = time.time()
            self.host_online = True
            if self.tun is not None:
                self.tun.write(pt)

    def _start_port_map(self):
        if self._map_started or not self.map_port or self.sock is None:
            return
        self._map_started = True
        try:
            port = self.sock.getsockname()[1]
        except Exception:
            return

        def mapped(mapping):
            if mapping.ip:
                self.mqtt_ep = (mapping.ip, mapping.eport)

        threading.Thread(target=vsig.run_port_mapping, args=(port, self.log),
                         kwargs={"running": lambda: self.running, "on_mapped": mapped},
                         daemon=True, name="client-portmap").start()

    def _update_public(self, wait=1.5):
        try:
            ep, seen = self._discover_own_public(wait=wait)
        except Exception:
            return
        if ep:
            self.public_ep = ep
        ports = [p for _ip, p in seen]
        ips = {ip for ip, _p in seen}
        if len(seen) > 1 and len(ips) == 1:
            self.spray = (seen[0][0], min(ports), max(ports) + 24)
        else:
            self.spray = None

    def _publish_sig(self):
        if self.sig is None or self.sock is None:
            return
        try:
            lport = self.sock.getsockname()[1]
        except Exception:
            return
        eps = []
        if self.mqtt_ep:
            eps.append([self.mqtt_ep[0], self.mqtt_ep[1]])
        if self.public_ep and list(self.public_ep) not in eps:
            eps.append([self.public_ep[0], self.public_ep[1]])
        for ip in local_ips():
            ep = [ip, lport]
            if ep not in eps:
                eps.append(ep)
        self.sig.presence = {"t": "client", "id": self.sig.cid, "eps": eps,
                             "spray": list(self.spray) if self.spray else None,
                             "ts": round(time.time(), 1)}
        self.sig.publish_presence()

    def _sig_loop(self):
        self._start_port_map()
        try:
            self._update_public()
        except Exception:
            pass
        last_pub = 0.0
        last_stun = time.time()
        while self.running:
            now = time.time()
            if now - last_stun >= 20.0 and not self.joined.is_set():
                last_stun = now
                try:
                    self._update_public(wait=1.0)
                except Exception:
                    pass
            if last_pub == 0.0 or now - last_pub >= vsig.PRESENCE_EVERY:
                last_pub = now
                try:
                    self._publish_sig()
                except Exception:
                    pass
            time.sleep(1.0)
        try:
            if self.sig is not None:
                self.sig.stop()
        except Exception:
            pass

    def _spawn(self, fn):
        def target():
            try:
                fn()
            except Exception:
                if self.running:
                    self.log("[client] " + traceback.format_exc(limit=2))
        threading.Thread(target=target, daemon=True).start()

    def _close_resources(self):
        if self._resources_closed:
            return
        self._resources_closed = True
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
        if self.tun is not None:
            try:
                self.tun.close()
            except Exception:
                pass
        if self.relay is not None:
            try:
                self.relay.close()
            except Exception:
                pass
        if self.sig is not None:
            try:
                self.sig.stop()
            except Exception:
                pass

    def stop(self, send_leave=True):
        was_running = self.running
        self.running = False
        self._want_join = False
        if send_leave and was_running and not self._resources_closed and self.uid:
            self._xmit_host(ctrl_packet(self.key, self.uid, {"t": "leave"}))
        self._close_resources()
        if was_running:
            self.log("Left the room")

    def leave(self):
        self.stop(send_leave=True)
        self.ev({"t": "left"})

    # ---- transport: direct NAT UDP, or TURN relay (fallback)
    def relay_active(self):
        return (self.relay is not None and self.host_relay is not None
                and getattr(self.relay, "opened", False))

    def _xmit_host(self, data):
        """Send sealed bytes to the host over whichever transport is live."""
        if self.relay_active():
            try:
                self.relay.send(self.host_relay, data)
                return True
            except Exception as ex:
                self.log(f"[relay] host send failed: {ex}")
                return False
        if self._mqtt_relay and self.sig is not None:
            if self.sig.send_relay_to_host(data):
                return True
        if self.host_addr:
            return sendto(self.sock, data, self.host_addr)
        if self.sig is not None and self.joined.is_set():
            return self.sig.send_relay_to_host(data)
        return False

    def _relay_loop(self):
        """Drain inbound TURN channel data and reuse the NAT dispatch.

        The bytes are the same ``seal()``-encrypted packets the host sends over
        UDP; only the arrival path differs (TURN channel instead of NAT socket).
        """
        while self.running and self.relay_active():
            got = self.relay.recv(timeout=0.5)
            if got is None:
                continue
            _peer, data = got
            if not data.startswith(MAGIC):
                continue
            kind, uid, pt = unseal(self.key, data)
            if kind is None:
                continue
            if kind == b"C":
                try:
                    msg = json.loads(pt)
                except Exception:
                    continue
                self._on_control(msg, self.host_relay)
            elif kind == b"D" and valid_ipv4(pt):
                self.last_host = time.time()
                self.host_online = True
                if self.tun is not None:
                    self.tun.write(pt)

    def _send_join(self):
        raw = ctrl_packet(self.key, 0, {"t": "join", "room": self.room_id, "name": self.username,
                                        "token": self.token, "pw": self.pw_hash})
        eps = list(self.endpoints)
        if self.host_addr and self.host_addr not in eps:
            eps.insert(0, self.host_addr)
        if not getattr(self, "_join_noted", False):
            self._join_noted = True
            via = "TURN relay" if self.relay_active() else ", ".join(f"{h}:{p}" for h, p in eps[:3])
            self.log("Trying to reach the host via " + via)
        for addr in eps:
            sendto(self.sock, raw, addr)
        hinfo = self._sig_host_info()
        if hinfo:
            sp = hinfo.get("spray")
            if isinstance(sp, (list, tuple)) and len(sp) == 3:
                try:
                    sip, lo, hi = str(sp[0]), int(sp[1]), int(sp[2])
                    if 0 < lo <= hi < 65536 and hi - lo <= 120:
                        for port in range(lo, hi + 1):
                            sendto(self.sock, raw, (sip, port))
                except Exception:
                    pass
        if self.relay_active():
            # The relay is the fallback path when NATs cannot be punched through.
            self._xmit_host(raw)
        elif self.sig is not None and self.sig.connected():
            # Same idea as P2PLAN: MQTT relay when UDP cannot get through.
            if not eps or time.time() - self._join_t0 >= 2.0:
                self.sig.send_relay_to_host(raw)

    def _discover_own_public(self, wait=1.5):
        result = {"seen": []}
        for host, port in STUN_SERVERS:
            try:
                txid = os.urandom(12)
                self._stun_pending[txid] = result
                sendto(self.sock, stun_request(txid), (socket.gethostbyname(host), port))
            except Exception:
                pass
        end = time.time() + wait
        while time.time() < end and len(result["seen"]) < 2 and self.running:
            time.sleep(0.05)
        self._stun_pending.clear()
        seen = result.get("seen") or []
        if seen:
            return seen[0], seen
        return None, []

    def _punch_loop(self):
        """Tell the host our reachability so it can open a path to us.

        A punch record is published on every cycle -- including when STUN fails.
        The old code skipped the publish whenever there was no public address, so
        the host had nothing to punch at while the log claimed hole punching was
        in progress. Now the record is always published:

        * the STUN public address in ``e`` when it is known, so the host can
          send a UDP punch to open its NAT;
        * the TURN relay address in ``relay`` when a relay is active, so the host
          can reach us through the relay even when the NATs cannot be punched
          (the CGNAT / symmetric-NAT case).

        When neither is available the record is still published (empty ``e``) so
        the host sees we are waiting, and the join completes over whatever
        transport is usable rather than silently stalling.
        """
        public = None
        relay_noted = False
        while self.running and not self.joined.is_set():
            if public is None:
                public, _seen = self._discover_own_public(wait=1.2)
                if public:
                    self.log("Your public address for hole punching: "
                             f"{public[0]}:{public[1]}")
                else:
                    self.log("STUN did not answer - no public address; "
                             "relying on the relay and/or local network")
            eps = [[public[0], public[1]]] if public else []
            payload = {"t": "punch", "c": self.code, "ts": time.time(),
                      "e": eps, "id": self._punch_id}
            if self.relay_active() and self.relay.local_relay:
                payload["relay"] = [self.relay.local_relay[0], self.relay.local_relay[1]]
                if not relay_noted:
                    relay_noted = True
                    self.log("Offering the TURN relay as a fallback path to the host")
            try:
                publish_lookup(self.code, payload, base=self.lookup_base)
            except Exception:
                pass
            end = time.time() + PUNCH_EVERY
            while self.running and not self.joined.is_set() and time.time() < end:
                time.sleep(0.1)

    def _handle_welcome(self, msg, addr, via_relay=False):
        first = not self.joined.is_set()
        old_vip = self.vip
        self.uid = int(msg["uid"])
        self.vip = msg["vip"]
        self.host_vip = msg["host_vip"]
        self.base_ip = msg["base"]
        self.prefix = int(msg.get("prefix") or 24)
        self.token = msg.get("token") or self.token
        if addr:
            self.host_addr = addr
            self._mqtt_relay = False
        elif via_relay:
            self.host_addr = None
            self._mqtt_relay = True
        self.host_name = msg.get("host_name") or self.host_name
        self.room_name = msg.get("room_name") or self.room_name
        self.last_host = time.time()
        self.host_online = True
        self._reported_down = False
        self._want_join = False
        self.log(f"Room '{self.room_name}' joined | virtual IP {self.vip}")
        if self._mqtt_relay:
            self.log("Connected through the signaling relay - UDP to the host is blocked")
        if first:
            self.joined.set()
            self.ev({"t": "joined", "uid": self.uid, "vip": self.vip, "host_vip": self.host_vip,
                     "room_name": self.room_name, "host_name": self.host_name})
            return
        if old_vip and old_vip != self.vip and self.tun is not None:
            try:
                self.tun.configure(self.vip, self.prefix)
            except Exception:
                pass
            self.log(f"Reconnected with a new virtual IP {self.vip}")
        else:
            self.log(f"Reconnected to the host | virtual IP {self.vip}")
        self.ev({"t": "reconnected", "vip": self.vip})

    def _recv_loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self.running:
                    time.sleep(0.2)
                continue
            if not data.startswith(MAGIC):
                parsed = stun_parse(data)
                if parsed:
                    txid, ip, port = parsed
                    pending = self._stun_pending.get(txid)
                    if pending is not None:
                        seen = pending.setdefault("seen", [])
                        if (ip, port) not in seen:
                            seen.append((ip, port))
                continue
            kind, uid, pt = unseal(self.key, data)
            if kind == b"C":
                try:
                    msg = json.loads(pt)
                except Exception:
                    continue
                self._on_control(msg, addr)
            elif kind == b"D" and valid_ipv4(pt):
                self.last_host = time.time()
                self.host_online = True
                if self.tun is not None:
                    self.tun.write(pt)

    def _on_control(self, msg, addr, via_relay=False):
        t = msg.get("t")
        if t == "welcome":
            self._handle_welcome(msg, addr, via_relay=via_relay)
        elif t == "state":
            self.last_host = time.time()
            self.members = msg.get("members") or []
            self.room_name = msg.get("room_name") or self.room_name
            self.host_name = msg.get("host_name") or self.host_name
            self.host_vip = msg.get("host_vip") or self.host_vip
            self.base_ip = msg.get("base") or self.base_ip
            self.prefix = int(msg.get("prefix") or self.prefix)
            self.ev({"t": "state", "members": self.members})
        elif t == "pong":
            self.last_host = time.time()
            if msg.get("ts"):
                rtt = (time.time() - msg["ts"]) * 1000
                if 0 <= rtt < 5000:
                    self.rtt = rtt if self.rtt is None else self.rtt * 0.7 + rtt * 0.3
        elif t == "kicked":
            reason = msg.get("reason") or "Host kicked you from the room"
            self.running = self._want_join = False
            self._close_resources()
            self.log("You were kicked: " + reason)
            self.ev({"t": "kicked", "reason": reason})
        elif t == "closed":
            reason = msg.get("reason") or "Host closed the room"
            self.running = self._want_join = False
            self._close_resources()
            if self.joined.is_set():
                self.log("Room closed: " + reason)
                self.ev({"t": "closed", "reason": reason})
        elif t == "punch":
            if addr is None:
                return
            if not self.joined.is_set():
                if self.host_addr != addr:
                    self.log(f"Host answered hole punch from {addr[0]}:{addr[1]}")
                self.host_addr = addr
                self._last_join = 0.0
                self._join_t0 = time.time()
                self._want_join = True
            elif self._mqtt_relay:
                self._mqtt_relay = False
                self.host_addr = addr
                self.log(f"Direct path to the host is ready: {addr[0]}:{addr[1]}")
        elif t == "error":
            err = msg.get("err") or "Host did not accept the connection"
            self.log("Host error: " + err)
            if not self.joined.is_set():
                self.error = err
                self._want_join = False
                self.ev({"t": "error", "err": err})

    def _ping_loop(self):
        while self.running:
            now = time.time()
            if self.joined.is_set():
                if self.host_online and now - self.last_host > self.host_timeout:
                    self.host_online = False
                    if not self._reported_down:
                        self._reported_down = True
                        self.log("Host is not answering - trying to reconnect...")
                        self.ev({"t": "host_lost"})
                    self._want_join = True
                if now - self._last_ping >= 1.5:
                    self._last_ping = now
                    self._xmit_host(ctrl_packet(self.key, self.uid, {
                        "t": "ping", "ts": time.time(),
                        "rtt": round(self.rtt, 1) if self.rtt is not None else None}))
            if self._want_join and now - self._last_join >= self.rejoin_interval:
                self._last_join = now
                self._send_join()
            time.sleep(0.2)

    def on_tun_packet(self, pkt):
        if (self.running and self.joined.is_set() and self.uid is not None
                and (self.host_addr or self.relay_active() or self._mqtt_relay)
                and valid_ipv4(pkt)):
            self._xmit_host(seal(self.key, b"D", self.uid, pkt))

    def status(self):
        host_addr = self.host_addr
        if self.relay_active():
            host_addr = self.host_relay
        if self._mqtt_relay and not self.relay_active():
            host_text = f"{self.host_name} (signaling relay)"
        elif host_addr:
            host_text = (f"{host_addr[0]}:{host_addr[1]} "
                         f"({'relay' if self.relay_active() else 'direct'})")
        else:
            host_text = ""
        return {
            "connected": bool(self.joined.is_set() and self.host_online and self.running),
            "vip": self.vip, "host_vip": self.host_vip, "rtt": self.rtt,
            "host": host_text,
            "relay": self.relay_active() or self._mqtt_relay,
            "members": sum(1 for m in self.members if m.get("online")),
        }


# ------------------------------------------------------------------ diagnostics
def local_checks(host=None, client=None):
    """Readable list of the network checks shown in the app."""
    if host is not None:
        return [
            ("Host reachable", "Yes" if host.running else "No"),
            ("Room code", host.room_code),
            ("Virtual IP", f"{host.host_vip}/{host.prefix}"),
            ("Adapter active", "Yes" if host.tun is not None else "No"),
            ("Public endpoint", f"{host.public[0]}:{host.public[1]}" if host.public else "Local only"),
            ("Players online", str(sum(1 for m in host.members_list() if m["online"]))),
            ("Packets forwarded", str(host.forwarded)),
            ("UDP bound", str(host.port) if host.running else "No"),
        ]
    if client is not None:
        st = client.status()
        return [
            ("Host reachable", "Yes" if st["connected"] else "No"),
            ("UDP connection", "Established" if client.joined.is_set() else "Not established"),
            ("Host endpoint", st["host"] or "-"),
            ("Virtual IP", st["vip"] or "-"),
            ("Adapter active", "Yes" if client.tun is not None else "No"),
            ("Latency", f"{st['rtt']:.0f} ms" if st["rtt"] else "-"),
            ("Players online", str(st["members"])),
        ]
    return []
