# -*- coding: utf-8 -*-
"""
P2P LAN - serverless virtual LAN for games (Windows, run as Admin)

How it works (no VPS needed):
  * Virtual network adapter : Wintun (auto-downloaded) -> each user gets 10.77.x.y
  * Peer discovery          : free public MQTT brokers, messages are AES-GCM encrypted
                              with a key derived from the room password
  * NAT traversal           : auto port open (UPnP -> NAT-PMP -> PCP) + STUN + UDP hole punching
                              + IPv6 direct path + port prediction for symmetric NAT
  * Data                    : UDP tunnel directly between players (P2P), per-peer X25519 session keys
                              (forward secrecy); fallback relay via the best other player, then MQTT
  * Firewall                : auto rule + adapter set to "Private" profile

pip install customtkinter cryptography paho-mqtt
pip install miniupnpc        (optional, for UPnP)
pip install qrcode[pil]      (optional, for the QR invite)
Optional p2plan.json key:  "brokers": ["host:1883", ...]  (extra MQTT brokers, tried first)
"""
import os, sys, json, time, socket, threading, hashlib, ctypes, subprocess, zipfile, queue, struct
import traceback, platform, base64, secrets, glob, shutil, webbrowser
from collections import deque
import urllib.request
from ctypes import c_void_p, c_uint32, c_wchar_p, POINTER, byref

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import paho.mqtt.client as mqtt
import customtkinter as ctk
try:
    import winsound
except ImportError:
    winsound = None

APP_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))
CFG_FILE = os.path.join(APP_DIR, "p2plan.json")
IFACE = "P2P-LAN"
MAGIC = 0xA7
T_PUNCH, T_ACK, T_DATA, T_FWD = 1, 2, 3, 4
BROKERS = [("broker.emqx.io", 1883), ("broker.hivemq.com", 1883), ("broker-cn.emqx.io", 1883),
           ("broker.mqttdashboard.com", 1883), ("test.mosquitto.org", 1883), ("mqtt.eclipseprojects.io", 1883)]
STUN_SERVERS = [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478),
                ("stun.nextcloud.com", 3478), ("stun.sipgate.net", 3478)]


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, creationflags=0x08000000)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class WintunMissing(Exception):
    pass


WINTUN_URLS = ["https://www.wintun.net/builds/wintun-0.14.1.zip"]


def want_machine():  # CPU type the DLL must have (same as this Python process)
    if struct.calcsize("P") == 8:
        return 0xAA64 if platform.machine().upper() == "ARM64" else 0x8664
    return 0x14C


def pe_machine(path):
    with open(path, "rb") as f:
        f.seek(0x3C)
        off = struct.unpack("<I", f.read(4))[0]
        f.seek(off)
        if f.read(4) != b"PE\0\0":
            raise ValueError("no PE header")
        return struct.unpack("<H", f.read(2))[0]


def wintun_trusted(path):
    """Only load a wintun.dll that matches our CPU and carries a valid WireGuard LLC signature."""
    try:
        mach = pe_machine(path)
    except Exception as ex:
        return False, f"not a valid DLL ({ex})"
    if mach != want_machine():
        return False, f"wrong CPU type (0x{mach:x}, need 0x{want_machine():x})"
    ps = "$s=Get-AuthenticodeSignature -LiteralPath '" + path.replace("'", "''") + "'; $s.Status; $s.SignerCertificate.Subject"
    out = oem_decode(sh(f'powershell -NoProfile -Command "{ps}"').stdout).strip().splitlines()
    status = out[0].strip() if out else "no output"
    if status == "Valid" and "WireGuard" in " ".join(out[1:]):
        return True, "ok"
    if status == "Valid":
        return False, "signed by a different publisher (not WireGuard LLC)"
    return False, f"signature check failed ({status})"


def _arch_dir():
    return {0x8664: "amd64", 0xAA64: "arm64", 0x14C: "x86"}[want_machine()]


def install_wintun_from(src, log=print):
    """Install wintun.dll next to the app from a .dll or a wintun zip (verifies the signature first)."""
    dst = os.path.join(APP_DIR, "wintun.dll")
    tmp = os.path.join(APP_DIR, "wintun_new.dll")
    try:
        if src.lower().endswith(".zip"):
            with zipfile.ZipFile(src) as z:
                open(tmp, "wb").write(z.read(f"wintun/bin/{_arch_dir()}/wintun.dll"))
        elif os.path.abspath(src) == os.path.abspath(dst):
            tmp = dst
        else:
            shutil.copyfile(src, tmp)
        ok, why = wintun_trusted(tmp)
        if not ok:
            raise WintunMissing(f"{src}: {why}")
        if tmp != dst:
            os.replace(tmp, dst)
        log(f"wintun.dll ready (from {src})")
        return dst
    finally:
        if tmp != dst and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _wintun_sources():
    out = [os.path.join(APP_DIR, "wintun.dll"), os.path.join(os.getcwd(), "wintun.dll")]
    if getattr(sys, "_MEIPASS", None):  # wintun.dll bundled inside the exe by build_exe.bat
        out.insert(0, os.path.join(sys._MEIPASS, "wintun.dll"))
    home = os.path.expanduser("~")
    deep = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)")]
    shallow = [os.environ.get("LOCALAPPDATA"), os.environ.get("APPDATA"), home]
    for base in filter(None, deep):  # apps that ship wintun.dll: Tailscale, v2rayN, Clash, Hiddify, ...
        for pat in ("*/wintun.dll", "*/*/wintun.dll", "*/*/*/wintun.dll"):
            out += glob.glob(os.path.join(base, pat))
    for base in filter(None, shallow):
        for pat in ("*/wintun.dll", "*/*/wintun.dll"):
            out += glob.glob(os.path.join(base, pat))
    for d in (APP_DIR, os.path.join(home, "Downloads"), os.path.join(home, "Desktop")):
        out += glob.glob(os.path.join(d, "wintun*.zip"))
    seen, res = set(), []
    for x in out:
        k = os.path.normcase(os.path.abspath(x))
        if k not in seen and os.path.isfile(x):
            seen.add(k)
            res.append(x)
    return res


def ensure_wintun(log=print):
    dst = os.path.join(APP_DIR, "wintun.dll")
    cfg = {}
    try:
        cfg = json.load(open(CFG_FILE))
    except Exception:
        pass
    if cfg.get("wintun_path"):
        try:
            return install_wintun_from(cfg["wintun_path"], log)
        except Exception as ex:
            log(f"wintun_path ignored: {ex}")
    if os.path.isfile(dst) and wintun_trusted(dst)[0]:
        return dst
    log("Looking for wintun.dll on this PC (other apps like Tailscale/v2rayN ship it)...")
    for src in _wintun_sources():
        try:
            return install_wintun_from(src, log)
        except Exception as ex:
            log(f"  skipped {src}: {ex}")
            if src.lower().endswith(".dll") and wintun_trusted(src)[0]:  # e.g. app folder is read-only
                return src
    errors = []
    for url in ([cfg["wintun_url"]] if cfg.get("wintun_url") else []) + WINTUN_URLS:
        try:
            log(f"Downloading wintun from {url} ...")
            data = urllib.request.urlopen(url, timeout=25).read()
            zp = os.path.join(APP_DIR, "wintun_download.zip")
            open(zp, "wb").write(data)
            try:
                return install_wintun_from(zp, log)
            finally:
                os.remove(zp)
        except Exception as ex:
            errors.append(f"{url}: {ex}")
            log(f"  download failed: {ex}{net_hint(ex)}")
    raise WintunMissing(
        "wintun.dll was not found and could not be downloaded.\n"
        "Fix (pick one):\n"
        "  1) Download wintun-0.14.1.zip from https://www.wintun.net (use any VPN/friend) and select the zip when asked.\n"
        "  2) Copy wintun.dll from an app that has it (Tailscale, v2rayN, Hiddify, Clash...) next to p2plan.py.\n"
        "  3) Put a direct link in p2plan.json:  \"wintun_url\": \"https://.../wintun-0.14.1.zip\"\n"
        "A file selection window will open now.")


def net_hint(ex):
    if "10013" in str(ex):
        return ("\n  HINT: Windows blocked this connection (WinError 10013). Allow python.exe (outbound) in "
                "Windows Firewall / your antivirus, close other firewall or network-monitor tools, then retry.")
    return ""


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()


# ----------------------------------------------------------------- Wintun
class Tun:
    def __init__(self, dll, name):
        self.name = name
        w = self.w = ctypes.WinDLL(dll, use_last_error=True)
        k = self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k.WaitForSingleObject.argtypes = [c_void_p, c_uint32]
        k.WaitForSingleObject.restype = c_uint32
        w.WintunOpenAdapter.argtypes = [c_wchar_p]
        w.WintunOpenAdapter.restype = c_void_p
        w.WintunCreateAdapter.argtypes = [c_wchar_p, c_wchar_p, c_void_p]
        w.WintunCreateAdapter.restype = c_void_p
        w.WintunStartSession.argtypes = [c_void_p, c_uint32]
        w.WintunStartSession.restype = c_void_p
        w.WintunGetReadWaitEvent.argtypes = [c_void_p]
        w.WintunGetReadWaitEvent.restype = c_void_p
        w.WintunReceivePacket.argtypes = [c_void_p, POINTER(c_uint32)]
        w.WintunReceivePacket.restype = c_void_p
        w.WintunReleaseReceivePacket.argtypes = [c_void_p, c_void_p]
        w.WintunAllocateSendPacket.argtypes = [c_void_p, c_uint32]
        w.WintunAllocateSendPacket.restype = c_void_p
        w.WintunSendPacket.argtypes = [c_void_p, c_void_p]
        w.WintunEndSession.argtypes = [c_void_p]
        w.WintunCloseAdapter.argtypes = [c_void_p]
        self.ad = w.WintunOpenAdapter(name) or w.WintunCreateAdapter(name, "P2PLAN", None)
        if not self.ad:
            raise OSError("Cannot create Wintun adapter (run as Administrator)")
        self.ses = w.WintunStartSession(self.ad, 0x400000)
        self.ev = w.WintunGetReadWaitEvent(self.ses)
        self.lock = threading.Lock()
        self.alive = True
        self.last_loop = time.time()

    def configure(self, ip):
        n = self.name
        for _ in range(15):
            r = sh(f'netsh interface ip set address name="{n}" static {ip} 255.255.0.0')
            if r.returncode == 0:
                break
            time.sleep(0.7)
        sh(f'netsh interface ipv4 set subinterface "{n}" mtu=1280 store=active')
        sh(f'netsh interface ipv4 set interface "{n}" metric=5')

        def private():  # firewall: game traffic is allowed on the Private profile
            for _ in range(15):
                r = sh(f'powershell -NoProfile -Command "Set-NetConnectionProfile '
                       f'-InterfaceAlias \'{n}\' -NetworkCategory Private"')
                if r.returncode == 0:
                    return
                time.sleep(1)
        threading.Thread(target=private, daemon=True).start()

    def read_loop(self, cb):
        size = c_uint32()
        while self.alive:
            self.last_loop = time.time()
            p = self.w.WintunReceivePacket(self.ses, byref(size))
            if p:
                data = ctypes.string_at(p, size.value)
                self.w.WintunReleaseReceivePacket(self.ses, p)
                cb(data)
            elif ctypes.get_last_error() == 259:  # ERROR_NO_MORE_ITEMS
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
        time.sleep(0.6)
        try:
            self.w.WintunEndSession(self.ses)
            self.w.WintunCloseAdapter(self.ad)
        except Exception:
            pass


# ------------------------------------------------- port mapping / network helpers
def local_ip6():
    """Global IPv6 address of this PC (None if there is no IPv6 connectivity)."""
    if not socket.has_ipv6:
        return None
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s.connect(("2001:4860:4860::8888", 80))
        ip = s.getsockname()[0].split("%")[0]
        return None if ip.startswith(("fe80", "fc", "fd", "::1")) else ip
    except Exception:
        return None
    finally:
        s.close()


def oem_decode(b):
    try:
        return b.decode(f"cp{ctypes.windll.kernel32.GetOEMCP()}", errors="replace")
    except Exception:
        return b.decode("utf-8", errors="replace")


def default_gateway():
    try:
        best = None
        for line in oem_decode(sh("route print -4 0.0.0.0").stdout).splitlines():
            f = line.split()
            if len(f) >= 5 and f[0] == "0.0.0.0" and f[1] == "0.0.0.0" and f[2][:1].isdigit():
                m = int(f[4])
                if best is None or m < best[0]:
                    best = (m, f[2])
        return best[1] if best else None
    except Exception:
        return None


def natpmp_map(gw, port, lifetime=7200, gport=5351):
    """NAT-PMP (RFC 6886): ask the router to forward UDP <port>. Returns (external_ip, external_port)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    try:
        s.sendto(struct.pack("!BB", 0, 0), (gw, gport))
        reply = s.recv(64)
        if len(reply) < 12:
            raise OSError("short NAT-PMP external-address response")
        version, opcode, res, _ep, ext = struct.unpack("!BBHI4s", reply[:12])
        if version != 0 or opcode != 128 or res != 0:
            raise OSError(f"NAT-PMP external-address response invalid (v={version}, op={opcode}, result={res})")
        s.sendto(struct.pack("!BBHHHI", 0, 1, 0, port, port if lifetime else 0, lifetime), (gw, gport))
        reply = s.recv(64)
        if len(reply) < 16:
            raise OSError("short NAT-PMP UDP mapping response")
        version, opcode, res, _ep, internal, eport, _life = struct.unpack("!BBHIHHI", reply[:16])
        if version != 0 or opcode != 129 or internal != port or res != 0:
            raise OSError(f"NAT-PMP mapping response invalid (v={version}, op={opcode}, internal={internal}, result={res})")
        return socket.inet_ntoa(ext), eport
    finally:
        s.close()


def pcp_map(gw, port, lifetime=7200, gport=5351):
    """PCP (RFC 6887) MAP request. Returns (external_ip or None, external_port)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    try:
        nonce = os.urandom(12)
        v4 = b"\x00" * 10 + b"\xff\xff"
        req = struct.pack("!BBHI", 2, 1, 0, lifetime) + v4 + socket.inet_aton(local_ip() or "0.0.0.0")
        req += nonce + struct.pack("!B3xHH", 17, port, port) + b"\x00" * 16
        s.sendto(req, (gw, gport))
        d = s.recv(1100)
        if (len(d) < 60 or d[0] != 2 or d[1] != 0x81 or d[3] != 0 or
                d[24:36] != nonce or d[36] != 17 or struct.unpack("!H", d[40:42])[0] != port):
            result = d[3] if len(d) > 3 else "short response"
            raise OSError(f"PCP MAP response invalid (result={result})")
        eport = struct.unpack("!H", d[42:44])[0]
        if not eport:
            raise OSError("PCP returned an invalid external port")
        ext = d[44:60]
        return (socket.inet_ntoa(ext[12:16]) if ext[:12] == v4 else None), eport
    finally:
        s.close()


# ------------------------------------------------------------------- Node
class Node:
    def __init__(self, name, room, pwd, log, brokers=None):
        self.name, self.room, self.log = name, room, log
        self.brokers = brokers or BROKERS
        self.key = hashlib.pbkdf2_hmac("sha256", pwd.encode(), b"p2plan:" + room.encode(), 100000, 32)
        self.aead = AESGCM(self.key)
        self.topic = "p2plan/v3/" + hashlib.sha256(room.encode() + self.key).hexdigest()[:24]
        self.id = os.urandom(4)
        h = int.from_bytes(self.id, "big")
        self.ip = f"10.77.{1 + h % 250}.{1 + (h >> 8) % 250}"
        # ephemeral X25519 key: gives forward secrecy for tunnel traffic
        self.eph = X25519PrivateKey.generate()
        self.pub = self.eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.peers, self.byip, self.gone = {}, {}, {}
        self.seq, self.t0, self.hint = 0, time.time(), 0
        self.tx = self.rx = 0
        self.spray = None
        self.chat_cb = None
        self.chat_seen = deque(maxlen=256)
        self.ctopic = self.topic + "/c"
        self.dtopic = self.topic + "/d/" + self.id.hex()
        self.clients = []
        self.ready = threading.Event()
        self.pub_ep = self.upnp_ep = None
        self.sock6 = None
        self.ip6 = None
        self.running = False
        self.unmap = None
        self.hb = {}
        # STUN transaction IDs prevent unrelated/forged UDP datagrams from
        # changing the public endpoint used for peer discovery.
        self.stun_transactions = {}

    # ---- crypto
    def pack(self, t, payload):  # room-key packets (handshake / keepalive)
        n, h = os.urandom(12), bytes([MAGIC, t])
        return h + n + self.aead.encrypt(n, payload, h)

    def unpack(self, d):
        if not isinstance(d, (bytes, bytearray)) or len(d) < 30 or d[0] != MAGIC:
            raise ValueError("invalid room packet")
        return d[1], self.aead.decrypt(d[2:14], d[14:], d[:2])

    def pack_s(self, p, t, body):  # per-peer session key (forward secrecy)
        n, h = os.urandom(12), bytes([MAGIC, t]) + self.id
        return h + n + p["sk"].encrypt(n, body, h)

    def make_session(self, p, pubhex):
        try:
            shared = self.eph.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(pubhex)))
            ids = b"".join(sorted([self.id, bytes.fromhex(p["pid"])]))
            k = HKDF(algorithm=hashes.SHA256(), length=32, salt=self.key,
                     info=b"p2plan-session" + ids).derive(shared)
            p["sk"], p["pubhex"] = AESGCM(k), pubhex
        except Exception as ex:
            self.log(f"Session key failed for {p.get('name', '?')}: {ex}")

    # ---- lifecycle
    def run(self, fn):  # one-shot thread
        try:
            fn()
        except Exception:
            self.log(f"THREAD ERROR in {getattr(fn, '__name__', 'fn')}:\n{traceback.format_exc()}")

    def watch(self, name, fn):  # watchdog: restart a loop thread if it dies
        while self.running:
            try:
                fn()
                if not self.running:
                    return
                self.log(f"[watchdog] {name} exited, restarting in 2s")
            except Exception:
                self.log(f"[watchdog] {name} crashed:\n{traceback.format_exc()}")
            time.sleep(2)

    def open_ipv6(self):
        self.ip6 = local_ip6()
        if not self.ip6:
            self.log("IPv6: not available (IPv4 only)")
            return
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
            except OSError:
                pass
            s.bind(("::", 0))
            s.settimeout(1)
            try:
                s.ioctl(socket.SIO_UDP_CONNRESET, False)
            except Exception:
                pass
            self.sock6, self.port6 = s, s.getsockname()[1]
            self.log(f"IPv6: ready ({self.ip6}) - direct path without NAT")
        except Exception as ex:
            self.sock6, self.ip6 = None, None
            self.log(f"IPv6 socket failed: {ex}")

    def start(self):
        self.running = True
        self.log(f"P2P LAN | Python {sys.version.split()[0]} | {platform.platform()}")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Larger queues reduce avoidable drops when games burst small UDP packets.
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        except OSError:
            pass
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(1)
        try:
            self.sock.ioctl(socket.SIO_UDP_CONNRESET, False)
        except Exception:
            pass
        self.port = self.sock.getsockname()[1]
        self.open_ipv6()
        self.firewall_rules()
        self.log("Preparing virtual adapter...")
        self.tun = Tun(ensure_wintun(self.log), IFACE)
        self.tun.configure(self.ip)
        self.log(f"Your virtual IP: {self.ip}")
        self.log(f"Node {self.id.hex()} | local {local_ip()} | UDP port {self.port}")
        loops = [("udp", self.udp_loop), ("stun", self.stun_loop), ("maint", self.maint_loop),
                 ("tun", lambda: self.tun.read_loop(self.on_tun_packet))]
        if self.sock6:
            loops.append(("udp6", self.udp_loop6))
        for name, fn in loops:
            threading.Thread(target=self.watch, args=(name, fn), daemon=True).start()
        for fn in (self.portmap, self.mqtt_start):
            threading.Thread(target=self.run, args=(fn,), daemon=True).start()

    def firewall_rules(self):  # allow this program in/out in Windows Firewall (we run as Admin)
        exe = sys.executable
        sh('netsh advfirewall firewall delete rule name="P2PLAN" >nul 2>&1')
        sh('netsh advfirewall firewall delete rule name="P2PLAN-out" >nul 2>&1')
        sh(f'netsh advfirewall firewall add rule name="P2PLAN" dir=in action=allow program="{exe}" protocol=UDP')
        sh(f'netsh advfirewall firewall add rule name="P2PLAN-out" dir=out action=allow program="{exe}"')

    def send_bye(self):  # tell everyone we are leaving (they drop us immediately)
        d = json.dumps({"id": self.id.hex(), "bye": True}).encode()
        n = os.urandom(12)
        msg = n + self.aead.encrypt(n, d, b"sig")
        infos = []
        for c in list(self.clients):
            try:
                if c.is_connected():
                    infos.append(c.publish(self.topic, msg, qos=1))
            except Exception:
                pass
        for i in infos:
            try:
                i.wait_for_publish(timeout=1.5)
            except Exception:
                pass

    def stop(self):
        try:
            self.send_bye()
        except Exception:
            pass
        self.running = False
        for c in list(self.clients):
            try:
                c.loop_stop()
                c.disconnect()
            except Exception:
                pass
        for s in (getattr(self, "sock", None), self.sock6):
            try:
                s.close()
            except Exception:
                pass
        try:
            if self.unmap:
                self.unmap()
        except Exception:
            pass
        try:
            self.tun.close()
        except Exception:
            pass

    def diag(self):
        now = time.time()
        lines = [f"--- DIAGNOSTICS --- {time.strftime('%H:%M:%S')}",
                 f"Python {sys.version.split()[0]} | {platform.platform()}",
                 f"Node {self.id.hex()} | virtual IP {self.ip} | UDP port {self.port}",
                 f"Local {local_ip()} | STUN {self.pub_ep} | port-map {self.upnp_ep} | IPv6 {self.ip6}",
                 "Brokers: " + (", ".join(f"{c.p2p_host}={'up' if c.is_connected() else 'DOWN'}"
                                          for c in list(self.clients)) or "none") + f" | room id ...{self.topic[-8:]}",
                 "Thread heartbeat (seconds ago): " + ", ".join(f"{k}={now - v:.0f}" for k, v in self.hb.items())
                 + f", tun={now - getattr(self.tun, 'last_loop', now):.0f}"]
        for p in list(self.peers.values()):
            lines.append(f"  peer {p.get('name')} {p.get('ip')} mode={self.mode(p)} "
                         f"rtt={p.get('rtt', -1):.0f}ms loss={p.get('loss', 0):.0f}% "
                         f"jitter={p.get('jitter', 0):.0f}ms session={'yes' if p.get('sk') else 'NO'} "
                         f"addr={p['addr']} eps={p.get('eps')}")
        return "\n".join(lines)

    # ---- endpoints / NAT
    @property
    def eps(self):
        out = set()
        lip = local_ip()
        if lip:
            out.add((lip, self.port))
        if self.pub_ep:
            out.add(self.pub_ep)
        if self.upnp_ep:
            out.add(self.upnp_ep)
        if self.sock6 and self.ip6:
            out.add((self.ip6, self.port6))
        return out

    def try_upnp(self):
        import miniupnpc
        u = miniupnpc.UPnP()
        u.discoverdelay = 300
        u.discover()
        u.selectigd()
        u.addportmapping(self.port, "UDP", u.lanaddr, self.port, "P2PLAN", "")
        self.upnp_ep = (u.externalipaddress(), self.port)
        self.unmap = lambda: u.deleteportmapping(self.port, "UDP")

    def portmap(self):  # order: UPnP -> NAT-PMP -> PCP (STUN hole punching always runs as fallback)
        try:
            self.try_upnp()
            self.log("UPnP: port opened automatically")
            return
        except Exception:
            pass
        gw = default_gateway()
        for name, fn in (("NAT-PMP", natpmp_map), ("PCP", pcp_map)):
            if not gw:
                break
            try:
                ip, port = fn(gw, self.port)
            except Exception:
                continue
            for _ in range(6):
                if ip or self.pub_ep:
                    break
                time.sleep(1)
            ip = ip or (self.pub_ep[0] if self.pub_ep else None)
            if ip:
                self.upnp_ep = (ip, port)
            self.unmap = lambda fn=fn, gw=gw: fn(gw, self.port, 0)
            self.log(f"{name}: port opened automatically ({ip}:{port})")
            while self.running:  # renew the lease
                for _ in range(1800):
                    if not self.running:
                        return
                    time.sleep(1)
                try:
                    fn(gw, self.port)
                except Exception:
                    pass
            return
        self.log("No UPnP / NAT-PMP / PCP - relying on STUN hole punching")

    def stun_loop(self):
        while self.running:
            self.stun_seen = set()
            for host, port in STUN_SERVERS:
                try:
                    ip = socket.gethostbyname(host)
                    txid = os.urandom(12)
                    req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid
                    self.stun_transactions[txid] = (ip, time.time())
                    self.sock.sendto(req, (ip, port))
                except (OSError, socket.gaierror):
                    continue
            # Bound memory if a server never answers.
            cutoff = time.time() - 20
            self.stun_transactions = {k: v for k, v in self.stun_transactions.items() if v[1] >= cutoff}
            time.sleep(3)
            seen = getattr(self, "stun_seen", set())
            if len(seen) > 1:  # symmetric NAT: predict the next ports and let peers spray them
                ports = [x[1] for x in seen]
                self.spray = (next(iter(seen))[0], min(ports), max(ports) + 24)
                if not getattr(self, "warned", False):
                    self.warned = True
                    self.log("Symmetric NAT detected: port prediction + peer/MQTT relay fallback enabled")
            else:
                self.spray = None
            for _ in range(17):
                if not self.running:
                    return
                self.hb["stun"] = time.time()
                time.sleep(1)

    def on_stun(self, d, addr=None):
        """Accept only matching STUN Binding Success responses and parse safely."""
        try:
            if len(d) < 20:
                return
            msg_type, msg_len, cookie = struct.unpack("!HHI", d[:8])
            if msg_type != 0x0101 or cookie != 0x2112A442 or msg_len > len(d) - 20:
                return
            txid = d[8:20]
            sent = self.stun_transactions.pop(txid, None)
            if sent is None or time.time() - sent[1] > 15:
                return
            if addr and addr[0] != sent[0]:
                return

            i, end = 20, 20 + msg_len
            while i + 4 <= end:
                attr_type, attr_len = struct.unpack("!HH", d[i:i + 4])
                start, stop = i + 4, i + 4 + attr_len
                if stop > end:
                    return
                value = d[start:stop]
                if attr_type in (0x0020, 0x0001) and len(value) >= 8:
                    family = value[1]
                    if family != 0x01:
                        i = stop + (-attr_len % 4)
                        continue
                    port = struct.unpack("!H", value[2:4])[0]
                    raw_ip = value[4:8]
                    if attr_type == 0x0020:  # XOR-MAPPED-ADDRESS
                        port ^= 0x2112
                        raw_ip = bytes(a ^ b for a, b in zip(raw_ip, b"\x21\x12\xa4\x42"))
                    ip = socket.inet_ntoa(raw_ip)
                    if not (0 < port < 65536):
                        return
                    endpoint = (ip, port)
                    self.pub_ep = endpoint
                    self.stun_seen.add(endpoint)
                    return
                i = stop + (-attr_len % 4)
        except (OSError, ValueError, struct.error, IndexError, TypeError):
            return

    # ---- signaling (MQTT, payload is encrypted) - all brokers in parallel, auto-reconnect
    def make_client(self, host):
        try:
            c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
        except AttributeError:
            c = mqtt.Client()
        c.p2p_host = host
        c.reconnect_delay_set(min_delay=1, max_delay=30)

        def on_conn(cl, u, f, rc, p=None):
            cl.subscribe([(self.topic, 0), (self.dtopic, 0), (self.ctopic, 1)])
            self.log(f"Signaling connected: {host}")
            if not self.ready.is_set():
                self.ready.set()
                self.log("Signaling ready")
            try:
                self.publish()
            except Exception:
                pass

        def on_disc(cl, u, *a):
            if self.running:
                self.log(f"Signaling {host} disconnected - will retry")
        c.on_connect, c.on_disconnect, c.on_message = on_conn, on_disc, self.on_msg
        return c

    def try_broker(self, host, port):
        first = True
        while self.running:
            try:
                socket.create_connection((host, port), timeout=4).close()
                c = self.make_client(host)
                c.connect(host, port, 30)
                c.loop_start()
                if not self.running:
                    c.loop_stop()
                    c.disconnect()
                    return
                self.clients.append(c)
                return
            except Exception as ex:
                if first:
                    self.log(f"Broker {host} unreachable ({ex}) - retrying in background{net_hint(ex)}")
                    first = False
                for _ in range(15):
                    if not self.running:
                        return
                    time.sleep(1)

    def mqtt_start(self):
        for host, port in self.brokers:
            def job(h=host, p=port):
                self.try_broker(h, p)
            job.__name__ = f"broker-{host}"
            threading.Thread(target=self.run, args=(job,), daemon=True).start()
        if not self.ready.wait(10):
            self.log("No signaling broker reachable yet - still retrying in background")

    def sig_ok(self):
        return any(c.is_connected() for c in list(self.clients))

    def publish(self):
        links = {k: [round(q.get("rtt", 999)), round(q.get("loss", 0), 1)]
                 for k, q in list(self.peers.items()) if self.connected(q)}
        d = json.dumps({"id": self.id.hex(), "name": self.name, "ip": self.ip,
                        "eps": [list(e) for e in self.eps], "spray": self.spray,
                        "links": links, "pub": self.pub.hex()}).encode()
        n = os.urandom(12)
        msg = n + self.aead.encrypt(n, d, b"sig")
        for c in list(self.clients):
            try:
                if c.is_connected():
                    c.publish(self.topic, msg)
            except Exception:
                pass

    def send_chat(self, text):  # chat goes over the (encrypted) signaling channel
        d = {"i": os.urandom(6).hex(), "id": self.id.hex(), "n": self.name, "t": text[:500], "ts": time.time()}
        self.chat_seen.append(d["i"])
        n = os.urandom(12)
        msg = n + self.aead.encrypt(n, json.dumps(d).encode(), b"chat")
        sent = 0
        for c in list(self.clients):
            try:
                if c.is_connected():
                    c.publish(self.ctopic, msg, qos=1)
                    sent += 1
            except Exception:
                pass
        return sent > 0

    def on_chat(self, b):
        try:
            d = json.loads(self.aead.decrypt(b[:12], b[12:], b"chat"))
            if d["i"] in self.chat_seen or d["id"] == self.id.hex():
                return
            self.chat_seen.append(d["i"])
            if self.chat_cb:
                self.chat_cb(d["n"], d["t"], d["ts"])
        except Exception:
            pass

    def deliver(self, pkt):
        self.rx += len(pkt)
        self.tun.write(pkt)

    def drop_peer(self, pid, why):
        p = self.peers.pop(pid, None)
        if p:
            self.byip = {v["ip"]: k for k, v in list(self.peers.items()) if "ip" in v}
            self.log(f"{p.get('name', '?')} {why}")

    def on_fwd(self, pl):  # a peer asks us to forward a packet (we act as a relay) or it is for us
        if not isinstance(pl, (bytes, bytearray)) or len(pl) < 12 + 28:
            return
        dst, orig, blob = pl[4:8], pl[8:12], pl[12:]
        if dst == self.id:  # end-to-end layer: only the original sender's session key opens it
            q = self.peers.get(orig.hex())
            if not q or not q.get("sk"):
                return
            try:
                self.deliver(q["sk"].decrypt(blob[:12], blob[12:], b"fwd" + orig + dst))
            except Exception:
                pass
            return
        q = self.peers.get(dst.hex())
        if q and self.connected(q) and q.get("sk"):
            try:
                self.usend(self.pack_s(q, T_FWD, dst + orig + blob), q["addr"])
            except OSError:
                pass

    def on_relay(self, b):  # packet relayed through the MQTT broker
        if not isinstance(b, (bytes, bytearray)) or len(b) < 4 + 12 + 16 + 4:
            return
        try:
            sid = b[:4]
            p = self.peers.get(sid.hex())
            if not p or not p.get("sk"):
                return
            pl = p["sk"].decrypt(b[4:16], b[16:], b"rly" + sid)
            if pl[:4] in p["dedup"]:
                return
            p["dedup"].append(pl[:4])
            self.deliver(pl[4:])
        except Exception:
            pass

    def on_msg(self, c, u, m):
        if m.topic == self.dtopic:
            return self.on_relay(m.payload)
        if m.topic == self.ctopic:
            return self.on_chat(m.payload)
        try:
            b = m.payload
            d = json.loads(self.aead.decrypt(b[:12], b[12:], b"sig"))
        except Exception:
            return
        try:
            pid = d.get("id")
            if not isinstance(pid, str) or len(pid) != 8:
                return
            try:
                bytes.fromhex(pid)
            except ValueError:
                return
            if pid == self.id.hex():
                return
            if d.get("bye"):
                self.gone[d["id"]] = time.time()
                self.drop_peer(d["id"], "left the room")
                return
            if time.time() - self.gone.get(d["id"], 0) < 20:
                return
            p = self.peers.setdefault(d["id"], {"addr": None, "last": 0, "ka": 0, "seen": 0,
                                                "dedup": deque(maxlen=512), "sent": 0, "acks": 0, "loss": 0.0})
            if "ip" not in p:
                self.log(f"Player found: {d['name']} ({d['ip']}) eps={d['eps']}")
            links = d.get("links", {})
            p.update(name=d["name"], ip=d["ip"], pid=d["id"], eps=[tuple(e) for e in d["eps"]],
                     seen=time.time(), spray=d.get("spray"), links=links if isinstance(links, dict) else {})
            if d.get("pub") and p.get("pubhex") != d["pub"]:
                self.make_session(p, d["pub"])
            self.byip = {v["ip"]: k for k, v in list(self.peers.items()) if "ip" in v}
        except Exception:
            self.log(f"on_msg error:\n{traceback.format_exc()}")

    # ---- link state / relay choice
    def connected(self, p):
        return p["addr"] is not None and time.time() - p["last"] < 12

    def relay_ok(self, p):
        return self.sig_ok() and time.time() - p["seen"] < 15

    def find_relay(self, p):
        """Best third player that is directly connected to both of us (lowest rtt+loss+jitter).
        Hysteresis: only switch to another relay if it is clearly better (>30ms)."""
        pid = p.get("pid")
        if not pid:
            return None
        now = time.time()
        if now - p.get("relay_t", 0) < 1.0:
            r = self.peers.get(p.get("relay_sel"))
            return r if (r and self.connected(r)) else None
        p["relay_t"] = now
        cands = []
        for rid, rp in list(self.peers.items()):
            if rid == pid or not self.connected(rp) or now - rp["seen"] > 15 or not rp.get("sk"):
                continue
            lk = rp.get("links", {}).get(pid)
            if not lk:
                continue
            rtt = rp.get("rtt", 300) + lk[0]
            score = rtt + (rp.get("loss", 0) + lk[1]) * 10 + rp.get("jitter", 0) * 2
            cands.append((score, rtt, rid, rp))
        if not cands:
            p["relay_sel"] = None
            return None
        cands.sort(key=lambda x: x[0])
        best = cands[0]
        cur = next((c for c in cands if c[2] == p.get("relay_sel")), None)
        if cur and best[0] > cur[0] - 30:
            best = cur
        elif p.get("relay_sel") != best[2]:
            self.log(f"Relay for {p.get('name', '?')}: {best[3].get('name', '?')} (~{best[1]:.0f}ms)")
        p["relay_sel"], p["est"] = best[2], best[1]
        return best[3]

    def mode(self, p):
        if self.connected(p):
            return "direct"
        if time.time() - p["seen"] < 15 and self.find_relay(p):
            return "via-peer"
        return "relay" if self.relay_ok(p) else "connecting"

    # ---- UDP tunnel
    def usend(self, data, addr):
        if ":" in addr[0]:
            if not self.sock6:
                return
            self.sock6.sendto(data, addr)
        else:
            self.sock.sendto(data, addr)

    def udp_loop6(self):
        self.udp_loop(self.sock6)

    def udp_loop(self, sock=None):
        sock = sock or self.sock
        name = "udp6" if sock is self.sock6 else "udp"
        while self.running:
            self.hb[name] = time.time()
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue
            except OSError:
                if self.running:
                    raise
                break
            if len(data) >= 20 and data[4:8] == b"\x21\x12\xa4\x42":
                self.on_stun(data, addr)
                continue
            if len(data) < 30 or data[0] != MAGIC:
                continue
            t = data[1]
            if t in (T_DATA, T_FWD):  # session-encrypted
                p = self.peers.get(data[2:6].hex())
                if not p or not p.get("sk"):
                    continue
                try:
                    pl = data[2:6] + p["sk"].decrypt(data[6:18], data[18:], data[:6])
                except Exception:
                    continue
            else:
                try:
                    t, pl = self.unpack(data)
                except Exception:
                    continue
                p = self.peers.get(pl[:4].hex())
                if not p:
                    continue
            first = not self.connected(p)
            p["addr"], p["last"] = addr, time.time()
            if first:
                self.log(f"Connected directly to {p.get('name', '?')}")
            if t == T_DATA:
                self.deliver(pl[4:])
            elif t == T_FWD:
                self.on_fwd(pl)
            elif t == T_PUNCH:
                self.usend(self.pack(T_ACK, self.id + pl[4:12]), addr)
            elif t == T_ACK and len(pl) >= 12:
                rtt = (time.time() - struct.unpack("!d", pl[4:12])[0]) * 1000
                if 0 <= rtt < 5000:
                    prev = p.get("rtt")
                    p["rtt"] = rtt if prev is None else prev * 0.7 + rtt * 0.3
                    if prev is not None:
                        p["jitter"] = p.get("jitter", 0) * 0.8 + abs(rtt - prev) * 0.2
                    p["acks"] += 1

    def maint_loop(self):
        last_pub = 0
        while self.running:
            now = time.time()
            self.hb["maint"] = now
            if not self.peers and now - self.t0 > 30 and now - self.hint > 60:
                self.hint = now
                self.log(f"No players yet. Brokers up: {sum(c.is_connected() for c in list(self.clients))} | "
                         f"STUN: {self.pub_ep}. Everyone must use the SAME room name and password.")
            if now - last_pub > 5:
                self.publish()
                last_pub = now
            for pid, p in list(self.peers.items()):
                if now - p["seen"] > 40 and now - p["last"] > 40:
                    self.drop_peer(pid, "timed out")
                    continue
                m = self.mode(p)
                if m != p.get("mode"):
                    p["mode"] = m
                    self.log(f"{p.get('name', '?')}: {m}")
                pkt = self.pack(T_PUNCH, self.id + struct.pack("!d", time.time()))
                try:
                    if self.connected(p):
                        if now - p["ka"] > 2:
                            self.usend(pkt, p["addr"])
                            p["ka"] = now
                            p["sent"] += 1
                            if p["sent"] >= 15:  # packet-loss estimate over ~30s
                                loss = max(0.0, 100.0 * (1 - p["acks"] / p["sent"]))
                                p["loss"] = p["loss"] * 0.5 + loss * 0.5
                                p["sent"] = p["acks"] = 0
                    else:
                        p["sent"] = p["acks"] = 0
                        for ep in p.get("eps", []):
                            self.usend(pkt, ep)
                        if p["addr"]:
                            self.usend(pkt, p["addr"])
                        if p.get("spray"):
                            sip, lo, hi = p["spray"]
                            for port in range(lo, min(hi, lo + 60) + 1):
                                self.sock.sendto(pkt, (sip, port))
                except OSError:
                    pass
            time.sleep(1)

    def send_peer(self, p, pkt):
        if not p.get("pid") or not p.get("sk"):
            return
        if self.connected(p):
            try:
                self.usend(self.pack_s(p, T_DATA, pkt), p["addr"])
                self.tx += len(pkt)
            except OSError:
                pass
            return
        r = self.find_relay(p)
        if r:  # 1) relay through the best other player (low latency, end-to-end encrypted)
            n = os.urandom(12)
            dst = bytes.fromhex(p["pid"])
            blob = n + p["sk"].encrypt(n, pkt, b"fwd" + self.id + dst)
            try:
                self.usend(self.pack_s(r, T_FWD, dst + self.id + blob), r["addr"])
                self.tx += len(pkt)
            except OSError:
                pass
        elif self.relay_ok(p):  # 2) last resort: relay through MQTT (works behind any NAT)
            self.seq = (self.seq + 1) & 0xFFFFFFFF
            n = os.urandom(12)
            msg = self.id + n + p["sk"].encrypt(n, struct.pack("!I", self.seq) + pkt, b"rly" + self.id)
            self.tx += len(pkt)
            for c in list(self.clients):
                try:
                    if c.is_connected():
                        c.publish(self.topic + "/d/" + p["pid"], msg, qos=0)
                except Exception:
                    pass

    def on_tun_packet(self, pkt):
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            return
        dst = socket.inet_ntoa(pkt[16:20])
        pid = self.byip.get(dst)
        if pid and pid in self.peers:
            self.send_peer(self.peers[pid], pkt)
        elif dst == "255.255.255.255" or pkt[16] >= 224 or dst.endswith(".255.255"):
            for p in list(self.peers.values()):  # broadcast / multicast (LAN game discovery)
                self.send_peer(p, pkt)


# --------------------------------------------------------------- invite links
INVITE_PREFIX = "p2plan://join/"


def make_invite(room, pwd):
    raw = json.dumps({"r": room, "p": pwd}, separators=(",", ":")).encode()
    return INVITE_PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def parse_invite(text):
    try:
        code = text.strip().rstrip("/").split("/")[-1].strip()
        d = json.loads(base64.urlsafe_b64decode(code + "=" * (-len(code) % 4)))
        return str(d["r"]), str(d["p"])
    except Exception:
        return None


def register_protocol():  # makes clicking a p2plan://join/... link open this app
    try:
        import winreg
        if getattr(sys, "frozen", False):
            cmd = f'"{sys.executable}" "%1"'
        else:
            pyw = sys.executable.replace("python.exe", "pythonw.exe")
            cmd = f'"{pyw if os.path.exists(pyw) else sys.executable}" "{os.path.abspath(sys.argv[0])}" "%1"'
        base = r"Software\Classes\p2plan"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "URL:P2P LAN")
            winreg.SetValueEx(k, "URL Protocol", 0, winreg.REG_SZ, "")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base + r"\shell\open\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, cmd)
    except Exception:
        pass


_mutex = None


def already_running():
    global _mutex
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    _mutex = k.CreateMutexW(None, False, "P2PLAN_SINGLE_INSTANCE")
    return ctypes.get_last_error() == 183


# --------------------------------------------------------------------- UI
BG, CARD, CARD2, LINE = "#0e1218", "#161c25", "#1d2531", "#2a3442"
ACC, ACC_H, BLUE = "#2ecc71", "#27ae60", "#3498db"
TXT, MUTED = "#e8edf3", "#8896a8"
GREEN, YELLOW, RED, GRAY = "#2ecc71", "#f1c40f", "#e74c3c", "#6b7686"
FONT = "Segoe UI"
MODE_TEXT = {"direct": "direct", "via-peer": "via another player", "relay": "relayed (slow)",
             "connecting": "connecting..."}


def has_rtl(text):  # Persian / Arabic / Hebrew characters?
    return any("\u0590" <= c <= "\u08ff" or "\ufb1d" <= c <= "\ufdff" or "\ufe70" <= c <= "\ufeff" for c in text)


def ping_style(mode, rtt):
    """(circle color, text) like Hamachi / Radmin: green < 60ms, yellow < 120ms, red above."""
    if mode == "connecting":
        return GRAY, "..."
    if mode == "relay":
        return RED, "relay"
    if rtt is None:
        return YELLOW, "..."
    return (GREEN if rtt < 60 else YELLOW if rtt < 120 else RED), f"{rtt:.0f} ms"


class TextLine(ctk.CTkTextbox):
    """Single-line input built on a Text widget: Tk's Entry cannot lay out Persian (RTL) text
    while typing, the Text widget can. Persian text is right-aligned, English stays left."""

    def __init__(self, master, placeholder="", on_enter=None, height=40, **kw):
        super().__init__(master, height=height, wrap="none", activate_scrollbars=False, fg_color=CARD2,
                         border_width=1, border_color=LINE, corner_radius=8, font=(FONT, 14),
                         text_color=TXT, **kw)
        self.ph, self.on_enter, self.ph_on = placeholder, on_enter, False
        self.tag_config("rtl", justify="right")
        self.tag_config("ph", foreground=GRAY)
        self.bind("<FocusIn>", lambda e: self.clear_ph())
        self.bind("<FocusOut>", lambda e: self.show_ph())
        self.bind("<Return>", self.enter)
        self.bind("<KeyRelease>", lambda e: self.align())
        self.show_ph()

    def show_ph(self):
        if self.ph and not self.get("1.0", "end-1c"):
            self.insert("1.0", self.ph, "ph")
            self.ph_on = True

    def clear_ph(self):
        if self.ph_on:
            self.delete("1.0", "end")
            self.ph_on = False

    def enter(self, e=None):
        if self.on_enter:
            self.on_enter()
        return "break"

    def align(self):
        if self.ph_on:
            return
        self.tag_remove("rtl", "1.0", "end")
        if has_rtl(self.get("1.0", "end-1c")):
            self.tag_add("rtl", "1.0", "end")

    def value(self):
        return "" if self.ph_on else self.get("1.0", "end-1c").replace("\n", " ").strip()

    def set(self, text):
        self.clear_ph()
        self.delete("1.0", "end")
        self.insert("1.0", text)
        self.align()
        if not text and self.focus_get() is not self._textbox:
            self.show_ph()


class App(ctk.CTk):
    def __init__(self, invite=None):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("green")
        self.title("P2P LAN")
        self.geometry("920x620")
        self.minsize(860, 580)
        self.configure(fg_color=BG)
        self.node, self.busy, self.role, self.page = None, False, None, None
        self.q, self.cq = queue.Queue(), queue.Queue()
        self.rows, self.stat = {}, (time.time(), 0, 0)
        self.need_wintun = self.auto_connect = False
        self.last_args, self.invite_text, self.err = None, "", ""
        self.room_name = self.my_name = ""
        cfg = {}
        try:
            cfg = json.load(open(CFG_FILE))
        except Exception:
            pass
        self.build_logwin()
        self.build_start(cfg)
        self.build_room()
        self.show_page("start")
        self.after(1000, self.refresh)
        self.after(150, self.splash)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        if invite:
            self.mode_btn.set("Join a room")
            self.on_mode("Join a room")
            self.g_link.insert(0, invite)
            if self.nick.value():
                self.after(1200, self.join_room)
            else:
                self.err = "Invite loaded - enter your nickname, then press Join."

    # ------------------------------------------------------------ small helpers
    def cap(self, parent, text):
        ctk.CTkLabel(parent, text=text, font=(FONT, 12), text_color=MUTED, anchor="w").pack(
            fill="x", padx=2, pady=(12, 3))

    def entry(self, parent, ph="", show=None):
        e = ctk.CTkEntry(parent, placeholder_text=ph, height=40, font=(FONT, 14), fg_color=CARD2,
                         border_color=LINE, text_color=TXT, show=show)
        return e

    def btn(self, parent, text, cmd, color=ACC, hover=ACC_H, h=40, **kw):
        return ctk.CTkButton(parent, text=text, command=cmd, height=h, fg_color=color, hover_color=hover,
                             font=(FONT, 13, "bold"), corner_radius=10, **kw)

    def flash(self, b, text):
        if not hasattr(b, "orig"):
            b.orig = b.cget("text")
        b.configure(text=text)
        self.after(1400, lambda: b.configure(text=b.orig))

    # ------------------------------------------------------------ splash popup
    def splash(self):
        top = ctk.CTkToplevel(self)
        top.overrideredirect(True)
        top.attributes("-topmost", True)
        w, h = 400, 250
        top.geometry(f"{w}x{h}+{(self.winfo_screenwidth() - w) // 2}+{(self.winfo_screenheight() - h) // 2}")
        box = ctk.CTkFrame(top, fg_color=CARD, corner_radius=0, border_width=2, border_color=ACC)
        box.pack(fill="both", expand=True)
        title = ctk.CTkFrame(box, fg_color="transparent")
        title.pack(pady=(26, 2))
        ctk.CTkLabel(title, text="P2P ", font=(FONT, 34, "bold"), text_color=ACC).pack(side="left")
        ctk.CTkLabel(title, text="LAN", font=(FONT, 34, "bold"), text_color=TXT).pack(side="left")
        ctk.CTkFrame(box, height=1, fg_color=LINE).pack(fill="x", padx=40, pady=12)
        ctk.CTkLabel(box, text="coded By : @khodeErfan", font=("Consolas", 15, "bold"), text_color=TXT).pack()
        tg = ctk.CTkLabel(box, text="Telegram : @s04ial", font=("Consolas", 15, "bold"), text_color=ACC,
                          cursor="hand2")
        tg.pack(pady=(4, 0))
        tg.bind("<Button-1>", lambda e: webbrowser.open("https://t.me/s04ial"))
        bar = ctk.CTkProgressBar(box, height=4, progress_color=ACC, fg_color=LINE)
        bar.pack(fill="x", padx=40, pady=(22, 10))
        bar.set(0)
        done = {"v": False}

        def close():
            if not done["v"]:
                done["v"] = True
                top.destroy()

        def tick(i=0):
            if done["v"]:
                return
            bar.set(i / 40)
            if i >= 40:
                close()
            else:
                top.after(75, tick, i + 1)
        tick()
        ctk.CTkButton(box, text="Continue", width=110, height=30, fg_color=CARD2, hover_color=LINE,
                      command=close).pack()

    # ------------------------------------------------------------ pages
    def build_start(self, cfg):
        self.pg_start = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        side = ctk.CTkFrame(self.pg_start, fg_color=CARD, corner_radius=0, width=290)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        ctk.CTkLabel(side, text="P2P", font=(FONT, 46, "bold"), text_color=ACC).pack(anchor="w", padx=30, pady=(48, 0))
        ctk.CTkLabel(side, text="LAN", font=(FONT, 46, "bold"), text_color=TXT).pack(anchor="w", padx=30)
        ctk.CTkLabel(side, text="Play together over a\nvirtual local network.", font=(FONT, 13),
                     text_color=MUTED, justify="left").pack(anchor="w", padx=30, pady=(8, 30))
        for t in ("Direct peer-to-peer", "Encrypted, forward secrecy", "No server needed"):
            r = ctk.CTkFrame(side, fg_color="transparent")
            r.pack(anchor="w", padx=30, pady=3)
            ctk.CTkLabel(r, text="●", text_color=ACC, font=(FONT, 10)).pack(side="left")
            ctk.CTkLabel(r, text=t, text_color=TXT, font=(FONT, 13)).pack(side="left", padx=8)
        self.btn(side, "Logs", self.show_logs, CARD2, LINE, h=34, width=90).pack(
            side="bottom", anchor="w", padx=30, pady=24)

        main = ctk.CTkFrame(self.pg_start, fg_color=BG, corner_radius=0)
        main.pack(side="left", fill="both", expand=True)
        card = ctk.CTkFrame(main, fg_color=CARD, corner_radius=18, border_width=1, border_color=LINE)
        card.place(relx=0.5, rely=0.5, anchor="center", relwidth=0.8)
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=28, pady=22)

        self.cap(inner, "Your nickname")
        self.nick = TextLine(inner, "Nickname")
        self.nick.pack(fill="x")
        if cfg.get("name"):
            self.nick.set(cfg["name"])
        self.mode_btn = ctk.CTkSegmentedButton(
            inner, values=["Host a room", "Join a room"], command=self.on_mode, height=38, font=(FONT, 13, "bold"),
            selected_color=ACC, selected_hover_color=ACC_H, unselected_color=CARD2, unselected_hover_color=LINE,
            fg_color=CARD2, text_color=TXT)
        self.mode_btn.pack(fill="x", pady=(18, 4))
        self.mode_btn.set("Host a room")

        # host section
        self.f_host = ctk.CTkFrame(inner, fg_color="transparent")
        self.cap(self.f_host, "Room name")
        rr = ctk.CTkFrame(self.f_host, fg_color="transparent")
        rr.pack(fill="x")
        self.h_room = TextLine(rr, "Room name")
        self.h_room.pack(side="left", fill="x", expand=True)
        self.btn(rr, "🎲", self.roll, CARD2, LINE, h=40, width=46).pack(side="left", padx=(8, 0))
        self.cap(self.f_host, "Room password")
        self.h_pwd = self.entry(self.f_host, "Password")
        self.h_pwd.pack(fill="x")
        self.b_create = self.btn(self.f_host, "Create room", self.create_room, h=46)
        self.b_create.pack(fill="x", pady=(18, 0))
        if cfg.get("room") and cfg.get("pwd"):
            self.h_room.set(cfg["room"])
            self.h_pwd.insert(0, cfg["pwd"])
        else:
            self.roll()

        # guest section
        self.f_guest = ctk.CTkFrame(inner, fg_color="transparent")
        self.cap(self.f_guest, "Invite link from your friend")
        gr = ctk.CTkFrame(self.f_guest, fg_color="transparent")
        gr.pack(fill="x")
        self.g_link = self.entry(gr, "p2plan://join/...")
        self.g_link.pack(side="left", fill="x", expand=True)
        self.btn(gr, "Paste", self.paste_link, CARD2, LINE, h=40, width=70).pack(side="left", padx=(8, 0))
        self.b_join = self.btn(self.f_guest, "Join room", self.join_room, h=46)
        self.b_join.pack(fill="x", pady=(18, 0))

        self.lbl_err = ctk.CTkLabel(inner, text="", text_color=RED, font=(FONT, 12), wraplength=420, justify="left")
        self.lbl_err.pack(fill="x", pady=(10, 0))
        self.on_mode("Host a room")

    def build_room(self):
        self.pg_room = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        left = ctk.CTkFrame(self.pg_room, fg_color="transparent", width=350)
        left.pack(side="left", fill="y", padx=(16, 8), pady=16)
        left.pack_propagate(False)

        hc = ctk.CTkFrame(left, fg_color=CARD, corner_radius=14, border_width=1, border_color=LINE)
        hc.pack(fill="x")
        top = ctk.CTkFrame(hc, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=(14, 0))
        self.lbl_role = ctk.CTkLabel(top, text="HOST", font=(FONT, 10, "bold"), text_color="#0b1f12",
                                     fg_color=ACC, corner_radius=6, width=52, height=20)
        self.lbl_role.pack(side="left")
        self.lbl_status = ctk.CTkLabel(top, text="● Connecting", font=(FONT, 12, "bold"), text_color=YELLOW)
        self.lbl_status.pack(side="right")
        self.lbl_room = ctk.CTkLabel(hc, text="", font=(FONT, 21, "bold"), anchor="w", wraplength=310)
        self.lbl_room.pack(fill="x", padx=16, pady=(8, 0))
        self.lbl_you = ctk.CTkLabel(hc, text="", font=(FONT, 12), text_color=MUTED, anchor="w", justify="left")
        self.lbl_you.pack(fill="x", padx=16, pady=(2, 0))
        self.lbl_stats = ctk.CTkLabel(hc, text="", font=("Consolas", 11), text_color=MUTED, anchor="w")
        self.lbl_stats.pack(fill="x", padx=16, pady=(0, 12))

        pc = ctk.CTkFrame(left, fg_color=CARD, corner_radius=14, border_width=1, border_color=LINE)
        pc.pack(fill="both", expand=True, pady=10)
        ph = ctk.CTkFrame(pc, fg_color="transparent")
        ph.pack(fill="x", padx=16, pady=(12, 0))
        ctk.CTkLabel(ph, text="Players", font=(FONT, 14, "bold")).pack(side="left")
        self.lbl_count = ctk.CTkLabel(ph, text="0 online", font=(FONT, 12), text_color=MUTED)
        self.lbl_count.pack(side="right")
        self.plist = ctk.CTkScrollableFrame(pc, fg_color="transparent")
        self.plist.pack(fill="both", expand=True, padx=6, pady=(6, 8))
        self.empty = ctk.CTkLabel(self.plist, text="", font=(FONT, 13), text_color=MUTED, justify="center")

        act = ctk.CTkFrame(left, fg_color="transparent")
        act.pack(fill="x")
        self.row_host = ctk.CTkFrame(act, fg_color="transparent")
        self.row_host.pack(fill="x", pady=(0, 6))
        self.b_inv = self.btn(self.row_host, "Copy invite", self.copy_invite, CARD2, LINE, h=36)
        self.b_inv.pack(side="left", expand=True, fill="x", padx=(0, 4))
        self.btn(self.row_host, "QR", self.show_qr, CARD2, LINE, h=36, width=56).pack(side="left")
        self.row_common = ctk.CTkFrame(act, fg_color="transparent")
        self.row_common.pack(fill="x", pady=(0, 6))
        self.b_ip = self.btn(self.row_common, "Copy my IP", self.copy_ip, CARD2, LINE, h=36)
        self.b_ip.pack(side="left", expand=True, fill="x", padx=(0, 4))
        self.btn(self.row_common, "Logs", self.show_logs, CARD2, LINE, h=36, width=70).pack(side="left")
        self.btn(act, "Leave room", self.leave, "#c0392b", "#a93226", h=40).pack(fill="x")

        right = ctk.CTkFrame(self.pg_room, fg_color=CARD, corner_radius=14, border_width=1, border_color=LINE)
        right.pack(side="left", fill="both", expand=True, padx=(8, 16), pady=16)
        ctk.CTkLabel(right, text="Chat", font=(FONT, 14, "bold"), anchor="w").pack(fill="x", padx=18, pady=(14, 6))
        self.chatbox = ctk.CTkTextbox(right, font=(FONT, 13), wrap="word", fg_color=BG, text_color=TXT,
                                      corner_radius=10, border_width=1, border_color=LINE)
        self.chatbox.pack(fill="both", expand=True, padx=14)
        for tag, kw in (("me", {"foreground": ACC}), ("them", {"foreground": "#5dade2"}),
                        ("sys", {"foreground": GRAY}), ("body", {"foreground": TXT}),
                        ("rtl", {"justify": "right"}), ("ltr", {"justify": "left"})):
            self.chatbox.tag_config(tag, **kw)
        self.chatbox.configure(state="disabled")
        crow = ctk.CTkFrame(right, fg_color="transparent")
        crow.pack(fill="x", padx=14, pady=12)
        self.chat_in = TextLine(crow, "Type a message...", on_enter=self.send_chat)
        self.chat_in.pack(side="left", fill="x", expand=True)
        self.btn(crow, "Send", self.send_chat, h=40, width=80).pack(side="left", padx=(8, 0))

    def build_logwin(self):
        w = self.logwin = ctk.CTkToplevel(self)
        w.title("P2P LAN - Logs")
        w.geometry("660x430")
        w.configure(fg_color=BG)
        w.withdraw()
        w.protocol("WM_DELETE_WINDOW", w.withdraw)
        self.logbox = ctk.CTkTextbox(w, font=("Consolas", 11), wrap="word", fg_color=CARD, text_color=TXT)
        self.logbox.pack(fill="both", expand=True, padx=12, pady=(12, 6))
        self.logbox.configure(state="disabled")
        br = ctk.CTkFrame(w, fg_color="transparent")
        br.pack(fill="x", padx=12, pady=(0, 12))
        for t, f in (("Copy log", self.copy_log), ("Save log", self.save_log),
                     ("Diagnostics", self.run_diag), ("Diag ZIP", self.export_zip)):
            self.btn(br, t, f, CARD2, LINE, h=32).pack(side="left", expand=True, fill="x", padx=3)

    def show_logs(self):
        self.logwin.deiconify()
        self.logwin.lift()
        self.logwin.focus()

    def show_page(self, name):
        self.pg_start.pack_forget()
        self.pg_room.pack_forget()
        if name == "room":
            host = self.role == "host"
            self.lbl_role.configure(text="HOST" if host else "GUEST", fg_color=ACC if host else BLUE,
                                    text_color="#0b1f12" if host else "white")
            self.lbl_room.configure(text=self.room_name)
            if host:
                self.row_host.pack(fill="x", pady=(0, 6), before=self.row_common)
            else:
                self.row_host.pack_forget()
            self.pg_room.pack(fill="both", expand=True)
        else:
            self.pg_start.pack(fill="both", expand=True)
        self.page = name

    def on_mode(self, value):
        self.f_host.pack_forget()
        self.f_guest.pack_forget()
        (self.f_host if value == "Host a room" else self.f_guest).pack(fill="x", before=self.lbl_err)
        self.err = ""

    # ------------------------------------------------------------ actions
    def roll(self):
        self.h_room.set("room-" + secrets.token_hex(3))
        self.h_pwd.delete(0, "end")
        self.h_pwd.insert(0, secrets.token_urlsafe(8))

    def paste_link(self):
        try:
            txt = self.clipboard_get().strip()
        except Exception:
            txt = ""
        self.g_link.delete(0, "end")
        self.g_link.insert(0, txt)

    def create_room(self):
        name, room, pwd = self.nick.value(), self.h_room.value(), self.h_pwd.get().strip()
        if not name:
            self.err = "Enter your nickname first."
            return
        if not (room and pwd):
            self.err = "Room name and password are required."
            return
        self.start_connect("host", name, room, pwd)

    def join_room(self):
        name = self.nick.value()
        if not name:
            self.err = "Enter your nickname first."
            return
        if not self.g_link.get().strip():
            self.paste_link()
        r = parse_invite(self.g_link.get())
        if not r:
            self.err = "This is not a valid invite link. Ask your friend to send it again."
            return
        self.start_connect("guest", name, r[0], r[1])

    def start_connect(self, role, name, room, pwd):
        if self.busy or self.node:
            return
        self.err = ""
        self.last_args = (role, name, room, pwd)
        cfg = {}
        try:
            cfg = json.load(open(CFG_FILE))
        except Exception:
            pass
        cfg["name"] = name
        if role == "host":
            cfg["room"], cfg["pwd"] = room, pwd
        json.dump(cfg, open(CFG_FILE, "w"), indent=1)
        custom = []
        for b in cfg.get("brokers", []):  # optional extra brokers: "brokers": ["host:1883"]
            try:
                h, pt = str(b).rsplit(":", 1)
                custom.append((h, int(pt)))
            except Exception:
                pass
        node = Node(name, room, pwd, self.q.put, custom + BROKERS)
        node.chat_cb = lambda nm, tx, ts: self.cq.put((nm, tx, ts))
        self.role, self.room_name, self.my_name = role, room, name
        self.invite_text = make_invite(room, pwd)
        self.chat_clear()
        self.node, self.busy = node, True

        def go():
            try:
                node.start()
            except WintunMissing as ex:
                self.q.put(f"ERROR: {ex}")
                self.err = "wintun.dll is missing - choose the file in the window that opens."
                self.need_wintun = True
                self.node = None
                self.cleanup(node)
            except Exception as ex:
                self.q.put(f"ERROR: {ex}\n{traceback.format_exc()}")
                self.err = f"Could not start: {str(ex)[:160]}  (open Logs for details)"
                self.node = None
                self.cleanup(node)
            self.busy = False
        threading.Thread(target=go, daemon=True).start()

    def leave(self):
        if self.busy or not self.node:
            return
        node, self.node, self.busy = self.node, None, True

        def stop():
            node.stop()
            self.busy = False
            self.q.put("Left the room")
        threading.Thread(target=stop, daemon=True).start()

    def cleanup(self, node):  # release sockets of a node whose start() failed
        try:
            node.stop()
        except Exception:
            pass

    def ask_wintun(self):
        from tkinter import filedialog
        path = filedialog.askopenfilename(
            title="Select wintun.dll or the wintun zip (wintun-0.14.1.zip)",
            filetypes=[("Wintun", "wintun.dll *.zip"), ("All files", "*.*")])
        if not path:
            self.err = "wintun.dll is required. Press the button again after you have it."
            return

        def work():
            try:
                install_wintun_from(path, self.q.put)
                self.err = ""
                self.auto_connect = True
            except Exception as ex:
                self.q.put(f"ERROR: {ex}")
                self.err = str(ex)[:200]
        threading.Thread(target=work, daemon=True).start()

    def copy_invite(self):
        self.clipboard_clear()
        self.clipboard_append(self.invite_text)
        self.flash(self.b_inv, "Copied ✓")

    def copy_ip(self):
        if self.node:
            self.clipboard_clear()
            self.clipboard_append(self.node.ip)
            self.flash(self.b_ip, "Copied ✓")

    def show_qr(self):
        try:
            import qrcode
        except ImportError:
            self.q.put("QR needs:  pip install qrcode[pil]")
            self.show_logs()
            return
        qr = qrcode.QRCode(box_size=8, border=2)
        qr.add_data(self.invite_text)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white").get_image().convert("RGB")
        top = ctk.CTkToplevel(self)
        top.title("Invite QR")
        top.configure(fg_color=CARD)
        photo = ctk.CTkImage(light_image=img, dark_image=img, size=img.size)
        lbl = ctk.CTkLabel(top, image=photo, text="")
        lbl.image = photo  # keep a reference so it is not garbage collected
        lbl.pack(padx=24, pady=(24, 8))
        ctk.CTkLabel(top, text="Scan with your phone to copy the invite text,\nthen send it to your friend.",
                     text_color=MUTED).pack()
        self.btn(top, "Copy invite", self.copy_invite, h=36).pack(pady=14)

    # ------------------------------------------------------------ chat
    def chat_clear(self):
        self.chatbox.configure(state="normal")
        self.chatbox.delete("1.0", "end")
        self.chatbox.configure(state="disabled")

    def chat_add(self, who, text, tag, ts=None):
        stamp = time.strftime("%H:%M", time.localtime(ts or time.time()))
        rtl = has_rtl(text)
        j = "rtl" if rtl else "ltr"
        self.chatbox.configure(state="normal")
        self.chatbox.insert("end", f"{who}  {stamp}\n", (tag, j))
        # RLM marks keep punctuation on the correct side of Persian text (display only)
        self.chatbox.insert("end", (f"\u200f{text}\u200f" if rtl else text) + "\n\n", ("body", j))
        self.chatbox.see("end")
        self.chatbox.configure(state="disabled")

    def send_chat(self):
        txt = self.chat_in.value()
        if not txt:
            return
        n = self.node
        if not (n and n.running):
            self.chat_add("system", "Not connected", "sys")
            return
        self.chat_in.set("")
        if n.send_chat(txt):
            self.chat_add("You", txt, "me")
        else:
            self.chat_add("system", "No signaling broker reachable - message not sent", "sys")

    # ------------------------------------------------------------ logs
    def copy_log(self):
        self.clipboard_clear()
        self.clipboard_append(self.logbox.get("1.0", "end"))
        self.q.put("Log copied to clipboard")

    def save_log(self):
        p = os.path.join(APP_DIR, "p2plan_log.txt")
        open(p, "w", encoding="utf-8").write(self.logbox.get("1.0", "end"))
        self.q.put(f"Log saved: {p}")

    def run_diag(self):
        self.q.put(self.node.diag() if self.node else "Not connected")

    def export_zip(self):
        log_text = self.logbox.get("1.0", "end")
        diag = self.node.diag() if self.node else "Not connected"
        self.q.put("Collecting diagnostics (a few seconds)...")

        def work():
            try:
                path = os.path.join(APP_DIR, f"p2plan_diag_{time.strftime('%Y%m%d_%H%M%S')}.zip")
                cmds = {"ipconfig.txt": "ipconfig /all", "getmac.txt": "getmac",
                        "firewall.txt": "netsh advfirewall show allprofiles",
                        "interfaces.txt": "netsh interface show interface", "routes.txt": "route print"}
                with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                    z.writestr("session_log.txt", log_text)
                    z.writestr("diag.txt", diag)
                    try:
                        z.write(os.path.join(APP_DIR, "p2plan.log"), "p2plan.log")
                    except Exception:
                        pass
                    try:  # settings without the password
                        cfg = json.load(open(CFG_FILE))
                        cfg.pop("pwd", None)
                        z.writestr("p2plan.json", json.dumps(cfg, indent=2))
                    except Exception:
                        pass
                    for fname, cmd in cmds.items():
                        try:
                            z.writestr(fname, oem_decode(sh(cmd).stdout))
                        except Exception as ex:
                            z.writestr(fname, f"failed: {ex}")
                self.q.put(f"Diagnostics ZIP saved: {path}\nSend this file for support (the password is NOT included).")
                subprocess.Popen(f'explorer /select,"{path}"')
            except Exception:
                self.q.put(f"ZIP export failed:\n{traceback.format_exc()}")
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ periodic UI update
    def refresh(self):
        if self.need_wintun and not self.busy:
            self.need_wintun = False
            self.ask_wintun()
        if self.auto_connect and not self.busy and not self.node and self.last_args:
            self.auto_connect = False
            self.start_connect(*self.last_args)
        self.logbox.configure(state="normal")
        while not self.q.empty():
            line = time.strftime("%H:%M:%S ") + self.q.get() + "\n"
            self.logbox.insert("end", line)
            try:
                open(os.path.join(APP_DIR, "p2plan.log"), "a", encoding="utf-8").write(line)
            except Exception:
                pass
            self.logbox.see("end")
        self.logbox.configure(state="disabled")
        while not self.cq.empty():
            nm, tx, ts = self.cq.get()
            self.chat_add(nm, tx, "them", ts)
            if winsound:
                try:
                    winsound.MessageBeep(-1)
                except Exception:
                    pass
        n = self.node
        want = "room" if (n and n.running and not self.busy) else "start"
        if want != self.page:
            self.show_page(want)
        if want == "room":
            self.update_room(n)
        else:
            self.update_start()
        self.after(1000, self.refresh)

    def update_start(self):
        self.lbl_err.configure(text=self.err)
        for b, t in ((self.b_create, "Create room"), (self.b_join, "Join room")):
            if self.busy:
                b.configure(text="Please wait...", state="disabled")
            else:
                b.configure(text=t, state="normal")
        if self.rows:
            for pid in list(self.rows):
                self.rows.pop(pid)[0].destroy()
        self.stat = (time.time(), 0, 0)

    def update_room(self, n):
        self.lbl_you.configure(text=f"{self.my_name}   ·   {n.ip}")
        cur = {}
        for pid, p in list(n.peers.items()):
            if "ip" in p:
                m = n.mode(p)
                rtt = p.get("rtt") if m == "direct" else p.get("est") if m == "via-peer" else None
                cur[pid] = (p.get("name", "?"), p["ip"], m, rtt)
        online = sum(1 for v in cur.values() if v[2] != "connecting")
        if online:
            self.lbl_status.configure(text="● Online", text_color=GREEN)
        else:
            self.lbl_status.configure(text="● Waiting", text_color=YELLOW)
        self.lbl_count.configure(text=f"{online} online")
        now = time.time()
        t0, tx0, rx0 = self.stat
        if now - t0 >= 1:
            self.lbl_stats.configure(text=("IPv6 ✓  " if n.ip6 else "") +
                                          f"↑ {(n.tx - tx0) / (now - t0) / 1024:.1f} KB/s   "
                                          f"↓ {(n.rx - rx0) / (now - t0) / 1024:.1f} KB/s")
            self.stat = (now, n.tx, n.rx)
        for pid in list(self.rows):
            if pid not in cur:
                self.rows.pop(pid)[0].destroy()
        for pid, (nm, ip, m, rtt) in cur.items():
            if pid not in self.rows:
                r = ctk.CTkFrame(self.plist, fg_color=CARD2, corner_radius=10)
                r.pack(fill="x", pady=3, padx=4)
                r.grid_columnconfigure(1, weight=1)
                dot = ctk.CTkLabel(r, text="●", font=(FONT, 24))
                dot.grid(row=0, column=0, rowspan=2, padx=(14, 8), pady=8)
                name = ctk.CTkLabel(r, text="", font=(FONT, 14, "bold"), anchor="w")
                name.grid(row=0, column=1, sticky="w", pady=(8, 0))
                info = ctk.CTkLabel(r, text="", font=(FONT, 11), text_color=MUTED, anchor="w")
                info.grid(row=1, column=1, sticky="w", pady=(0, 8))
                ping = ctk.CTkLabel(r, text="", font=(FONT, 15, "bold"))
                ping.grid(row=0, column=2, rowspan=2, padx=14)
                self.rows[pid] = (r, dot, name, info, ping)
            r, dot, name, info, ping = self.rows[pid]
            color, text = ping_style(m, rtt)
            dot.configure(text_color=color)
            ping.configure(text=text, text_color=color)
            name.configure(text=nm)
            info.configure(text=f"{ip}  ·  {MODE_TEXT[m]}")
        if cur:
            self.empty.pack_forget()
        else:
            self.empty.configure(text="Waiting for your friends...\nSend them the invite link." if self.role == "host"
                                 else "Looking for the host...")
            self.empty.pack(pady=50)

    def on_close(self):
        if self.node:
            self.node.stop()
        self.destroy()


if __name__ == "__main__":
    if os.name != "nt":
        sys.exit("This version supports Windows only.")
    if not is_admin():
        args = sys.argv[1:] if getattr(sys, "frozen", False) else sys.argv
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                            " ".join(f'"{a}"' for a in args), None, 1)
        sys.exit()
    if already_running():
        ctypes.windll.user32.MessageBoxW(0, "P2P LAN is already running.", "P2P LAN", 0x40)
        sys.exit()
    register_protocol()
    inv = next((a for a in sys.argv[1:] if a.startswith("p2plan://")), None)
    App(inv).mainloop()
