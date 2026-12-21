# -*- coding: utf-8 -*-
"""
VLan signaling + NAT helpers.

Connection engine in the style of P2P LAN (P2PLAN):
  * public MQTT brokers (TCP 1883, several in parallel, auto reconnect) carry
    encrypted presence messages (room invitation + endpoint candidates) and
    work as a last-resort relay when UDP hole punching is blocked on both
    sides (CGNAT / symmetric NAT);
  * UPnP -> NAT-PMP -> PCP tries to open the UDP port on the router;
  * several STUN servers are asked to detect symmetric NAT and predict ports.

Everything sent over MQTT is encrypted with AES-GCM:
  * presence messages use a key derived from the 5-letter room code
    (the code is the room secret);
  * relayed tunnel packets are the normal VLan packets, already sealed with
    the random room key from the invitation.
"""

import hashlib
import os
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import deque

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BROKERS = (
    ("broker.emqx.io", 1883),
    ("broker.hivemq.com", 1883),
    ("broker-cn.emqx.io", 1883),
    ("broker.mqttdashboard.com", 1883),
    ("test.mosquitto.org", 1883),
    ("mqtt.eclipseprojects.io", 1883),
)

STUN_SERVERS = (
    ("stun.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
    ("stun.nextcloud.com", 3478),
    ("stun.sipgate.net", 3478),
)

TOPIC_PREFIX = "vlan/v2/"
PRESENCE_EVERY = 4.0
RELAY_MIN_DELAY = 2000  # ms, used only for logging


def _quiet(*_a, **_k):
    pass


def _sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, timeout=20)
    except Exception:
        return None


def _oem_decode(b):
    try:
        import ctypes
        return b.decode(f"cp{ctypes.windll.kernel32.GetOEMCP()}", errors="replace")
    except Exception:
        return b.decode("utf-8", errors="replace")


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return None


# ------------------------------------------------------------------ router port mapping
def default_gateway():
    r = _sh("route print -4 0.0.0.0")
    if r is None:
        return None
    try:
        best = None
        for line in _oem_decode(r.stdout).splitlines():
            f = line.split()
            if len(f) >= 5 and f[0] == "0.0.0.0" and f[1] == "0.0.0.0" and f[2][:1].isdigit():
                m = int(f[4])
                if best is None or m < best[0]:
                    best = (m, f[2])
        return best[1] if best else None
    except Exception:
        return None


def natpmp_map(gw, port, lifetime=7200, gport=5351):
    """NAT-PMP (RFC 6886): ask the router to forward UDP <port>.

    lifetime=0 removes the mapping.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    try:
        s.sendto(struct.pack("!BB", 0, 0), (gw, gport))
        reply = s.recv(64)
        if len(reply) < 12:
            raise OSError("short NAT-PMP external-address response")
        version, opcode, res, _ep, ext = struct.unpack("!BBHI4s", reply[:12])
        if version != 0 or opcode != 128 or res != 0:
            raise OSError("NAT-PMP external-address response invalid")
        s.sendto(struct.pack("!BBHHHI", 0, 1, 0, port, port if lifetime else 0, lifetime),
                 (gw, gport))
        reply = s.recv(64)
        if len(reply) < 16:
            raise OSError("short NAT-PMP UDP mapping response")
        version, opcode, res, _ep, internal, eport, _life = struct.unpack("!BBHIHHI", reply[:16])
        if version != 0 or opcode != 129 or internal != port or res != 0 or (lifetime and not eport):
            raise OSError("NAT-PMP mapping response invalid")
        return socket.inet_ntoa(ext), eport
    finally:
        s.close()


def pcp_map(gw, port, lifetime=7200, gport=5351):
    """PCP (RFC 6887) MAP request. Returns (external_ip or None, external_port).

    lifetime=0 removes the mapping.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    try:
        nonce = os.urandom(12)
        v4 = b"\x00" * 10 + b"\xff\xff"
        req = struct.pack("!BBHI", 2, 1, 0, lifetime) + v4 + socket.inet_aton(_local_ip() or "0.0.0.0")
        req += nonce + struct.pack("!B3xHH", 17, port, port) + b"\x00" * 16
        s.sendto(req, (gw, gport))
        d = s.recv(1100)
        if (len(d) < 60 or d[0] != 2 or d[1] != 0x81 or d[3] != 0 or
                d[24:36] != nonce or d[36] != 17 or struct.unpack("!H", d[40:42])[0] != port):
            raise OSError("PCP MAP response invalid")
        eport = struct.unpack("!H", d[42:44])[0]
        if lifetime and not eport:
            raise OSError("PCP returned an invalid external port")
        ext = d[44:60]
        return (socket.inet_ntoa(ext[12:16]) if ext[:12] == v4 else None), eport
    finally:
        s.close()


def _http(url, data=None, headers=None, timeout=3.0):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def _upnp_igd_locations(wait=2.0):
    out = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.4)
        msg = ("M-SEARCH * HTTP/1.1\r\n"
               "HOST: 239.255.255.250:1900\r\n"
               'MAN: "ssdp:discover"\r\n'
               "MX: 2\r\n"
               "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
        try:
            s.sendto(msg.encode(), ("239.255.255.250", 1900))
        except OSError:
            return out
        end = time.time() + wait
        while time.time() < end:
            try:
                data, _addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            text = data.decode("utf-8", "replace")
            m = re.search(r"(?im)^location:\s*(\S+)", text)
            if m and m.group(1) not in out:
                out.append(m.group(1).strip())
        s.close()
    except Exception:
        pass
    return out


def _soap_call(ctrl, stype, action, body_xml, timeout=3.0):
    env = ('<?xml version="1.0"?>'
           '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
           's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
           f'<u:{action} xmlns:u="{stype}">{body_xml}</u:{action}>'
           '</s:Body></s:Envelope>')
    headers = {"Content-Type": 'text/xml; charset="utf-8"',
               "SOAPAction": f'"{stype}#{action}"'}
    return _http(ctrl, data=env.encode("utf-8"), headers=headers, timeout=timeout)


def _upnp_map_at(loc, port, lifetime=3600, desc="VLan"):
    """Add a UDP mapping on the gateway at <loc>. Returns (ext_ip, eport, ctrl, stype)."""
    base = loc
    try:
        xml = _http(loc, timeout=2.5)
        m = re.search(r"(?is)<URLBase>\s*([^<]+?)\s*</URLBase>", xml)
        if m:
            base = urllib.parse.urljoin(loc, m.group(1).strip())
        root = ET.fromstring(xml)
        ctrl, stype = None, None
        for el in root.iter():
            if not el.tag.endswith("service"):
                continue
            st, cu = None, None
            for ch in el:
                if ch.tag.endswith("serviceType"):
                    st = (ch.text or "").strip()
                elif ch.tag.endswith("controlURL"):
                    cu = (ch.text or "").strip()
            if st and cu and ("WANIPConnection" in st or "WANPPPConnection" in st):
                ctrl, stype = urllib.parse.urljoin(base, cu), st
                break
        if not ctrl:
            raise OSError("no WAN connection service")
        lanip = _local_ip()
        if not lanip:
            raise OSError("no local IP")
        body = ("<NewRemoteHost></NewRemoteHost>"
                f"<NewExternalPort>{port}</NewExternalPort>"
                "<NewProtocol>UDP</NewProtocol>"
                f"<NewInternalPort>{port}</NewInternalPort>"
                f"<NewInternalClient>{lanip}</NewInternalClient>"
                "<NewEnabled>1</NewEnabled>"
                f"<NewPortMappingDescription>{desc}</NewPortMappingDescription>"
                f"<NewLeaseDuration>{lifetime}</NewLeaseDuration>")
        _soap_call(ctrl, stype, "AddPortMapping", body)
        ext = None
        try:
            res = _soap_call(ctrl, stype, "GetExternalIPAddress",
                             "<NewRemoteHost></NewRemoteHost>")
            mm = re.search(r"<NewExternalIPAddress>\s*([^<]+?)\s*</NewExternalIPAddress>", res)
            if mm:
                ext = mm.group(1).strip()
        except Exception:
            pass
        ext = ext or None
        if ext in ("0.0.0.0", ""):
            ext = None
        return ext, port, ctrl, stype
    except Exception as ex:
        raise OSError(str(ex))


def upnp_map(port, lifetime=3600, desc="VLan"):
    """Add a UDP mapping on the first UPnP gateway that answers.

    Returns (external_ip or None, external_port, ctrl_url, service_type).
    """
    locs = _upnp_igd_locations()
    last = None
    for loc in locs:
        try:
            return _upnp_map_at(loc, port, lifetime, desc)
        except Exception as ex:
            last = ex
    raise OSError(f"no UPnP gateway ({last})" if last else "no UPnP gateway found")


def _upnp_delete(ctrl, stype, port):
    """Remove the UDP mapping from the router (DeletePortMapping)."""
    body = ("<NewRemoteHost></NewRemoteHost>"
            f"<NewExternalPort>{port}</NewExternalPort>"
            "<NewProtocol>UDP</NewProtocol>")
    try:
        _soap_call(ctrl, stype, "DeletePortMapping", body, timeout=2.5)
    except urllib.error.HTTPError as ex:
        try:
            text = ex.read().decode("utf-8", "replace")
        except Exception:
            text = ""
        # 714 = NoSuchEntryInArray: the rule is already gone
        if "714" not in text:
            raise OSError(f"router answered HTTP {ex.code}")


class PortMapping:
    """An open router port mapping (UPnP, NAT-PMP or PCP)."""

    def __init__(self, kind, port, ip, eport, refresh, close):
        self.kind = kind
        self.port = port
        self.ip = ip
        self.eport = eport
        self._refresh = refresh
        self._close = close
        self._closed = False

    def refresh(self):
        return self._refresh()

    def close(self, log=_quiet):
        """Remove the mapping from the router. Logs the result."""
        if self._closed:
            return False
        self._closed = True
        try:
            self._close()
        except Exception as ex:
            log(f"{self.kind}: could not remove UDP port mapping {self.port} ({ex})")
            return False
        log(f"{self.kind}: UDP port mapping {self.port} removed from the router")
        return True


def map_udp_port(port, log=_quiet, desc="VLan"):
    """Try UPnP -> NAT-PMP -> PCP, in that order.

    Returns a PortMapping or None. Every failed method is logged with its reason.
    """
    try:
        ext, eport, ctrl, stype = upnp_map(port, desc=desc)
    except Exception as ex:
        log(f"UPnP: could not open UDP port {port}: {ex}")
    else:
        ip = ext or _local_ip()
        log(f"UPnP: UDP port {port} opened automatically ({ip}:{eport})")

        def upnp_refresh():
            nonlocal ctrl, stype
            ext2, eport2, ctrl, stype = upnp_map(port, desc=desc)
            return ext2, eport2

        return PortMapping("UPnP", port, ip, eport, upnp_refresh,
                            lambda: _upnp_delete(ctrl, stype, port))
    gw = default_gateway()
    if not gw:
        log("NAT-PMP / PCP: skipped, default gateway not found")
    else:
        for name, fn in (("NAT-PMP", natpmp_map), ("PCP", pcp_map)):
            try:
                ip, eport = fn(gw, port)
            except Exception as ex:
                log(f"{name}: could not open UDP port {port} on {gw}: {ex}")
                continue
            ip = ip or _local_ip()
            log(f"{name}: UDP port {port} opened automatically ({ip}:{eport})")

            def unmapper(fn=fn, gw=gw):
                fn(gw, port, lifetime=0)

            return PortMapping(name, port, ip, eport,
                                lambda fn=fn, gw=gw: fn(gw, port), unmapper)
    log("No UPnP / NAT-PMP / PCP - relying on STUN hole punching")
    return None


PORTMAP_REFRESH_EVERY = 1500  # seconds between mapping renewals


def run_port_mapping(port, log=_quiet, running=None, on_mapped=None, desc="VLan"):
    """Open the UDP port on the router, renew the rule while running(), then remove it."""
    running = running or (lambda: True)
    mapping = None
    try:
        mapping = map_udp_port(port, log, desc=desc)
        if mapping is not None and running() and on_mapped is not None:
            on_mapped(mapping)
        while mapping is not None and running():
            for _ in range(PORTMAP_REFRESH_EVERY):
                if not running():
                    break
                time.sleep(1)
            if not running():
                break
            try:
                mapping.refresh()
            except Exception as ex:
                log(f"{mapping.kind}: UDP port {port} refresh failed: {ex}")
    except Exception as ex:
        log(f"Port mapping error: {ex}")
    finally:
        if mapping is not None:
            mapping.close(log)


# ------------------------------------------------------------------ signaling
class SigLink:
    """Encrypted presence + relay channel over public MQTT brokers.

    role "host"   : publishes the room invitation and endpoint candidates,
                    listens for client presence and receives relay packets.
    role "client" : waits for host presence (gets the invite), publishes its
                    own candidates and sends relay packets to the host.
    """

    def __init__(self, code, role, cid=None, brokers=None, log=None,
                 on_presence=None, on_packet=None):
        self.code = "".join(ch for ch in (code or "").upper() if ch.isalpha())
        self.role = role
        self.cid = (cid or os.urandom(4)).hex()
        digest = hashlib.sha256(("vlan42-sig:" + self.code).encode()).hexdigest()[:24]
        self.topic = TOPIC_PREFIX + digest
        self.inbox = self.topic + ("/r" if role == "host" else "/r/" + self.cid)
        self._key = hashlib.sha256(("vlan42-sig-key:" + self.code).encode()).digest()
        self.brokers = tuple(brokers or BROKERS)
        self.log = log or _quiet
        self.on_presence = on_presence
        self.on_packet = on_packet
        self.presence = None
        self.running = False
        self.clients = []
        self._lock = threading.Lock()
        self._seen = set()
        self._seen_q = deque()
        self._connected_logged = False
        self._paho = None
        self._palo_tried = False

    # ---- lifecycle
    def start(self):
        if self.running:
            return
        self.running = True
        for host, port in self.brokers:
            threading.Thread(target=self._broker_loop, args=(host, port), daemon=True,
                             name="sig-" + host).start()

    def stop(self):
        self.running = False
        self.presence = None
        with self._lock:
            clients = list(self.clients)
            self.clients.clear()
        for c in clients:
            try:
                c.loop_stop()
                c.disconnect()
            except Exception:
                pass

    def _import_mqtt(self):
        if self._paho is None:
            import paho.mqtt.client as mqtt
            self._paho = mqtt
        return self._paho

    def _make_client(self, host):
        mqtt = self._import_mqtt()
        try:
            c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
        except AttributeError:
            c = mqtt.Client()
        c.reconnect_delay_set(min_delay=1, max_delay=25)
        c.on_connect = lambda cl, u, f, rc, p=None: self._on_connect(cl, host)
        c.on_disconnect = lambda cl, u, *a: None
        c.on_message = self._on_message
        return c

    def _broker_loop(self, host, port):
        first = True
        while self.running:
            c = None
            try:
                self._import_mqtt()
                socket.create_connection((host, port), timeout=4).close()
                c = self._make_client(host)
                c.connect(host, port, 30)
                c.loop_start()
                with self._lock:
                    self.clients.append(c)
                return  # paho auto-reconnects after this
            except Exception as ex:
                if first:
                    first = False
                    self.log(f"Signaling broker {host} unreachable ({ex}) - retrying in background")
                try:
                    if c is not None:
                        c.loop_stop()
                except Exception:
                    pass
                for _ in range(5):
                    if not self.running:
                        return
                    time.sleep(1)

    def _on_connect(self, cl, host):
        try:
            cl.subscribe([(self.topic, 0), (self.inbox, 0)])
        except Exception:
            pass
        if not self._connected_logged:
            self._connected_logged = True
            self.log(f"Signaling connected: {host}")
        if self.presence is not None:
            try:
                self.publish_presence()
            except Exception:
                pass

    # ---- send
    def _send(self, topic, payload, qos=0):
        sent = 0
        with self._lock:
            clients = list(self.clients)
        for c in clients:
            try:
                if c.is_connected():
                    c.publish(topic, payload, qos=qos)
                    sent += 1
            except Exception:
                pass
        return sent

    def connected(self):
        with self._lock:
            return any(c.is_connected() for c in self.clients)

    def publish_presence(self):
        if not self.running or self.presence is None:
            return 0
        try:
            blob = self._enc(self.presence, b"pres")
        except Exception:
            return 0
        return self._send(self.topic, blob)

    def send_relay(self, cid, data):
        """Host -> one client through the broker."""
        if not cid or not data:
            return False
        return self._send(self.topic + "/r/" + cid, bytes(data)) > 0

    def send_relay_to_host(self, data):
        """Client -> host through the broker."""
        if not data:
            return False
        try:
            cid = bytes.fromhex(self.cid)
        except ValueError:
            return False
        return self._send(self.topic + "/r", cid + bytes(data)) > 0

    # ---- crypto
    def _enc(self, obj, aad):
        import json
        n = os.urandom(12)
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return n + AESGCM(self._key).encrypt(n, raw, aad)

    def _dec(self, blob, aad):
        import json
        if len(blob) < 30:
            return None
        try:
            return json.loads(AESGCM(self._key).decrypt(blob[:12], blob[12:], aad))
        except Exception:
            return None

    # ---- receive
    def _dedupe(self, payload):
        h = hashlib.blake2b(payload, digest_size=8).digest()
        if h in self._seen:
            return True
        self._seen.add(h)
        self._seen_q.append(h)
        while len(self._seen_q) > 800:
            self._seen.discard(self._seen_q.popleft())
        return False

    def _on_message(self, _cl, _u, msg):
        try:
            topic = msg.topic
            payload = bytes(msg.payload)
        except Exception:
            return
        if topic == self.topic:
            info = self._dec(payload, b"pres")
            if not isinstance(info, dict):
                return
            if str(info.get("id") or "") == self.cid:
                return
            want = "host" if self.role == "client" else "client"
            if info.get("t") != want:
                return
            cb = self.on_presence
            if cb:
                try:
                    cb(info)
                except Exception:
                    pass
            return
        if topic == self.inbox:
            if self.role == "host":
                if len(payload) <= 4:
                    return
                cid = payload[:4].hex()
                data = payload[4:]
                if self._dedupe(data):
                    return
                if self.on_packet:
                    try:
                        self.on_packet(cid, data)
                    except Exception:
                        pass
            else:
                if len(payload) < 8:
                    return
                if self._dedupe(payload):
                    return
                if self.on_packet:
                    try:
                        self.on_packet(None, payload)
                    except Exception:
                        pass
