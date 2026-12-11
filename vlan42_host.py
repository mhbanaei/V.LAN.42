# -*- coding: utf-8 -*-
"""
V.Lan.42 - host mode: the network runs on a player's own PC.

There is no VPS any more. One player clicks *Host a network on this PC*, the client starts
the same server the team used to run (vlan42_server.py) in a thread of its own, and the
other players dial that PC's address directly. The host's public address is found by asking
a free public STUN server, and the router is asked to forward the two ports with UPnP when
it offers that. Nothing here needs an account with any service.

coded by Hossein & Erfan  -  https://github.com/mhbanaei
"""
import os, socket, struct, threading, time
import urllib.request

import vlan42_server as srv

DEFAULT_PORT = 4242
STUN_SERVERS = [("stun.l.google.com", 19302), ("stun1.l.google.com", 19302)]
# How often a hosting PC asks again for its own two addresses. A modem reconnect can hand
# out a new public IP in seconds, so this is short: one small UDP question, no cost.
CHECK_SECONDS = 45


def local_address():
    """The IPv4 address other players can use when they sit on the same network. A
    disconnected line has no route to ask, so the name of this PC is asked instead."""
    got = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            got = s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        try:
            got = socket.gethostbyname(socket.gethostname())
        except OSError:
            got = ""
    return got if got and not got.startswith("127.") else "127.0.0.1"


# --------------------------------------------------------------------- STUN
def stun_address(server, timeout=2.0):
    """Ask a public STUN server which address and port it sees us on. This is the address
    a player behind the same home router must be given, and it is read from the network,
    never guessed from a webpage."""
    host, port = server
    req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + os.urandom(12)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(req, (host, port))
        data, _ = s.recvfrom(2048)
    except OSError:
        return None
    finally:
        s.close()
    if len(data) < 20 or data[0:2] != b"\x01\x01":   # Binding success response
        return None
    try:
        cookie = data[4:8]
        off = 20
        while off + 4 <= len(data):
            typ, ln = struct.unpack("!HH", data[off:off + 4])
            val = data[off + 4:off + 4 + ln]
            if typ in (0x0020, 0x0001) and len(val) >= 8:   # XOR-MAPPED or MAPPED
                fam = val[1]
                if fam != 0x01:
                    return None
                if typ == 0x0020:
                    p = struct.unpack("!H", val[2:4])[0] ^ (struct.unpack("!H", cookie[:2])[0])
                    ip = bytes(a ^ b for a, b in zip(val[4:8], cookie))
                else:
                    p = struct.unpack("!H", val[2:4])[0]
                    ip = val[4:8]
                return ".".join(str(x) for x in ip), p
            off += 4 + ln + ((4 - ln % 4) % 4)
    except (struct.error, ValueError):
        return None
    return None


def public_address(timeout=2.0):
    """The address of this PC as the internet sees it. None when STUN cannot answer."""
    for server in STUN_SERVERS:
        got = stun_address(server, timeout)
        if got:
            return got
    return None


# --------------------------------------------------------------------- UPnP
# A short, dependency-free UPnP client: SSDP to find the router, then one SOAP request to
# forward TCP and UDP. Routers that do not offer it are not a failure - the host is then
# told to open the two ports himself.
def _soap(control, service, action, body, timeout=3.0):
    env = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"'
           ' s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
           f'<u:{action} xmlns:u="{service}">{body}</u:{action}></s:Body></s:Envelope>')
    req = urllib.request.Request(control, data=env.encode(), method="POST", headers={
        "Content-Type": 'text/xml; charset="utf-8"',
        "SOAPAction": f'"{service}#{action}"',
        "Connection": "close"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except Exception:
        return b""


def upnp_map(port, local_ip, lifetime=0, timeout=2.0):
    """Forward TCP and UDP `port` to this PC. Returns True when the router said yes."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:'
           "InternetGatewayDevice:1\r\n\r\n")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    socks = []
    try:
        sock.sendto(msg.encode(), ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _ = sock.recvfrom(4096)
            except socket.timeout:
                break
            for line in data.decode(errors="replace").splitlines():
                if line.lower().startswith("location:"):
                    socks.append(line.split(":", 1)[1].strip())
    except OSError:
        return False
    finally:
        sock.close()
    for loc in socks[:3]:
        try:
            with urllib.request.urlopen(loc, timeout=timeout) as r:
                xml = r.read(200000).decode(errors="replace")
        except Exception:
            continue
        ctrl, service = _upnp_service(xml)
        if not ctrl:
            continue
        base = loc.rsplit("/", 1)[0]
        if not ctrl.startswith("http"):
            ctrl = base + "/" + ctrl.lstrip("/")
        ok = True
        for proto in ("TCP", "UDP"):
            body = (f"<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort>"
                    f"<NewProtocol>{proto}</NewProtocol><NewInternalPort>{port}</NewInternalPort>"
                    f"<NewInternalClient>{local_ip}</NewInternalClient><NewEnabled>1</NewEnabled>"
                    f"<NewPortMappingDescription>V.Lan.42</NewPortMappingDescription>"
                    f"<NewLeaseDuration>{lifetime}</NewLeaseDuration>")
            if b"AddPortMappingResponse" not in _soap(ctrl, service, "AddPortMapping", body):
                ok = False
        if ok:
            return True
    return False


def _upnp_service(xml):
    """Find the control URL and service type of the WAN connection service."""
    import re
    want = ("WANIPConnection", "WANPPPConnection")
    best = None
    for m in re.finditer(r"<service>(.*?)</service>", xml, re.S):
        block = m.group(1)
        t = re.search(r"<serviceType>(.*?)</serviceType>", block)
        c = re.search(r"<controlURL>(.*?)</controlURL>", block)
        if t and c and any(w in t.group(1) for w in want):
            best = (c.group(1).strip(), t.group(1).strip())
            break
    return best or (None, None)


# --------------------------------------------------------------------- firewall
# Windows blocks an inbound connection that nobody allowed. The player app already adds
# a rule for its own UDP traffic; hosting needs the two ports open for other PCs, and the
# router alone is not enough when the Windows firewall stands behind it.
def open_firewall(port):
    import subprocess

    def run(args):
        try:
            return subprocess.run(args, shell=False, capture_output=True,
                                  stdin=subprocess.DEVNULL, timeout=20,
                                  creationflags=0x08000000 | 0x00004000).returncode == 0
        except Exception:
            return False
    ok = True
    for proto in ("TCP", "UDP"):
        name = f"V-Lan-42-host-{proto}"
        # netsh refuses to add a rule that exists, so a second start would look like a
        # failure; the old rule is removed first (no error when it is not there)
        run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
        ok = run(["netsh", "advfirewall", "firewall", "add", "rule",
                  f"name={name}", "dir=in", "action=allow",
                  f"protocol={proto}", f"localport={port}"]) and ok
    return ok


# --------------------------------------------------------------------- runtime
class HostRuntime:
    """One running network on this PC: the server thread, the router's answer and the
    address the other players are told to dial."""

    def __init__(self, log=print, port=DEFAULT_PORT):
        self.log, self.port = log, port
        self.server = None
        self.address = f"127.0.0.1:{port}"   # the address friends are told to dial
        self.local_ip = ""
        self.running = False
        self.error = ""

    def start(self, timeout=8.0):
        cfg = srv.load_cfg()
        # host mode owns both ports: a port saved by an older run would be opened in the
        # router and the firewall while the card showed this one, and friends would dial
        # a door that is not open
        cfg["tcp_port"] = cfg["udp_port"] = self.port
        srv.save_cfg(cfg)
        self.server = srv.Server(cfg)
        done = []

        def ready(state, info):
            done.append((state, info))

        self.server.start_background(ready)
        end = time.time() + timeout
        while not done and time.time() < end:
            time.sleep(0.05)
        if not done or done[0][0] != "ok":
            self.error = done[0][1] if done else "the server did not start"
            self.log(f"Host mode could not start: {self.error}")
            return False
        self.running = True
        if open_firewall(self.port):
            self.log(f"Windows Firewall now allows TCP/UDP {self.port} in.")
        else:
            self.log("Firewall: the two ports could not be opened - run the app as "
                     "Administrator, or friends outside this PC cannot connect.")
        local = self.local_ip = local_address()
        mapped = upnp_map(self.port, local)
        got = public_address()
        if got:
            # the port STUN saw belongs to its own socket; the door that matters is the one
            # the router was asked to open (or the one forwarded by hand)
            self.address = f"{got[0]}:{self.port}"
        self.log(f"Hosting on this PC - players on this network join with {local}:{self.port}")
        if mapped:
            self.log("The router opened the two ports for you (UPnP).")
        else:
            self.log(f"If your friends are outside this network, forward TCP and UDP "
                     f"{self.port} to {local} in your router.")
        if got:
            self.log(f"Your join address is {self.address} - send it to your friends.")
        else:
            self.log("The public address could not be read (no internet answer). "
                     "Use your router's WAN address.")
        threading.Thread(target=self._watch, daemon=True).start()
        return True

    def check_ips(self):
        """Look again at the two addresses this PC has. A home line often gets a new public
        IP after a modem restart, and a new DHCP lease can move the PC inside the house.
        The address friends type must follow both, so this is asked again from time to time."""
        if not self.running:
            return
        local = local_address()
        if local != self.local_ip and local != "127.0.0.1":
            self.local_ip = local
            upnp_map(self.port, local)
            self.log(f"This PC's own address changed to {local}:{self.port}; the router was "
                     f"asked to forward the two ports again.")
        got = public_address(timeout=3)
        if got:
            new = f"{got[0]}:{self.port}"
            if new != self.address:
                self.address = new
                self.log(f"Your public address changed to {new} - send it to your friends again.")

    def _watch(self):
        while self.running:
            time.sleep(CHECK_SECONDS)
            try:
                self.check_ips()
            except Exception:
                pass

    def admin(self, cmd):
        """The host's own console, in-process: no password, no stamp, no network."""
        return self.server.admin_cmd(cmd) if self.server else {"ok": False, "err": "not hosting"}
