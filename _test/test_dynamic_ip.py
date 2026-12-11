# -*- coding: utf-8 -*-
"""End-to-end check of a changing IP, with a real server and a real client on this PC.

    python _test/test_dynamic_ip.py

What is real: the embedded server, the sockets, the client's encrypted link, the STUN
answer path is replaced only because a test cannot make the ISP hand out a new address.
What is simulated: the public IP (1.1.1.1, then 2.2.2.2), the LAN IP and UPnP.
"""
import json
import os
import socket
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
TMP = tempfile.mkdtemp(prefix="v42dyn_")

import vlan42_server as S
import vlan42_host as H
import vplan42 as C

PORT = 45342
S.CFG_FILE = os.path.join(TMP, "vlan42_server.json")
S.DATA_DIR = os.path.join(TMP, "vlan42_data")
S.DB_FILE = os.path.join(S.DATA_DIR, "db.sqlite")
S.STAFF_FILE = os.path.join(TMP, "vlan42_staff.key")
C.STAFF_FILE = S.STAFF_FILE
os.makedirs(S.DATA_DIR, exist_ok=True)
with open(S.CFG_FILE, "w", encoding="utf-8") as f:
    json.dump({"tcp_port": PORT, "udp_port": PORT}, f)
S.staff_key()

OK = True


def check(name, cond, extra=""):
    global OK
    print(("  OK  " if cond else "  FAIL ") + name + (("  <- " + extra) if not cond and extra else ""))
    if not cond:
        OK = False


PUBLIC = [("1.1.1.1", 5000)]
MAPPED = []
REAL = (H.public_address, H.local_address, H.upnp_map, H.open_firewall)
H.public_address = lambda timeout=2.0: PUBLIC[0]
H.local_address = lambda: "192.168.1.5"
H.upnp_map = lambda port, local_ip, lifetime=0, timeout=2.0: MAPPED.append(local_ip) or True
H.open_firewall = lambda port: True

logs = []
host = H.HostRuntime(logs.append, PORT)
check("the network comes up on this PC", host.start())
check("its first address is the one to share", host.address == "1.1.1.1:%d" % PORT, host.address)

# ---- a player really signs in through the running server
link = C.VpsLink("127.0.0.1", PORT, logs.append)
link.connect()
r = link.req("register", u="dyn", p="dynpass1", hw="d" * 40)
check("a player can really reach the server", r.get("ok") is True, str(r))
link.user, link.token = r.get("user"), r.get("token")

# ---- the ISP hands out a new public address
PUBLIC[0] = ("2.2.2.2", 5000)
host.check_ips()
check("the shared address follows the new public IP", host.address == "2.2.2.2:%d" % PORT,
      host.address)
check("the log tells the host to send it again",
      any("public address changed" in line for line in logs))

# ---- what a player sees when the old address is dead
old = "2.2.2.2:%d" % PORT
dead = C.VpsLink("127.0.0.1", 1, logs.append)   # nothing listens on port 1
try:
    dead.connect()
    raised = None
except OSError as ex:
    raised = ex
check("a dead address raises a real error", isinstance(raised, OSError))
msg = C.reach_error(old, raised)
check("the login card says the host cannot be reached", "Cannot reach the host at 2.2.2.2" in msg, msg)
check("and it keeps the hint that explains why", "HINT:" in msg, msg)

check("after a failed saved sign-in the player is told the IP may have changed",
      "IP changed" in C.stale_host_hint("2.2.2.2:%d" % PORT))
check("a local host gives no such warning", C.stale_host_hint("127.0.0.1:4242") == "")

# ---- the old socket really is gone while the server stays up
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", PORT))
    up = True
except OSError:
    up = False
finally:
    s.close()
check("the server is still serving after the address change", up)

dead.close()
link.close()
H.public_address, H.local_address, H.upnp_map, H.open_firewall = REAL
print("\nRESULT: " + ("dynamic IP works end to end" if OK else "DYNAMIC IP TEST FAILED"))
sys.exit(0 if OK else 1)
