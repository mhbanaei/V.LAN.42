# -*- coding: utf-8 -*-
"""Host mode must open the port it shows. An old config with another port used to make the
router, the firewall and the card disagree, so friends dialled a closed door.

    python _test/test_host_port.py
"""
import json
import os
import socket
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
TMP = tempfile.mkdtemp(prefix="v42port_")

import vlan42_server as S
import vlan42_host as H

OK = True


def check(name, cond):
    global OK
    print(("  OK  " if cond else "  FAIL ") + name)
    if not cond:
        OK = False


PORT = 45345
OLD = 45999
S.CFG_FILE = os.path.join(TMP, "vlan42_server.json")
S.DATA_DIR = os.path.join(TMP, "vlan42_data")
S.DB_FILE = os.path.join(S.DATA_DIR, "db.sqlite")
S.STAFF_FILE = os.path.join(TMP, "vlan42_staff.key")
os.makedirs(S.DATA_DIR, exist_ok=True)
with open(S.CFG_FILE, "w", encoding="utf-8") as f:
    json.dump({"tcp_port": OLD, "udp_port": OLD}, f)
S.staff_key()

REAL = (H.public_address, H.local_address, H.upnp_map, H.open_firewall)
H.public_address = lambda timeout=2.0: ("1.1.1.1", 5000)
H.local_address = lambda: "192.168.1.5"
H.upnp_map = lambda port, local_ip, lifetime=0, timeout=2.0: True
H.open_firewall = lambda port: True

logs = []
host = H.HostRuntime(logs.append, PORT)
started = host.start()
check("the network starts", started is True)
check("the server uses the shown port, not the old saved one (got %r)" % (host.server.tcp_port,),
      host.server.tcp_port == PORT)
check("the card address carries the same port (%s)" % host.address,
      host.address.endswith(":%d" % PORT))

s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", PORT))
    open_port = True
except OSError:
    open_port = False
finally:
    s.close()
check("a player can really connect on that port", open_port)
check("the log gives the address for players on this network (%r)"
      % ([line for line in logs if "network" in line],),
      any("players on this network join with 192.168.1.5:%d" % PORT in line for line in logs))

try:
    old = socket.socket()
    old.settimeout(1)
    old.connect(("127.0.0.1", OLD))
    old_open = True
except OSError:
    old_open = False
finally:
    try:
        old.close()
    except Exception:
        pass
check("the stale port from the old config is not served", old_open is False)

H.public_address, H.local_address, H.upnp_map, H.open_firewall = REAL
print("\nRESULT: " + ("host port is consistent" if OK else "HOST PORT TEST FAILED"))
sys.exit(0 if OK else 1)
