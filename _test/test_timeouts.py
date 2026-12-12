# -*- coding: utf-8 -*-
"""Headless checks for the timeout rules of the direct tunnel.

    python _test/test_timeouts.py

The server no longer carries the game, so it can no longer decide that a player
is gone. That is now the job of the tunnel on each PC: a peer that stops
answering for 20 seconds is reported once, and one that answers is left alone.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, ".."))
HOST, PORT = "127.0.0.1", 45243

import test_client as tc      # noqa: E402
tc.HOST, tc.PORT = HOST, PORT
TClient, check = tc.TClient, tc.check
import vplan42 as vp          # noqa: E402


def boot():
    d = tempfile.mkdtemp(prefix="vlan42_tmo_")
    shutil.copyfile(os.path.join(HERE, "..", "vlan42_server.py"), os.path.join(d, "vlan42_server.py"))
    with open(os.path.join(d, "vlan42_server.json"), "w", encoding="utf-8") as f:
        json.dump({"tcp_port": PORT, "udp_port": PORT, "udp_timeout": 3}, f)
    p = subprocess.Popen([sys.executable, "vlan42_server.py"], cwd=d,
                         stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    for _ in range(50):
        try:
            socket.create_connection((HOST, PORT), timeout=0.5).close()
            return p, d
        except OSError:
            time.sleep(0.2)
    p.kill()
    raise OSError("test server did not start")


class FakeWg:
    """Stands in for the tunnel: only the numbers the node reads."""

    def __init__(self, last_rx):
        self.last_rx = last_rx
        self.tx = self.rx = 0

    def stats(self, uid):
        return {"rtt": 12.0, "loss": 0.0, "tx": 0, "rx": 0,
                "last_rx": self.last_rx, "up": True}


def peer_node(last_rx):
    """A VpsNode with just what update_state and maint_loop touch."""
    n = types.SimpleNamespace()
    n.uid, n.vip, n.peers = 1, "10.77.0.1", {}
    n.room = {"my_role": "owner", "my_perms": {}}
    n.wg, n.hb, n.running = FakeWg(last_rx), {}, True
    n.log, n.events = lambda m: None, []
    n.ev = n.events.append
    n.sync_tunnel = lambda: None       # no real tunnel in this bookkeeping test
    n.update_state = types.MethodType(vp.VpsNode.update_state, n)
    return n


def state(n, rid, bob_online):
    n.update_state({"id": rid, "name": "tmo room", "my_role": "owner", "my_perms": {},
                    "members": [{"id": 1, "name": "alice", "role": "owner",
                                 "vip": "10.77.0.1", "online": True},
                                {"id": 2, "name": "bob", "role": "member",
                                 "vip": "10.77.0.2", "online": bob_online}]})


def run_maint(n, secs=1.5):
    threading.Thread(target=vp.VpsNode.maint_loop, args=(n,), daemon=True).start()
    time.sleep(secs)
    n.running = False


def main():
    srv, d = boot()
    try:
        # 1. the roster the server pushes
        n = peer_node(time.time())
        state(n, 7, True)
        p = n.peers[2]
        check("fresh peer clock starts now", 0 <= time.time() - p["last"] < 2, str(p["last"]))
        check("fresh peer is not timed out", not p.get("timed_out"))
        state(n, 7, False)
        state(n, 7, True)
        p2 = n.peers[2]
        check("re-coming online resets the clock", 0 <= time.time() - p2["last"] < 2, str(p2["last"]))
        check("re-coming online clears the timeout", not p2.get("timed_out"))

        # 2. a peer that answers is left alone
        quiet = peer_node(time.time())
        state(quiet, 7, True)
        run_maint(quiet, 1.2)
        check("a peer that answers raises nothing", quiet.events == [], str(quiet.events))

        # 3. a peer that went silent for 25 seconds is reported exactly once
        gone = peer_node(time.time() - 25)
        state(gone, 7, True)
        run_maint(gone, 1.5)
        check("a silent peer is reported", len(gone.events) == 1, str(gone.events))
        ev = (gone.events or [{}])[0]
        check("and the report names the peer and the reason",
              ev.get("t") == "peer_timeout" and ev.get("user") == 2 and "timeout" in str(ev.get("reason")),
              str(ev))

        # 4. the server never declares a player offline by itself any more
        a, b = TClient("alice"), TClient("bob")
        for c, nm in ((a, "alice"), (b, "bob")):
            r = c.req("register", u=nm, p="pw123")
            c.token, c.user = r["token"], r["user"]
        r = a.req("create_room", name="tmo room", pwd="roompw1")
        a.req("activate", room=r["room"]["id"])
        ua = a.udp()                      # one address, then silence
        time.sleep(7)                     # well past the 3 second address timeout
        check("an idle address keeps nobody offline", no_offline(a, 1.0))
        ua.close()
        a.sock.close()
        b.sock.close()
    finally:
        srv.terminate()
        try:
            srv.wait(5)
        except Exception:
            pass
        shutil.rmtree(d, ignore_errors=True)
    print(f"\nRESULT: {len(tc.PASS)} passed, {len(tc.FAIL)} failed")
    return 0 if not tc.FAIL else 1


def no_offline(c, secs):
    """True when no member_offline push arrives in the window."""
    end = time.time() + secs
    while time.time() < end:
        if c.drain_push("member_offline", timeout=0.3):
            return False
    return True


if __name__ == "__main__":
    sys.exit(main())
