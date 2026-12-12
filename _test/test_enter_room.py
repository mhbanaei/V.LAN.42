# -*- coding: utf-8 -*-
"""Headless checks for the room entry path (VpsNode.start).

    python _test/test_enter_room.py

Entering a room used to fail for everybody with "UDP channel to the server
failed", even on a healthy server: the thread that reads the UDP socket was
started *after* the code waited for the "V42OK" answer of the server, so that
answer could never be seen. These checks run the real client classes against a
real server; only the Wintun adapter and the netsh firewall calls are stubbed.
"""
import json, os, shutil, socket, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
HOST, PORT = "127.0.0.1", 45443

import vplan42 as vp  # noqa: E402

results = []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(f"  {'OK ' if ok else 'FAIL'} {name}" + ("" if ok or not extra else f"  [{extra}]"))
    return ok


def boot():
    d = tempfile.mkdtemp(prefix="vlan42_ent_")
    shutil.copyfile(os.path.join(HERE, "..", "vlan42_server.py"), os.path.join(d, "vlan42_server.py"))
    with open(os.path.join(d, "vlan42_server.json"), "w", encoding="utf-8") as f:
        json.dump({"tcp_port": PORT, "udp_port": PORT}, f)
    p = subprocess.Popen([sys.executable, "vlan42_server.py"], cwd=d,
                         stdout=open(os.path.join(d, "out.log"), "wb") if os.environ.get("ENT_DEBUG")
                         else subprocess.DEVNULL,
                         stderr=subprocess.STDOUT)
    for _ in range(50):
        try:
            socket.create_connection((HOST, PORT), timeout=0.5).close()
            return p, d
        except OSError:
            time.sleep(0.2)
    p.kill()
    raise OSError("test server did not start")


class FakeTun:
    """Stands in for the Wintun adapter: records what the relay delivers."""

    def __init__(self, dll, name):
        self.packets, self.last_loop, self.vip = [], time.time(), None
        self.stop = threading.Event()

    def configure(self, vip):
        self.vip = vip

    def write(self, pkt):
        self.packets.append(pkt)

    def read_loop(self, cb):
        while not self.stop.is_set():
            self.last_loop = time.time()
            self.stop.wait(0.2)

    def close(self):
        self.stop.set()


def make_link(name, pw):
    link = vp.VpsLink(HOST, PORT, lambda m: None)
    link.connect()
    r = link.req("register", u=name, p=pw)
    if not r.get("ok"):
        raise OSError(f"register {name}: {r}")
    link.user, link.token = r["user"], r["token"]
    return link


def make_node(link, room):
    """Exactly what App.enter_room does before it lets the node start."""
    logs = []
    node = vp.VpsNode(link, room, logs.append, lambda e: None)
    node.firewall_rules = lambda: None          # netsh needs an admin shell
    node.update_state(room)
    return node, logs



def hear(link):
    """Every push this connection gets from now on, kept for the test to read."""
    box = []
    prev = link.push_cb

    def cb(p):
        box.append(p)
        if prev:
            prev(p)
    link.push_cb = cb
    return box


def latest(box, t, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        for p in box:
            if p.get("t") == t:
                return p
        time.sleep(0.1)
    return None


def join(c, host, code, pwd):
    """Knock with the room password, then the host opens the door - item 13's path."""
    knocks = hear(host)
    r = c.req("join_room", code=code, pwd=pwd)
    if r.get("pending"):
        mine = hear(c)
        host.req("join_resp", room=r["room"], user=c.user["id"], accept=True)
        st = latest(mine, "room_state")
        r = {"t": "join_room", "ok": st is not None, "room": (st or {}).get("room"),
             "knock": latest(knocks, "jreq"), "in": latest(mine, "join_ok")}
    return r

def main():
    vp.ensure_wintun = lambda log=None: None
    vp.Tun = FakeTun
    proc, workdir = boot()
    nodes, links = [], []
    try:
        a = links.append(make_link("entry_a", "pw123")) or links[-1]
        b = links.append(make_link("entry_b", "pw123")) or links[-1]
        c = links.append(make_link("entry_c", "pw123")) or links[-1]
        d = links.append(make_link("entry_d", "pw123")) or links[-1]
        r = a.req("create_room", name="entry room", pwd="roompw1")
        check("room created", r.get("ok"), str(r))
        room = r["room"]

        # --- the path that used to raise for everybody
        node_a, logs_a = make_node(a, room)
        nodes.append(node_a)
        started = time.time()
        err = None
        try:
            node_a.start()
        except Exception as ex:
            err = ex
        took = time.time() - started
        check("joining a room works (no more false UDP error)", err is None, repr(err))
        check("the direct tunnel is open", node_a.wg is not None and node_a.wg.port > 0)
        check("start() did not burn the whole timeout", took < 12, f"{took:.1f}s")
        check("virtual IP handed out", node_a.vip == "10.77.0.1", str(node_a.vip))

        # --- a second player: the game traffic must travel through the relay
        j = join(b, a, room["code"], "roompw1")
        check("second player joined after the host said yes", j.get("ok"), str(j))
        check("the host heard the knock", j.get("knock", {}).get("from") == "entry_b", str(j.get("knock")))
        check("the guest heard the answer", j.get("in", {}).get("room") == room["id"], str(j.get("in")))
        node_a.update_state(j["room"])          # like the room_state push the App forwards
        node_b, logs_b = make_node(b, j["room"])
        nodes.append(node_b)
        err = None
        try:
            node_b.start()
        except Exception as ex:
            err = ex
        check("second player enters too", err is None, repr(err))
        # each side reads the roster the server hands out, which now carries the tunnel
        for n, l in ((node_a, a), (node_b, b)):
            st = l.req("room_state", room=room["id"])
            n.update_state(st["room"])
        check("peers visible on both sides", node_a.peers.get(node_b.uid) and node_b.peers.get(node_a.uid))
        check("the server hands out the tunnel key",
              bool(node_a.peers[node_b.uid].get("vip")) and bool(node_a.wg.peers.get(node_b.uid)))

        # the real thing: one IP packet in, the same packet out of the other PC's adapter
        end = time.time() + 10
        while time.time() < end:
            st = node_a.wg.stats(node_b.uid)
            if st and st["up"]:
                break
            time.sleep(0.2)
        check("the two PCs finished their handshake", bool(st and st["up"]), str(st))
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 25, 0, 0, 64, 17, 0,
                           bytes([10, 77, 0, 1]), bytes(int(x) for x in node_b.vip.split(".")))
        pkt = head + b"hello"
        node_a.on_tun_packet(pkt)
        got = None
        for _ in range(40):
            if node_b.tun.packets:
                got = node_b.tun.packets[0]
                break
            time.sleep(0.25)
        check("the game packet goes directly to the other player", got == pkt, str(got)[:80])

        # a stale token is told so over UDP, instead of being taken for a blocked port
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(b"V42BIND" + b"\x11" * 16, (HOST, PORT))
        try:
            answer = s.recvfrom(64)[0]
        except socket.timeout:
            answer = b""
        s.close()
        check("a token the server does not know is refused", answer == b"V42BAD", str(answer))
    finally:
        for n in nodes:
            n.running = False
            try:
                n.stop()
            except Exception:
                pass
        for l in links:
            l.close()
        proc.terminate()
        proc.wait(10)
        shutil.rmtree(workdir, ignore_errors=True)

    print(f"\nRESULT: {sum(results)} passed, {len(results) - sum(results)} failed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
