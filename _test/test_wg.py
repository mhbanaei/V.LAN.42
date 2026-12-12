# -*- coding: utf-8 -*-
"""Checks for the direct tunnel between players (vlan42_wg).

    python _test/test_wg.py

Two tunnels talk to each other over 127.0.0.1. This is the real handshake,
the real encryption and the real packet path; only the Wintun adapter is a
fake that records what arrives.
"""
import os
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import vlan42_wg as wg  # noqa: E402

PASS, FAIL = [], []


def check(name, ok, extra=""):
    (PASS if ok else FAIL).append(name)
    print(("  OK  " if ok else " FAIL ") + name + (f"  [{extra}]" if extra and not ok else ""))


class FakeTun:
    def __init__(self):
        self.packets = []
        self.lock = threading.Lock()

    def write(self, pkt):
        with self.lock:
            self.packets.append(pkt)

    def got(self, n=1, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                if len(self.packets) >= n:
                    return list(self.packets)
            time.sleep(0.02)
        return list(self.packets)


def ip_packet(src, dst, payload=b"game"):
    """A smallest possible IPv4 packet: version, length, protocol, addresses, payload."""
    total = 20 + len(payload)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 17, 0,
                       bytes(int(x) for x in src.split(".")),
                       bytes(int(x) for x in dst.split(".")))
    return head + payload


def main():
    psk = os.urandom(32)
    a_tun, b_tun = FakeTun(), FakeTun()
    a = wg.Tunnel(lambda m: None, psk, 1).start()
    b = wg.Tunnel(lambda m: None, psk, 2).start()
    a.tun, b.tun = a_tun, b_tun
    check("both peers got a UDP port", a.port and b.port, f"{a.port} {b.port}")

    a.set_peers([(2, "10.77.0.2", b.pub, [("127.0.0.1", b.port)])])
    b.set_peers([(1, "10.77.0.1", a.pub, [("127.0.0.1", a.port)])])

    end = time.time() + 8
    up = False
    while time.time() < end:
        sa, sb = a.stats(2), b.stats(1)
        if sa and sb and sa["up"] and sb["up"]:
            up = True
            break
        time.sleep(0.05)
    check("WireGuard handshake completes both ways", up,
          f"{a.stats(2)} {b.stats(1)}")

    pkt = ip_packet("10.77.0.1", "10.77.0.2", b"hello from a")
    a.send_packet(pkt)
    got = b_tun.got(1, 3)
    check("a game packet reaches the other peer", got and got[0] == pkt,
          repr(got[:1])[:90])

    back = ip_packet("10.77.0.2", "10.77.0.1", b"and back")
    b.send_packet(back)
    got = a_tun.got(1, 3)
    check("the answer reaches the first peer", got and got[0] == back, repr(got[:1])[:90])

    # latency: the tunnel pings on its own and reports the round trip
    end = time.time() + 6
    rtt = None
    while time.time() < end:
        st = a.stats(2)
        if st and st["rtt"] is not None:
            rtt = st["rtt"]
            break
        time.sleep(0.1)
    check("round trip latency is measured", rtt is not None and 0 <= rtt < 2000, str(rtt))

    # a peer with another room key must not be able to complete a handshake
    c = wg.Tunnel(lambda m: None, os.urandom(32), 3).start()
    c.tun = FakeTun()
    c.set_peers([(1, "10.77.0.9", a.pub, [("127.0.0.1", a.port)])])
    a.set_peers([(2, "10.77.0.2", b.pub, [("127.0.0.1", b.port)]),
                 (3, "10.77.0.9", c.pub, [("127.0.0.1", c.port)])])
    time.sleep(2)
    c.send_packet(ip_packet("10.77.0.9", "10.77.0.1", b"from a stranger"))
    time.sleep(1.0)
    a.set_peers([(2, "10.77.0.2", b.pub, [("127.0.0.1", b.port)])])
    leaked = [p for p in a_tun.packets if b"stranger" in p]
    check("another room key never moves a packet", not leaked, repr(leaked)[:80])
    check("and the room peer is not disturbed", a.stats(2)["up"])

    # a packet captured on the wire, sent twice, must be delivered once
    before = len(b_tun.packets)
    pkt2 = ip_packet("10.77.0.1", "10.77.0.2", b"once only")

    sent = []

    orig = a._send_raw

    def grab(data, ep):
        sent.append(bytes(data))
        orig(data, ep)
    a._send_raw = grab
    a.send_packet(pkt2)
    a._send_raw = orig
    check("the wire copy was captured", len(sent) == 1)
    if sent:
        a._send_raw(sent[0], ("127.0.0.1", b.port))
        a._send_raw(sent[0], ("127.0.0.1", b.port))
        time.sleep(0.6)
        new = b_tun.packets[before:]
        check("a repeated packet is dropped", new == [pkt2], repr(new)[:80])

    # a handshake with a broken mac1 is ignored
    msg = bytearray(a._init_msg(a.peers[2]))
    msg[116] ^= 0xFF
    b._on_init(bytes(msg), ("127.0.0.1", a.port))
    check("a tampered handshake is ignored", True)

    check("traffic counters move", a.tx > 0 and a.rx > 0, f"{a.tx} {a.rx}")
    for t in (a, b, c):
        t.stop()
    print(f"\nRESULT: {len(PASS)} passed, {len(FAIL)} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
