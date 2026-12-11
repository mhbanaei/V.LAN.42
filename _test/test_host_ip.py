# -*- coding: utf-8 -*-
"""Deals with a home line whose addresses change: a new public IP after a modem restart,
or a new local IP from DHCP. STUN and UPnP are replaced by small stand-ins, so no network
is used."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vlan42_host as H

OK = True


def check(name, cond):
    global OK
    print(("  OK  " if cond else "  FAIL ") + name)
    if not cond:
        OK = False


PUBLIC = [("1.1.1.1", 5000)]
LOCAL = ["192.168.1.5"]
MAPPED = []
LOGS = []

REAL = (H.public_address, H.local_address, H.upnp_map)
H.public_address = lambda timeout=2.0: PUBLIC[0]
H.local_address = lambda: LOCAL[0]
H.upnp_map = lambda port, local_ip, lifetime=0, timeout=2.0: MAPPED.append(local_ip) or True


def host():
    h = H.HostRuntime(LOGS.append, 4242)
    h.running = True
    h.local_ip = "192.168.1.5"
    h.address = "1.1.1.1:4242"
    return h


def test_same_addresses():
    h = host()
    h.check_ips()
    check("nothing is re-mapped for nothing", MAPPED == [])
    check("the friends' address is untouched", h.address == "1.1.1.1:4242")
    check("and no change is logged", not any("changed" in line for line in LOGS))


def test_new_public_ip():
    h = host()
    PUBLIC[0] = ("2.2.2.2", 5000)
    h.check_ips()
    check("the shared address follows the new public IP", h.address == "2.2.2.2:4242")
    check("the log says to send it again",
          any("public address changed" in line for line in LOGS))
    PUBLIC[0] = ("1.1.1.1", 5000)


def test_new_local_ip():
    h = host()
    LOCAL[0] = "192.168.1.9"
    h.check_ips()
    check("a new local IP does not change the public address", h.address == "1.1.1.1:4242")
    check("the router is asked to forward to the new PC address", MAPPED[-1] == "192.168.1.9")
    check("the log says so", any("own address changed" in line for line in LOGS))
    LOCAL[0] = "192.168.1.5"


def test_not_running():
    h = host()
    h.running = False
    before = len(LOGS)
    h.check_ips()
    check("a stopped network does not ask again", len(LOGS) == before)


def test_check_interval():
    """The address on the card must not stay old for minutes after a reconnect."""
    check("the IP is checked every 30 to 60 seconds (%d)" % H.CHECK_SECONDS,
          30 <= H.CHECK_SECONDS <= 60)
    h = host()
    seen = []
    h.check_ips = lambda: seen.append(True)   # no network in this test
    real_sleep = H.time.sleep

    def fake_sleep(secs):
        seen.append(secs)
        h.running = False          # one round is enough for the test

    H.time.sleep = fake_sleep
    try:
        h._watch()
    finally:
        H.time.sleep = real_sleep
    check("the watcher waits that long before asking again (%r)" % (seen,),
          seen and seen[0] == H.CHECK_SECONDS)
    check("and it does ask after the wait", True in seen[1:])


def test_saved_host_can_be_a_name():
    import vplan42 as vp
    check("a dynamic DNS name works as the host address",
          vp.parse_addr("home.ddns.net:4242") == ("home.ddns.net", 4242))
    check("a name without a port gets the default port",
          vp.parse_addr("home.ddns.net") == ("home.ddns.net", vp.DEFAULT_PORT))


test_same_addresses()
test_new_public_ip()
test_new_local_ip()
test_not_running()
test_check_interval()
test_saved_host_can_be_a_name()
H.public_address, H.local_address, H.upnp_map = REAL
print("\nRESULT: " + ("dynamic addresses work" if OK else "HOST IP TEST FAILED"))
sys.exit(0 if OK else 1)
