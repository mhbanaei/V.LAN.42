# -*- coding: utf-8 -*-
"""Headless test of host mode: the network runs inside the app, no VPS.

    python _test/test_host_mode.py

Starts the embedded server on port 45242 inside a temporary folder, registers two
accounts, joins a room, approves it, changes a password from the console and checks that
only the new password opens the account.
"""
import os, sys, json, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="v42host_")
import vlan42_server as S
import vplan42 as C

S.CFG_FILE = os.path.join(TMP, "vlan42_server.json")
S.DATA_DIR = os.path.join(TMP, "vlan42_data")
S.DB_FILE = os.path.join(TMP, "vlan42_data", "db.sqlite")
S.STAFF_FILE = os.path.join(TMP, "vlan42_staff.key")
C.STAFF_FILE = S.STAFF_FILE
os.makedirs(S.DATA_DIR, exist_ok=True)
with open(S.CFG_FILE, "w", encoding="utf-8") as f:
    json.dump({"tcp_port": 45242, "udp_port": 45242}, f)
S.staff_key()

logs = []
srv = S.Server(S.load_cfg())
ready = []
srv.start_background(lambda state, info: ready.append((state, info)))
end = time.time() + 8
while not ready and time.time() < end:
    time.sleep(0.05)
assert ready and ready[0][0] == "ok", f"host did not start: {ready}"
print("OK  host started on port", ready[0][1])


def link():
    l = C.VpsLink("127.0.0.1", 45242, logs.append)
    l.connect()
    return l


a = link()
r = a.req("register", u="boss", p="bosspass", hw="a" * 40)
assert r.get("ok"), r
a.user, a.token = r["user"], r["token"]
r = a.req("create_room", name="Alpha", pwd="roompass1")
assert r.get("ok"), r
print("OK  room created in the app itself")
invite, rid = r["invite"], r["room"]["id"]

b = link()
r = b.req("register", u="guest", p="guestpass1", hw="b" * 40)
assert r.get("ok"), r
b.user, b.token = r["user"], r["token"]
r = b.req("join_room", inv=invite)
assert r.get("ok") and r.get("pending"), r
print("OK  second account asked to join, and waits for the host")

reqs = a.req("join_list", room=rid)["requests"]
gid = next(x["id"] for x in reqs if x["name"] == "guest")
assert a.req("join_resp", room=rid, user=gid, accept=True).get("ok")
print("OK  host let the guest in")

r = a.req("admin", stamp=C.staff_stamp(), cmd="set password guest newpass99")
assert r.get("ok"), r
c = link()
assert not c.req("login", u="guest", p="guestpass1", hw="b" * 40).get("ok")
r = c.req("login", u="guest", p="newpass99", hw="b" * 40)
assert r.get("ok"), r
print("OK  the host changed a player's password; the old one is refused")

c.user, c.token = r["user"], r["token"]
rooms = c.req("my_rooms")["rooms"]
assert [x["id"] for x in rooms] == [rid], rooms
print("OK  a guest sees only the room it joined")

assert a.req("create_room", name="Beta", pwd="roompass2").get("ok")
names = {x["name"] for x in a.req("my_rooms")["rooms"]}
assert names == {"Alpha", "Beta"}, names
assert [x["id"] for x in c.req("my_rooms")["rooms"]] == [rid]
print("OK  rooms stay apart")
print("RESULT: host mode works")
