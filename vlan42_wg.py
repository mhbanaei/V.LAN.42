# -*- coding: utf-8 -*-
"""V.Lan.42 - the direct tunnel between players, built on the WireGuard protocol.

Game packets never pass a server: every player holds one UDP socket and speaks
the WireGuard handshake (Noise_IKpsk2, X25519, ChaCha20-Poly1305, BLAKE2s) to
every other player in the room. The room key is the pre-shared key, so a
handshake only completes between two members of the same room.

The VPS is asked one thing only (and no game data): which address each player
looks like from the outside, so two players behind their routers can open a
path to each other. After that the packets take the shortest way between the
two PCs, which is where the lowest ping comes from.
"""
import hashlib
import hmac
import os
import socket
import struct
import threading
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
MAC1_LABEL = b"mac1----"
ZERO12 = b"\x00" * 12
REKEY_SECONDS = 100          # a fresh handshake keeps the keys short-lived
KEEPALIVE_SECONDS = 20       # holds the NAT mapping open
HANDSHAKE_RETRY = 4.0
RTT_SECONDS = 2.0
WINDOW = 8192                # how far back a repeated counter is still remembered
QUERY, ANSWER = b"V42Q", b"V42A"    # a small ping that travels inside the tunnel


def H(*parts):
    h = hashlib.blake2s(digest_size=32)
    for p in parts:
        h.update(p)
    return h.digest()


def mac_on(key, msg):
    return hashlib.blake2s(msg, key=key, digest_size=16).digest()


def KDF(key, data, n):
    t0 = hmac.new(key, data, hashlib.blake2s).digest()
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac.new(t0, prev + bytes([i]), hashlib.blake2s).digest()
        out.append(prev)
    return out


def seal(key, plain, aad, nonce=ZERO12):
    return ChaCha20Poly1305(key).encrypt(nonce, plain, aad)


def unseal(key, ct, aad, nonce=ZERO12):
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


def pub_of(priv):
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def dh(priv, pub):
    return priv.exchange(X25519PublicKey.from_public_bytes(pub))


def tai64n(t=None):
    t = time.time() if t is None else t
    sec = int(t)
    return struct.pack(">QI", 0x400000000000000a + sec, int((t - sec) * 1e9))


class Keys:
    """One set of transport keys plus the counter and the replay window."""

    def __init__(self, send, recv):
        self.send, self.recv = send, recv
        self.counter = 0
        self.created = time.time()
        self.highest = 0
        self.bits = 0

    def accept(self, counter):
        if counter > self.highest:
            gap = counter - self.highest
            self.bits = (((self.bits << gap) | 1) & ((1 << WINDOW) - 1)) if gap < WINDOW else 1
            self.highest = counter
            return True
        gap = self.highest - counter
        if gap >= WINDOW or (self.bits >> gap) & 1:
            return False
        self.bits |= 1 << gap
        return True


class Peer:
    def __init__(self, uid, vip, pub, endpoints):
        self.uid, self.vip, self.pub = uid, vip, bytes(pub)
        self.cands = list(endpoints)
        self.ep = None
        self.keys = None
        self.host_idx = None          # the index this PC gave the session
        self.peer_idx = None          # the index the other PC gave it
        self.hs_priv = None
        self.hs_ck = self.hs_hash = None
        self.hs_idx = None
        self.hs_time = 0.0
        self.next_hs = 0.0
        self.last_rx = 0.0
        self.last_ts = None
        self.rtt = None
        self.loss = 0.0
        self.tx = self.rx = 0
        self.sent = self.acked = 0
        self.next_rtt = 0.0
        self.last_keepalive = 0.0
        self.seen_at = time.time()


class Tunnel:
    """One UDP socket that carries every peer of the room."""

    def __init__(self, log, psk, uid=0):
        self.log = log
        self.psk = bytes(psk)
        self.uid = int(uid or 0)
        self.static = X25519PrivateKey.generate()
        self.pub = pub_of(self.static)
        self.peers = {}
        self.byvip = {}
        self.bykey = {}
        self.byidx = {}
        self.tun = None
        self.sock = None
        self.running = False
        self.tx = self.rx = 0
        self.lock = threading.RLock()
        self.started = time.time()
        self.notice = None            # called with the server's short answers (V42OK/V42BAD)

    # ---------------------------------------------------------------- lifecycle
    def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for opt, val in ((socket.SO_RCVBUF, 2 << 20), (socket.SO_SNDBUF, 2 << 20)):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, val)
            except OSError:
                pass
        try:
            s.ioctl(socket.SIO_UDP_CONNRESET, False)
        except Exception:
            pass
        s.bind(("0.0.0.0", 0))
        s.settimeout(0.5)
        self.sock = s
        self.running = True
        threading.Thread(target=self._recv_loop, daemon=True).start()
        threading.Thread(target=self._tick_loop, daemon=True).start()
        return self

    @property
    def port(self):
        return self.sock.getsockname()[1] if self.sock else 0

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except Exception:
            pass

    # ------------------------------------------------------------------- peers
    def set_peers(self, items):
        """items: (uid, vip, public key bytes, [(ip, port), ...]) for every other member."""
        with self.lock:
            cur = {}
            for uid, vip, pub, eps in items:
                p = self.peers.get(uid)
                if p is None or p.pub != pub:
                    p = Peer(uid, vip, pub, eps)
                p.vip = vip
                p.cands = [e for e in eps if e[0] and e[1]]
                cur[uid] = p
            self.peers = cur
            self.byvip = {p.vip: p for p in cur.values() if p.vip}
            self.bykey = {p.pub: p for p in cur.values()}
            self._reindex()

    def _reindex(self):
        self.byidx = {p.host_idx: p for p in self.peers.values() if p.host_idx is not None}

    def stats(self, uid):
        p = self.peers.get(uid)
        if not p:
            return None
        return {"rtt": p.rtt, "loss": p.loss, "tx": p.tx, "rx": p.rx,
                "last_rx": p.last_rx, "up": p.keys is not None}

    # ------------------------------------------------------------- handshake out
    def _init_msg(self, p):
        eph = X25519PrivateKey.generate()
        eph_pub = pub_of(eph)
        ck = H(CONSTRUCTION)
        h = H(H(ck, IDENTIFIER), p.pub)
        ck = KDF(ck, b"", 1)[0]
        h = H(h, eph_pub)
        ck = KDF(ck, eph_pub, 1)[0]
        ck, k = KDF(ck, dh(eph, p.pub), 2)
        enc_static = seal(k, self.pub, h)
        h = H(h, enc_static)
        ck, k = KDF(ck, dh(self.static, p.pub), 2)
        enc_ts = seal(k, tai64n(), h)
        h = H(h, enc_ts)
        idx = struct.unpack("<I", os.urandom(4))[0]
        msg = struct.pack("<I", 1) + struct.pack("<I", idx) + eph_pub + enc_static + enc_ts
        msg += mac_on(H(MAC1_LABEL, p.pub), msg) + b"\x00" * 16
        p.hs_priv, p.hs_ck, p.hs_hash, p.hs_idx = eph, ck, h, idx
        return msg

    # -------------------------------------------------------------- handshake in
    def _on_init(self, data, addr):
        if len(data) != 148 or mac_on(H(MAC1_LABEL, self.pub), data[:116]) != data[116:132]:
            return
        eph, enc_static, enc_ts = data[8:40], data[40:88], data[88:116]
        idx_i = struct.unpack("<I", data[4:8])[0]
        ck = H(CONSTRUCTION)
        h = H(H(ck, IDENTIFIER), self.pub)
        ck = KDF(ck, b"", 1)[0]
        h = H(h, eph)
        ck = KDF(ck, eph, 1)[0]
        ck, k = KDF(ck, dh(self.static, eph), 2)
        try:
            s_pub = unseal(k, enc_static, h)
        except Exception:
            return
        h = H(h, enc_static)
        p = self.bykey.get(s_pub)          # only a key the room announced is answered
        if p is None:
            return
        if p.keys is not None and time.time() - p.keys.created < 10:
            return                         # fresh keys already: no second handshake at once
        ck, k = KDF(ck, dh(self.static, s_pub), 2)
        try:
            ts = unseal(k, enc_ts, h)
        except Exception:
            return
        if p.last_ts is not None and ts <= p.last_ts:
            return
        h = H(h, enc_ts)
        r = X25519PrivateKey.generate()
        r_pub = pub_of(r)
        ck = KDF(ck, b"", 1)[0]
        h = H(h, r_pub)
        ck = KDF(ck, r_pub, 1)[0]
        ck, k = KDF(ck, dh(r, eph), 2)
        ck, k = KDF(ck, dh(r, s_pub), 2)
        ck, tau, k = KDF(ck, self.psk, 3)
        h = H(h, tau)
        enc_nothing = seal(k, b"", h)
        h = H(h, enc_nothing)
        recv_key, send_key = KDF(ck, b"", 2)
        idx_r = struct.unpack("<I", os.urandom(4))[0]
        msg = (struct.pack("<I", 2) + struct.pack("<I", idx_r) + struct.pack("<I", idx_i)
               + r_pub + enc_nothing)
        msg += mac_on(H(MAC1_LABEL, s_pub), msg) + b"\x00" * 16
        with self.lock:
            p.last_ts = ts
            p.keys = Keys(send_key, recv_key)
            p.host_idx, p.peer_idx = idx_r, idx_i
            p.ep, p.last_rx = addr, time.time()
            p.next_hs = time.time() + REKEY_SECONDS
            p.last_keepalive = time.time()
            self._reindex()
        self._send_raw(msg, addr)

    def _on_resp(self, data, addr):
        if len(data) != 92:
            return
        idx_r = struct.unpack("<I", data[4:8])[0]
        mine = struct.unpack("<I", data[8:12])[0]
        p = next((q for q in self.peers.values() if q.hs_idx == mine), None)
        if p is None or p.hs_priv is None:
            return
        if mac_on(H(MAC1_LABEL, self.pub), data[:60]) != data[60:76]:
            return
        eph_pub, enc_nothing = data[12:44], data[44:60]
        ck, h = p.hs_ck, p.hs_hash
        ck = KDF(ck, b"", 1)[0]
        h = H(h, eph_pub)
        ck = KDF(ck, eph_pub, 1)[0]
        ck, k = KDF(ck, dh(p.hs_priv, eph_pub), 2)
        ck, k = KDF(ck, dh(self.static, eph_pub), 2)
        ck, tau, k = KDF(ck, self.psk, 3)
        h = H(h, tau)
        try:
            if unseal(k, enc_nothing, h) != b"":
                return
        except Exception:
            return
        h = H(h, enc_nothing)
        send_key, recv_key = KDF(ck, b"", 2)
        now = time.time()
        with self.lock:
            p.keys = Keys(send_key, recv_key)
            p.host_idx, p.peer_idx = p.hs_idx, idx_r
            p.ep, p.last_rx = addr, now
            p.rtt = max(0.0, (now - p.hs_time) * 1000) if p.hs_time else None
            p.next_hs = now + REKEY_SECONDS
            p.last_keepalive = now
            p.next_rtt = now + RTT_SECONDS
            p.hs_priv = None
            p.sent = p.acked = 0
            self._reindex()

    # -------------------------------------------------------------- transport
    def _send_raw(self, data, ep):
        try:
            self.sock.sendto(data, ep)
        except OSError:
            pass

    def send_to(self, p, payload):
        if p.keys is None or p.ep is None:
            return False
        pad = payload + b"\x00" * ((-len(payload)) % 16)
        counter = p.keys.counter
        nonce = b"\x00" * 4 + struct.pack("<Q", counter)
        ct = seal(p.keys.send, pad, b"", nonce)
        hdr = (struct.pack("<I", 4) + struct.pack("<I", p.peer_idx)
               + struct.pack("<Q", counter))
        p.keys.counter += 1
        self.tx += len(payload)
        p.tx += len(payload)
        self._send_raw(hdr + ct, p.ep)
        return True

    def _on_data(self, data, addr):
        if len(data) < 32:
            return
        ridx = struct.unpack("<I", data[4:8])[0]
        p = self.byidx.get(ridx)
        if p is None or p.keys is None:
            return
        counter = struct.unpack("<Q", data[8:16])[0]
        nonce = b"\x00" * 4 + struct.pack("<Q", counter)
        try:
            plain = unseal(p.keys.recv, data[16:], b"", nonce)
        except Exception:
            return
        if not p.keys.accept(counter):
            return
        now = time.time()
        p.last_rx = now
        p.ep = addr                    # a peer that moved (new router, new network)
        self.rx += len(plain)
        p.rx += len(plain)
        if not plain:
            return                     # keepalive
        if plain[:4] == ANSWER and len(plain) >= 12:
            ts = struct.unpack("<d", plain[4:12])[0]
            p.acked += 1
            if 0 <= now - ts < 5:
                rtt = (now - ts) * 1000
                p.rtt = rtt if p.rtt is None else p.rtt * 0.7 + rtt * 0.3
            return
        if plain[:4] == QUERY and len(plain) >= 12:
            self.send_to(p, ANSWER + plain[4:12])
            return
        if len(plain) < 20 or plain[0] >> 4 != 4:
            return
        n = struct.unpack("!H", plain[2:4])[0]
        if 20 <= n <= len(plain) and self.tun is not None:
            self.tun.write(plain[:n])

    # ------------------------------------------------------------------ tun in
    def send_packet(self, pkt):
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            return
        dst = socket.inet_ntoa(pkt[16:20])
        p = self.byvip.get(dst)
        if p is not None:
            self.send_to(p, pkt)
            return
        if dst == "255.255.255.255" or pkt[16] >= 224 or dst.endswith(".255"):
            for p in list(self.peers.values()):     # a broadcast goes to the whole room
                self.send_to(p, pkt)

    # ------------------------------------------------------------------ loops
    def _recv_loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if not self.running:
                    return
                time.sleep(0.2)
                continue
            try:
                if data in (b"V42OK", b"V42BAD"):    # the address service's own answers
                    if self.notice:
                        self.notice(data)
                    continue
                kind = data[0] if data else 0
                if kind == 1:
                    self._on_init(data, addr)
                elif kind == 2:
                    self._on_resp(data, addr)
                elif kind == 4:
                    self._on_data(data, addr)
            except Exception:
                pass

    def _tick_loop(self):
        while self.running:
            now = time.time()
            for p in list(self.peers.values()):
                if not p.cands:
                    continue
                due = p.keys is None or now - p.keys.created > REKEY_SECONDS
                if p.uid > self.uid:      # the lower id starts a handshake, the other answers
                    if p.keys is None:
                        due = due and now - p.seen_at > 6
                    else:
                        due = due and now - p.keys.created > REKEY_SECONDS + 5
                if due and now - p.hs_time >= HANDSHAKE_RETRY:
                    msg = self._init_msg(p)
                    for ep in p.cands[:4]:
                        self._send_raw(msg, ep)
                    p.hs_time = now
                if p.keys is not None:
                    if now - p.last_keepalive >= KEEPALIVE_SECONDS:
                        p.last_keepalive = now
                        self.send_to(p, b"")
                    if now - p.next_rtt >= RTT_SECONDS:
                        p.next_rtt = now + RTT_SECONDS
                        p.sent += 1
                        self.send_to(p, QUERY + struct.pack("<d", now))
                        if p.sent >= 15:
                            p.loss = 100.0 * (1 - p.acked / p.sent)
                            p.sent = p.acked = 0
            time.sleep(0.2)
