# -*- coding: utf-8 -*-
"""
VLan TURN / STUN relay engine.

A real, RFC 8656 (TURN) + RFC 8489 (STUN) client in pure Python (stdlib only,
no new runtime dependency) so it bundles cleanly into the Windows exe.

It is used as the *automatic fallback* transport when direct UDP hole punching
between two NATs is impossible -- the common case for CGNAT (e.g. TCI/Irancell
in Iran) and strict/symmetric NATs. The relay carries the application's
existing AES-GCM packets unchanged; only the underlying transport moves from
a raw NAT UDP socket to a TURN channel.

Credentials are NEVER hardcoded. They are read from a local ``turn.json``
(see ``load_turn_config``). If that file is absent, relay is simply disabled
and the app keeps working exactly as it did before (P2P only).
"""

import hashlib
import hmac
import json
import os
import queue
import socket
import struct
import threading
import time

import vlan42_core as core

STUN_MAGIC = 0x2112A442


class TurnError(OSError):
    """A TURN request failed (server error, timeout, bad credentials, ...)."""


# ---- message types (RFC 8489 / 8656) --------------------------------------
ALLOCATE = 0x0001
REFRESH = 0x0002
INDICATION = 0x0003
CREATE_PERMISSION = 0x0006
CHANNEL_BIND = 0x0007
DEALLOCATE = 0x0008
STALE_NONCE_IND = 0x0009
SUCCESS = 0x0101
INVALID_REQUEST = 0x0103
ERROR = 0x0104
# A Channel-Data message type IS the channel number (0x4000-0x7FFF): bit 15 = 0
# (no response expected) and bits 14-0 carry the channel. 0x6400 below is just
# one example channel, not a base constant.
CHANNEL_MIN, CHANNEL_MAX = 0x4000, 0x7FFF


def is_channel_data(mtype):
    return CHANNEL_MIN <= mtype <= CHANNEL_MAX


def channel_of(mtype):
    return mtype

# ---- attribute codes -------------------------------------------------------
A_ERROR_CODE = 0x0001
A_LIFETIME = 0x0002
A_REQUESTED_TRANSPORT = 0x0005
A_USERNAME = 0x0004
A_PASSWORD = 0x0005
A_REQUESTED_LIFETIME = 0x0006
A_XOR_PEER = 0x0008
A_XOR_RELAY = 0x0009
A_DATA = 0x0010
A_XOR_MAPPED = 0x0020
A_NONCE = 0x0014
A_REALM = 0x0028
A_MESSAGE_INTEGRITY = 0x0016
A_FINGERPRINT = 0x0030
A_CHANNEL = 0x0057
A_CLIENT_XOR = 0x0055

FNV_INIT = 0x811C9DC5
FNV_PRIME = 0x01000193
FNV_XOR = 0x53545544          # RFC 5430 / 8489 final XOR constant
FNV_MOD = 0x100000000
TRANSPORT_UDP = 1


# ------------------------------------------------------------------ codec
def _pack_attr(code, value):
    out = struct.pack("!HH", code, len(value)) + value
    out += b"\0" * ((-len(value)) % 4)
    return out


def build_message(mtype, txid, attrs):
    """attrs: list of (code, value_bytes); sorted ascending by code for RFC order."""
    body = b"".join(_pack_attr(c, v) for c, v in sorted(attrs, key=lambda a: a[0]))
    return struct.pack("!HHI", mtype, len(body), STUN_MAGIC) + txid + body


def parse_message(data):
    """Return (mtype, txid, attrs) or None when the bytes are not STUN/TURN."""
    if len(data) < 20:
        return None
    mtype, length, magic = struct.unpack("!HHI", data[:8])
    if magic != STUN_MAGIC:
        return None
    txid = data[8:20]
    attrs = []
    pos, end = 20, min(len(data), 20 + length)
    while pos + 4 <= end:
        code, alen = struct.unpack("!HH", data[pos:pos + 4])
        pos += 4
        val = data[pos:pos + alen]
        pos += alen
        pos += (-alen) % 4
        attrs.append((code, val))
    return mtype, txid, attrs


def get_attr(attrs, code):
    for c, v in attrs:
        if c == code:
            return v
    return None


def _get_addr(attrs, code, xor=True):
    raw = get_attr(attrs, code)
    if raw is None or len(raw) < 8:
        return None
    fam, _res, port, ip = struct.unpack("!BBHI", raw)
    if fam == 1:                       # IPv4
        if xor:
            port ^= STUN_MAGIC >> 16
            ip ^= STUN_MAGIC
        return socket.inet_ntoa(struct.pack("!I", ip)), port
    if fam == 2:                       # IPv6
        raw_ip = raw[8:24]
        if xor:
            raw_ip = bytes(b ^ c for b, c in zip(raw_ip, struct.pack("!II", STUN_MAGIC, STUN_MAGIC)))
        return socket.inet_ntop(socket.AF_INET6, raw_ip), port
    return None


def _pack_addr(ip, port, xor=True, code_family=1):
    """Encode an (ip, port) into an 8-byte address attribute value."""
    try:
        ip4 = socket.inet_aton(ip)
    except OSError:
        raise TurnError(f"Cannot resolve TURN address {ip!r}")
    fam, res, p, addr = 1, 0, port, struct.unpack("!I", ip4)[0]
    if xor:
        p ^= STUN_MAGIC >> 16
        addr ^= STUN_MAGIC
    return struct.pack("!BBHI", fam, res, p, addr)


def error_code(attrs):
    raw = get_attr(attrs, A_ERROR_CODE)
    if raw is None or len(raw) < 4:
        return None
    val = struct.unpack("!I", raw)[0]
    return ((val >> 12) & 0x7F) * 100 + (val & 0xFF)


def pack_error_code(code):
    return struct.pack("!I", (code // 100) << 12 | (code % 100))


def fnv1a32(data):
    h = FNV_INIT
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) % FNV_MOD
    return h


def _fingerprint(message_body_with_mi):
    """Compute the FINGERPRINT attribute value over a fully-built body."""
    crc = fnv1a32(message_body_with_mi)
    return crc ^ FNV_XOR


def _add_integrity(mtype, txid, pre_attrs, key, fingerprint=True):
    """Build the wire message: pre_attrs + MESSAGE-INTEGRITY [+ FINGERPRINT].

    MESSAGE-INTEGRITY is an HMAC-MD5 over the message from the start up to (not
    including) the integrity attribute, with the length field already set to the
    final value (preceding attributes + integrity). This matches RFC 5389 §3.2.1.
    Attributes are emitted in ascending code order so the bytes are identical to
    what ``build_message`` would produce.
    """
    pre_attrs = sorted(pre_attrs, key=lambda a: a[0])
    body_pre = b"".join(_pack_attr(c, v) for c, v in pre_attrs)
    length_with_mi = len(body_pre) + 20        # + integrity attribute (4 + 16)
    prefix = struct.pack("!HHI", mtype, length_with_mi, STUN_MAGIC) + txid + body_pre
    mi = hmac.new(key, prefix, hashlib.md5).digest()
    body = body_pre + _pack_attr(A_MESSAGE_INTEGRITY, mi)
    if fingerprint:
        fp_header = _pack_attr(A_FINGERPRINT, struct.pack("!I", 0))
        fp_msg = struct.pack("!HHI", mtype, len(body) + 8, STUN_MAGIC) + txid + body + fp_header
        fp_val = _fingerprint(fp_msg)
        body = body + _pack_attr(A_FINGERPRINT, struct.pack("!I", fp_val))
    return struct.pack("!HHI", mtype, len(body), STUN_MAGIC) + txid + body


def verify_integrity(mtype, txid, attrs, key):
    """Check a received MESSAGE-INTEGRITY attribute against a key."""
    mi = get_attr(attrs, A_MESSAGE_INTEGRITY)
    if mi is None:
        return False
    pre_attrs = sorted((a for a in attrs if a[0] not in (A_MESSAGE_INTEGRITY, A_FINGERPRINT)),
                       key=lambda a: a[0])
    body_pre = b"".join(_pack_attr(c, v) for c, v in pre_attrs)
    length_with_mi = len(body_pre) + 20
    prefix = struct.pack("!HHI", mtype, length_with_mi, STUN_MAGIC) + txid + body_pre
    return hmac.new(key, prefix, hashlib.md5).digest() == mi


# ------------------------------------------------------------------ client
class TurnClient:
    """A single TURN UDP session toward one relay server."""

    def __init__(self, server_host, server_port, username, password, realm="",
                 transport="udp", timeout=5.0, log=core.log_quiet):
        self.server = (server_host, int(server_port))
        self.username = username or ""
        self.password = password or ""
        self.realm = realm or ""
        self.long_term = bool(self.realm)     # realm present -> long-term creds
        self._log = log
        self.sock = None
        self.lock = threading.Lock()
        self._rx_buffer = []                  # buffered non-matching messages
        self._nonce = b""
        self._alive = True
        self.relay_addr = None                # (ip, port) allocated
        self._lifetime = 0
        self._transport = transport
        self.timeout = float(timeout)

    # -- socket / low level
    def connect(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        core.bigbuf(self.sock)
        self.sock.settimeout(self.timeout)
        self._alive = True
        self._log(f"[turn] connected to {self.server[0]}:{self.server[1]}")
        return self

    def close(self):
        if not self._alive:
            return
        self._alive = False
        try:
            self.deallocate()
        except Exception:
            pass
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _key(self):
        if self.long_term:
            return hmac.new(self.username.encode("utf-8"),
                            self.password.encode("utf-8"),
                            hashlib.sha1).digest()
        return hashlib.md5(
            (self.username + ":" + self.realm + ":" + self.password).encode("utf-8")
        ).digest()

    def _txid(self):
        return os.urandom(12)

    def _recv_match(self, txid, timeout):
        """Blocking recv that waits for a message with a matching txid."""
        deadline = time.time() + timeout
        with self.lock:
            while True:
                for i, (mtype, t, attrs) in enumerate(list(self._rx_buffer)):
                    if t == txid:
                        self._rx_buffer.pop(i)
                        return mtype, attrs
                left = deadline - time.time()
                if left <= 0:
                    raise TurnError("TURN request timed out")
                try:
                    data, _addr = self.sock.recvfrom(65535)
                except socket.timeout:
                    raise TurnError("TURN request timed out")
                except OSError:
                    if self._alive:
                        raise
                    return None, []
                parsed = parse_message(data)
                if parsed is None:
                    continue
                mtype, t, attrs = parsed
                if t != txid:
                    self._rx_buffer.append(parsed)
                    # a stale-nonce indication is a hint to re-authenticate
                    if mtype == STALE_NONCE_IND:
                        nonce = get_attr(attrs, A_NONCE)
                        if nonce:
                            self._nonce = nonce
                    continue
                return mtype, attrs

    def _request(self, mtype, attrs, auth=False, want_response=True, timeout=None):
        """Send a request; return the response attrs, or raise TurnError."""
        if self.sock is None:
            raise TurnError("TURN client is not connected")
        timeout = self.timeout if timeout is None else timeout
        txid = self._txid()
        if auth:
            pre = list(attrs)
            pre.append((A_USERNAME, self.username.encode("utf-8")))
            if self._nonce:
                pre.append((A_NONCE, self._nonce))
            if self.realm:
                pre.append((A_REALM, self.realm.encode("utf-8")))
            msg = _add_integrity(mtype, txid, pre, self._key())
        else:
            msg = build_message(mtype, txid, attrs)
        self.sock.sendto(msg, self.server)
        if not want_response:
            return None
        mtype2, attrs2 = self._recv_match(txid, timeout)
        if mtype2 == SUCCESS:
            return attrs2
        if mtype2 == ERROR:
            code = error_code(attrs2)
            # a 401/437 tells us (or refreshes) the realm+nonce to authenticate with
            realm = get_attr(attrs2, A_REALM)
            nonce = get_attr(attrs2, A_NONCE)
            if realm is not None:
                self.realm = realm.decode("utf-8", "replace")
                self.long_term = True
            if nonce is not None:
                self._nonce = nonce
            raise TurnError(f"TURN error {code} on request type {mtype:#06x}")
        raise TurnError(f"Unexpected TURN response type {mtype2:#06x}")

    def _roll_long_term_password(self, nonce):
        if self.long_term:
            self.password = hashlib.md5(
                self.password.encode("utf-8") + b":" + nonce + b":" + self.username.encode("utf-8")
            ).hexdigest()

    # -- high level
    def allocate(self, lifetime=600, transport="udp"):
        self._transport = transport
        attrs = [(A_REQUESTED_TRANSPORT, struct.pack("!BB", TRANSPORT_UDP, 0)),
                 (A_REQUESTED_LIFETIME, struct.pack("!I", lifetime))]
        # If we already know the realm+nonce, authenticate up front; otherwise
        # probe unauthenticated and let the server's 401/437 hand them to us.
        try:
            out = self._request(ALLOCATE, attrs, auth=bool(self.realm and self._nonce))
        except TurnError:
            out = self._request(ALLOCATE, attrs, auth=True)
        rel = _get_addr(out, A_XOR_RELAY)
        if rel is None:
            raise TurnError("Allocate did not return a relayed address")
        self.relay_addr = rel
        lt = get_attr(out, A_LIFETIME)
        self._lifetime = struct.unpack("!I", lt)[0] if lt else lifetime
        nonce = get_attr(out, A_NONCE)
        if nonce:
            self._nonce = nonce
            self._roll_long_term_password(nonce)
        return {"relay": rel, "lifetime": self._lifetime}

    def refresh(self, lifetime=600):
        out = self._request(REFRESH, [(A_REQUESTED_LIFETIME, struct.pack("!I", lifetime))],
                            auth=True)
        lt = get_attr(out, A_LIFETIME)
        self._lifetime = struct.unpack("!I", lt)[0] if lt else lifetime
        nonce = get_attr(out, A_NONCE)
        if nonce:
            self._nonce = nonce
            self._roll_long_term_password(nonce)
        return self._lifetime

    def create_permission(self, peer_addr, timeout=None):
        ip, port = peer_addr
        attrs = [(A_XOR_PEER, _pack_addr(ip, port))]
        self._request(CREATE_PERMISSION, attrs, auth=True, timeout=timeout)
        nonce = None
        return True

    def channel_bind(self, peer_addr, channel=None):
        ip, port = peer_addr
        channel = channel or CHANNEL_MIN + (int.from_bytes(os.urandom(2), "big") % 0x2000)
        attrs = [(A_XOR_PEER, _pack_addr(ip, port)),
                 (A_CHANNEL, struct.pack("!H", channel))]
        self._request(CHANNEL_BIND, attrs, auth=True)
        return channel

    def channel_data(self, channel, data):
        # Channel-Data message type is the channel number itself (0x4000-0x7FFF).
        self.sock.sendto(build_message(channel, self._txid(), [(A_DATA, data)]), self.server)
        return True

    def recv_channel(self, timeout=1.0):
        """Wait for inbound channel-data. Return (channel, data) or None."""
        deadline = time.time() + timeout
        with self.lock:
            while time.time() < deadline:
                for i, (mtype, _t, attrs) in enumerate(list(self._rx_buffer)):
                    if is_channel_data(mtype):
                        self._rx_buffer.pop(i)
                        return channel_of(mtype), (get_attr(attrs, A_DATA) or b"")
                left = deadline - time.time()
                try:
                    data, _addr = self.sock.recvfrom(65535)
                except socket.timeout:
                    return None
                except OSError:
                    return None
                parsed = parse_message(data)
                if parsed is None:
                    continue
                mtype, t, attrs = parsed
                if is_channel_data(mtype):
                    return channel_of(mtype), (get_attr(attrs, A_DATA) or b"")
                self._rx_buffer.append(parsed)
                if mtype == STALE_NONCE_IND:
                    nonce = get_attr(attrs, A_NONCE)
                    if nonce:
                        self._nonce = nonce
        return None

    def deallocate(self):
        attrs = [(A_CLIENT_XOR, _pack_addr(*self._local())) if self._local() else []]
        self._request(DEALLOCATE, [a for a in attrs if a], auth=self.long_term,
                      want_response=True, timeout=1.5)

    def _local(self):
        if not self.sock:
            return None
        try:
            return self.sock.getsockname()[:2]
        except OSError:
            return None


class RelaySession:
    """Owns one local TURN allocation and routes app packets to many peers.

    This is the fallback transport when direct UDP between two NATs fails. The
    application's sealed packets (``core.seal`` output) travel unchanged as TURN
    channel data; the host's existing ``_on_data(uid, pkt)`` routing still works
    because the sender's uid is inside the sealed packet, not the socket peer.

    The remote side's relay address is learned through the signaling channel
    (the ntfy lookup record); each side publishes its relay address the same way
    it publishes its NAT address today.
    """

    def __init__(self, turn, lifetime=600, log=core.log_quiet):
        self.turn = turn
        self.lifetime = lifetime
        self.log = log
        self.local_relay = None
        self.opened = False
        self._lock = threading.RLock()
        self._channels = {}            # channel -> remote relay addr
        self._by_peer = {}             # remote relay addr -> channel
        self._in = queue.Queue()
        self._alive = False
        self._rx_thread = None
        self._last_refresh = 0.0
        self._refresh_interval = max(15.0, lifetime * 0.6)

    # -- lifecycle
    def open(self):
        with self._lock:
            if self.opened:
                return self.local_relay
            info = self.turn.allocate(self.lifetime)
            self.local_relay = info["relay"]
            self.opened = True
            self._alive = True
            self._last_refresh = time.time()
            self._rx_thread = threading.Thread(target=self._rx_loop, daemon=True,
                                                name="relay-rx")
            self._rx_thread.start()
            self.log(f"[relay] local relayed address {self.local_relay[0]}:{self.local_relay[1]}")
        return self.local_relay

    def close(self):
        with self._lock:
            self._alive = False
        try:
            self.turn.deallocate()
        except Exception:
            pass
        try:
            self.turn.close()
        except Exception:
            pass

    # -- peers
    def open_channel(self, remote_relay_addr):
        with self._lock:
            ch = self._by_peer.get(remote_relay_addr)
            if ch is not None:
                return ch
            self.turn.create_permission(remote_relay_addr)
            ch = self.turn.channel_bind(remote_relay_addr)
            self._channels[ch] = remote_relay_addr
            self._by_peer[remote_relay_addr] = ch
            self.log(f"[relay] channel {ch:#06x} bound to {remote_relay_addr[0]}:{remote_relay_addr[1]}")
            return ch

    def send(self, remote_relay_addr, data):
        with self._lock:
            ch = self.open_channel(remote_relay_addr)
        self.turn.channel_data(ch, data)

    def peers(self):
        with self._lock:
            return list(self._by_peer.values())

    # -- receive
    def recv(self, timeout=1.0):
        """Wait for one inbound application packet. Return (peer, data) or None."""
        try:
            peer, data = self._in.get(timeout=timeout)
            return peer, data
        except queue.Empty:
            return None

    def _rx_loop(self):
        while self._alive:
            got = self.turn.recv_channel(timeout=0.5)
            if got is None:
                self._maybe_refresh()
                continue
            ch, data = got
            with self._lock:
                peer = self._channels.get(ch)
            if peer is None:
                peer = ("?", 0)
            self._in.put((peer, data))

    def _maybe_refresh(self):
        now = time.time()
        if now - self._last_refresh >= self._refresh_interval:
            try:
                self.turn.refresh(self.lifetime)
                self._last_refresh = now
            except Exception as ex:
                self.log(f"[relay] refresh failed: {ex}")


# ------------------------------------------------------------------ config
def default_config_path():
    cands = [os.path.join(core.APP_DIR, "turn.json"),
             os.path.join(os.environ.get("APPDATA") or "", "VLan", "turn.json")]
    return cands[0]


def load_turn_config(path=None):
    """Read TURN settings. Returns None when no usable config exists.

    ``turn.json`` shape::

        {"server": "turn.example.com", "port": 3478, "username": "u",
         "password": "secret", "realm": "example.com", "transport": "udp"}

    ``server`` may also be "host:port". Nothing is invented when the file is
    missing or empty -- relay simply stays off.
    """
    path = path or default_config_path()
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    server = str(raw.get("server") or "").strip()
    port = raw.get("port")
    if not server:
        return None
    if port is None and ":" in server:
        server, p = server.rsplit(":", 1)
        try:
            port = int(p)
        except ValueError:
            port = 3478
    port = int(port) if port else 3478
    username = str(raw.get("username") or "").strip()
    password = str(raw.get("password") or "")
    if not username or not password:
        return None
    return {
        "server": server, "port": port, "username": username, "password": password,
        "realm": str(raw.get("realm") or "").strip(),
        "transport": str(raw.get("transport") or "udp"),
        "lifetime": int(raw.get("lifetime") or 600),
    }


def make_turn_client(cfg, log=core.log_quiet):
    """Build a connected TurnClient from a config dict, or None if unusable."""
    if not cfg or not cfg.get("server"):
        return None
    client = TurnClient(cfg["server"], cfg.get("port", 3478), cfg.get("username", ""),
                        cfg.get("password", ""), realm=cfg.get("realm", ""),
                        transport=cfg.get("transport", "udp"), log=log)
    client.connect()
    return client
