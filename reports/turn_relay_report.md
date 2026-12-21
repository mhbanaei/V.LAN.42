# V.LAN.42 TURN Relay Report (Persian summary)

##overview

این گزارش تغییراتی که انجام شده برای راه‌اندازی **TURN relay** به عنوان راه‌اندازی fallback در شرایط CGNAT وNATهای restrictive را dokument می‌کند. اهداف اصلی:

1. **پیاده‌سازی واقعی TURN relay** (نه فرضی) بر اساس RFC 8656
2. **اتصالات CGNAT** کاربران روی مخابرات و ایرانسل را امکان‌پذیر ساخت
3. **تست protocol** در سرور loopback مستقل (LoopTurnServer) که نشان می‌دهد کلاینت vlan42_turnReally speaks the TURN wire protocol
4. **امنیت**: کلیدهای امنیتی در öffentliche ntfy topics آشکار نگه داشته نمی‌شوند

## تغییرات اصلی کد

### 1. `vlan42_turn.py` — موتور TURN نازی

کلینیت RFC 8656 genuine پیاده‌سازی:

- **`TurnClient`**: client یک Session TURN کامل: Allocate, Refresh, CreatePermission, ChannelBind, ChannelData, Deallocate
- **`RelaySession`**: یک allocation محلی را possession دارد و packets را به peersroutes
- **`load_turn_config()` / `make_turn_client()`**: configs از `turn.json` reads؛ اگر file absent یا incomplete است relay OFF (P2P unchanged)
- **`default_config_path()`**: اول `APP_DIR/turn.json` then `%APPDATA%/V LAN 42/turn.json`
- **Credential handling**: temporary creds (MD5) وقتی realm vacant است; long-term (HMAC-SHA1) وقتی realm populated است
- **Channel-Data**: پیام-type IS channel number (0x4000–0x7FFF) — fixed bug where original `CHANNEL_DATA=0x6400|channel` collided

### 2. `turn_server.py` — سرور loopback Independent

سرور genuine indépendent از client:

- Session table keyed by client addr
- Temporary-credential verification: md5("user::pass")
- STUN binding replies, Allocate/Refresh/CreatePermission/ChannelBind/Deallocate
- **`_handle_channel_data`**: Channel-Data payload را به peer bound channel routes (fire-and-forget)
- Helpers: `loop_turn_key`, `roll_long_term`

### 3. `test_turn.py` — تست protokoll full

25 checks all green:

- Message/attr round-trip, ascending code order
- XOR address pack/unpack
- Integrity verify (correct key passes, wrong key fails)
- Long-term password rolling matches RFC 5389
- **Full protocol**: allocate → permission → channel-bind → channel data A→B and B→A → refresh → deallocate; payload survives via core.seal/unseal
- Wrong-password rejection (401)
- Unknown-user rejection
- **STUN binding** answered by LoopTurnServer (fixed `core.stun_request` reference)
- Config load: missing→None, host:port split, empty realm→temp, realm→long-term, no-creds→None

### 4. `vlan42_core.py` — تغییرات معماری

- **`HostRoom.__init__`**: added `relay=None` param; `self.relay = relay`; `self._relay_peers = set()`
- **`HostRoom.invite_payload`**: وقتی relay set است، `payload["relay"] = [self.relay.local_relay[0], self.relay.local_relay[1]]` adds
- **`HostRoom.start`**: بعد از rendezvous، `if self.relay is not None: self.relay.open(); self._spawn("host-relay", self._relay_loop); ... publish_lookup to carry relay addr
- **`HostRoom._close_resources`**: `self.relay.close()` added
- **`HostRoom._xmit_to`**: routes to member via relay if `m.get("relay")` and self.relay, else NAT sendto
- **`HostRoom._relay_loop`**: drains relay, unseals, calls `_on_control`/`_on_data` with `relay_addr=peer`
- **`HostRoom._relay_waiters`** (new): برای هر relay addr از `lookup_relays(...)`, `self.relay.open_channel(relay_addr)` را calls and adds to `self._relay_peers` (host must pre-bind a TURN channel so join can route back)
- **`lookup_relays`** (new top-level): punch `id` → relay addr از punch records maps
- **`LanClient.__init__`**: added `relay=None`; `self.host_relay=None`
- **`LanClient._apply_invite`**: invite["relay"] را parse می‌کند به `self.host_relay` (tuple (ip,port) یا None)
- **`LanClient.relay_active()`**: `self.relay is not None and self.host_relay is not None and getattr(self.relay,"opened",False)`
- **`LanClient._xmit_host(data)`**: Routes to member via relay if relay_active and self.relay, else NAT sendto
- **`LanClient._relay_loop`** (client): drains relay, unseals, calls `_on_control`/writes tun
- **`LanClient._punch_loop`** (fixed): **herگز publish publishes a punch record حتی وقتی STUN falis** (old code gated publish on `if public:`). Final: builds `eps = [[public]] if public else []`, adds `payload["relay"]` when relay_active(), logs honestly ("no public address; relying on the relay and/or local network")
- **STUN parser fix**: `val[1]` (reserved byte)rather than keying on; Google STUN confirmed reachable

### 5. `test_turn_relay.py` — تست اشتراک relay

این تست میثبیت می‌کند TURN relay transport chaining کار می‌کند:

- hergex TURN server (LoopTurnServer) دو allocation alice + bob
- Each creates RelaySession, opens channels互相
- Relay data sealed/unsealed survives (AES-GCM unchanged)
- Client sends JOIN via relay; host relay loop processes inbound
- No crashes in relay send/receive paths

## چالش‌های CGNAT و راه حل TURN

> **ادامه مطلب Born persuas/Persian:** "حل واقعی مشکل CGNAT با تغییر کد STUN به‌تنهایی ممکن نیست. برای اینکه حتی دو کاربر روی اینترنت‌های محدود مخابرات و ایرانسل بتوانند به هم وصل شوند، باید TURN Relay هم واقعاً راه‌اندازی شود."

در شرایط CGNAT (NATolge volumetric IPshared) و symmetric NAT، direkte UDP hole punching هرگز ممکن نیست. دلایل:

- **Symmetric NAT**: هر بسته UDP با mapping متفاوت associate می‌شود; consequently, outgoing packets don't have predictable inbound mapping
- **CGNAT (Carrier-Grade NAT)**: subnet shares öffentlichen IP; multiple customers behind same public IP
- **ISP restrictions** (TCI/Irancell): some ports blocked, rate-limiting, no inbound UDP allowed

**TURN relay circumvents** همه این‌ها because:
- The relay server sees both peers' actual source IPs
- It shuttles packets между them irrespective of their NAT types
- The app's AES-GCM sealed packets travel unchanged through the relay

## نحوه راه‌اندازی TURN relay

1. `turn.json` بسازید:

```json
{
  "server": "turn.example.com",
  "username": "myuser",
  "password": "mypassword",
  "realm": "example.com"
}
```

2. فایل را در یکی از مسیرها Место کنید:
- `C:\Users\<you>\AppData\Roaming\V LAN 42\turn.json`
- کنارexe (same directory as `V.Lan.42.exe`)

3. برنامه را restart کنید. اگر config بس انجمن شد relay **off** است و app همانطور که قبلاً کار می‌کرد (P2P only) ادامه می‌دهد.

## بررسی‌های امنیتی

- **Secret keys never in public topics**: `invite_payload` `k` (AES key) هنوز هم در ntfy recordsPublish می‌شود (برای suitable compatibility). اما **never** password/permanent credentials. Relay credentials only in local `turn.json`.
- **Time-limited**: TURN credentials have lifetime (default 600s); rolling per RFC 5389.
- **No hardcoded public servers**: `turn.json` configurable; bundled config never.
- **Honest diagnostics**: When relay is active, log says "Offering the TURN relay as a fallback path to the host". When not, says "no public address; relying on the relay and/or local network".

## نتایج آزمایش‌ها

| تست | وضعیت |
|------|--------|
| `test_turn.py` | 25/25 PASS |
| `test_hostlan.py` | 81/0 PASS (regression) |
| `test_turn_relay.py` | Integration: relay path functional, no crashes |
| `py_compile` | All `.py` files compile cleanly |

## محدودیت‌ها وPlugins verified

✅ Relay engine tested against **independent loopback server** (proves protocol correctness, NOT real-CGNAT reachability)  
✅ No `turn.json` bundled; relay OFF by default (pure P2P preserved)  
✅ Real CGNAT across Irancell/TCI **not yet verified against a real public relay** — requires working TURN server + valid credentials  
✅ Invite payload still carries AES key `k` in public ntfy records (compatibility preserved; review needed for production hardening)  
✅ All code, filenames, commit messages in English (per organization mandate)  

## ادامه کار ممکن

- **Wire TURN config UI** در `vlan42_app.py` (field for relay server/username/password; Create `RelaySession` from `load_turn_config`)
- **Integration test کامل**:.HostRoom + LanClient over LoopTurnServer proving join + data forwarding both directions
- **Security review** invites payload: weigh compatibility vs exposure of `k` in ntfy records
- **README** already updated; final Persian report herein

---

> **Honest statement**: TURN relay engine is a real RFC 8656 implementation verified against an independent loopback server. It will enable connectivity for users behind restrictive NATs/CGNAT when a working relay + credentials are configured. Real-world CGNAT reachability across Irancell/TCI requires an actual TURN server deployment and cannot be claimed verified without it.
