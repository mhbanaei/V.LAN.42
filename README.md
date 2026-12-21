# VLan

Create a real virtual LAN with your friends over the internet - without a VPS,
backend or central account server.

One player creates the room and becomes the **Host**. The host runs the room
inside its own Windows PC: membership, virtual IP allocation (`10.42.0.x/24`),
Wintun adapter and packet forwarding all happen on the host. Every other player
joins with the invitation code and connects directly to the host over an
encrypted UDP tunnel.

* **coded by Hossein & Erfan**
* https://github.com/mhbanaei

---

## How it works

```
Client A  <--- encrypted UDP --->  HOST (room server + Wintun)  <--- encrypted UDP --->  Client B
                                        |
                                    game on host
```

* **Host** - creates room ID, room key and invitation code, assigns each member
  a unique virtual IP, forwards unicast packets only to the target device,
  forwards broadcast/multicast to every member, and gives its own game access to
  the virtual LAN.
* **Clients** - connect directly to the host, receive a virtual IP, and send all
  virtual LAN packets through the host.
* **No server** - the host answers room-code discovery requests on the local
  network and shares the encrypted room details directly. There is no global
  room list and no VPS relay.
* **Encryption** - every control and data packet uses AES-GCM with the room key.
* **NAT traversal** - the host uses STUN (only for address discovery) on the
  room UDP socket to learn its public IP:port. The public endpoint is placed in
  the invitation code. Game traffic never touches the STUN server.
* **Virtual adapter** - Wintun creates a layer-3 adapter. Windows routes the
  `10.42.0.0/24` subnet through it, so LAN discovery and multiplayer games work
  normally. Packet forwarding is IPv4-based, which is what Wintun supports.

### Limits to know

* The 5-letter room code works on the same local network (UDP broadcast
  discovery) and across the internet. While a room is open, the host publishes
  its room details (public endpoint found with STUN, room key, room name) every
  30 seconds under a hashed topic on the public `ntfy.sh` service; the joining
  PC reads that record after local discovery gets no answer. The long `V42-...`
  invite (still accepted by the Join field) also carries the same details
  directly. Anyone who knows the 5-letter code can read the room record, so
  treat the code as the room secret. If the host's network blocks inbound UDP
  or uses symmetric NAT, forward UDP port `42420` on the host router.
* **Automatic connection engine** - the host and every client use public MQTT
  brokers (TCP 1883) for encrypted presence messages and port prediction, like
  P2P LAN. The host tries to open its UDP port with UPnP, NAT-PMP or PCP, and
  sends hole-punch packets to every waiting client (including a predicted port
  range when symmetric NAT is detected).
* When UDP cannot get through on both sides (CGNAT or symmetric NAT), the
  connection falls back to the encrypted MQTT relay automatically. It is slower
  than a direct UDP link, but it works behind any NAT that allows outbound TCP
  port 1883.
* Cone NATs work with STUN discovery. Symmetric NAT or a firewall that blocks
  inbound UDP needs one UDP port forwarded on the host's router.
* The host machine carries all traffic between clients. Its upload bandwidth and
  CPU grow with the number of players and traffic.
* **TURN relay fallback** - when both hosts are behind restrictive NATs (e.g.
  CGNAT, symmetric NAT, TCI/Irancell in Iran), direct UDP hole punching may
  fail. The app can fall back to a TURN relay (RFC 8656): a relay server that
  shuttles sealed AES-GCM packets between peers. A local ``turn.json`` file
  (``%APPDATA%/V LAN 42/turn.json`` or next to the exe) must contain a
  reachable relay server, username, and password. If the file is absent the relay
  stays off and the app keeps working as before (P2P only). The TURN engine is
  pure‑Python, bundles into the exe, and never hardcodes public servers or
  permanent credentials. See the [TURN setup section](#turn-relay-setup) below.

---

## Using the app

The interface is in English and has three screens: Home, Room Setup and
Active Room.

1. Run `VLan.exe` as Administrator (needed for the Wintun adapter and
   firewall rules).
2. **Home** - type your username (saved locally), then pick **Create Room** or
   **Join Room**.
3. **Room Setup** - on the **CREATE ROOM** tab, set a Room Name, an optional
   Room Password and the **Enable Broadcast Discovery (UDP)** switch, then click
   **Create & Host Room**. The room starts, the virtual IP `10.42.0.1` is
   assigned to the host, and a 5-letter room code appears.
4. **Join Existing Room** - type the 5-letter code (or paste the long `V42-...`
   invite) and click **Join Room**. The app finds the host automatically on the
   local network when broadcast discovery is enabled. No server address or
   network configuration is needed.
5. Every player receives a virtual IP (`10.42.0.2`, `.3`, ...). Open a LAN game
   and it sees the other players on the virtual LAN.
6. **Active Room** - shows the room title, room ID with Copy, subnet, four stat
   cards (Virtual Network, Host IP, MTU, Encryption), the players table
   (virtual IP, ping, status, Kick), the Network Topology view, diagnostics,
   the event log and the bottom button Stop Hosting / Leave Room (Leave Room
   for clients). Click any virtual IP in the players table to copy it.
7. Minimize or close the window to hide the app in the Windows tray. The room
   stays online. Click the tray icon to open the window again, or use the tray
   menu **Exit Application** to close the room and quit. Only one copy of the
   app can run; starting it again brings the open window back from the tray.
8. The third icon on the left sidebar (**▤**) opens the **Activity Log** page.
   It shows lookup, publish, hole-punch and join steps. Click **Copy Log** and
   send the text to debug a connection problem.

When the host closes the app or the room, all clients are told the room is
closed. Clients can reconnect with the same identity token and get their old
virtual IP back while the host still remembers them (two minutes after a
timeout).

---

## Files

| file | role |
|---|---|
| `vlan42_core.py` | host room, client, UDP tunnel, IP allocation, forwarding, STUN, MQTT signaling/relay, Wintun, firewall |
| `vlan42_sig.py` | MQTT presence + relay channel, UPnP / NAT-PMP / PCP port mapping |
| `vlan42_app.py` | Home, Room Setup and Active Room UI (English), player list, topology, diagnostics, logs |
| `wintun.dll` | virtual network adapter driver (bundled in the exe) |
| `VLan.spec`, `build_exe.bat` | one-file exe build |
| `_test/test_hostlan.py` | automated host-based networking tests |

### Tests

```
python _test/test_hostlan.py
python _test/test_ui_messages.py
```

`test_hostlan.py` runs a real host and clients over UDP on loopback with a fake
adapter. It checks invite handling, unique virtual IP assignment, unicast
forwarding, host-to-client forwarding, broadcast and multicast forwarding,
source-IP spoof rejection, reconnect with the same IP, kick, password change, IP
release, host shutdown, firewall and adapter setup commands, and automatic
reconnect after a hard host crash.

`test_ui_messages.py` checks the fixed window size, the Room Setup fields
(room name, optional password, broadcast discovery switch), the 5-letter room
code, the stable diagnostics panel, UI messages for a wrong code, lost host
connection, successful reconnect, connection error, host closing the room, and
tray behaviour.

### Build

Run `build_exe.bat` as Administrator on Windows. The result is
`dist\VLan.exe`. `wintun.dll` is bundled inside the executable.

### TURN relay setup

For CGNAT / symmetric-NAT scenarios (e.g. users on TCI or Irancell in Iran)
where direct UDP hole punching cannot establish a path, the app can use a
TURN relay (RFC 8656) as a fallback transport.

1. **Create a `turn.json` file** in one of these locations:
   - Next to the executable (same directory as `VLan.exe`)
   - `%APPDATA%/V LAN 42/turn.json` (e.g. `C:\Users\<you>\AppData\Roaming\V LAN 42\turn.json`)

2. **`turn.json` schema** (JSON):

   ```json
   {
     "server": "turn.example.com",   // or "host:port" for a specific port
     "port": 3478,                   // omitted if server already contains port
     "username": "myuser",
     "password": "mypassword",
     "realm": "example.com",         // empty "" = temporary credentials (default)
     "transport": "udp",             // "udp" or "tcp"
     "lifetime": 600                 // seconds (default 600)
   }
   ```

   - If `"realm"` is omitted or empty, the client uses temporary (short‑term)
     credentials: the integrity key is `md5("username::password")`.
   - If `"realm"` is present, long‑term credentials are used: the key is
     `HMAC-SHA1(username, password)` and the password is rolled per RFC 5389 §4.3.

3. **The app reads the config** on startup via `load_turn_config()`. If the
   file is absent or incomplete (missing server/username/password), the relay
   stays disabled and the app works exactly as it did before (pure P2P).

4. **How it works** (high level):
   - The host creates a `RelaySession` that allocates a TURN channel.
   - The host's `invite_payload()` adds a `"relay": [ip, port]` field so
     joining clients know the host's relay address.
   - The client creates its own `RelaySession` and, when `relay_active()`,
     routes sealed AES‑GCM packets through the TURN channel instead of direct
     UDP. The relay transparently carries the app's existing encrypted packets;
     no changes to the game logic are needed.
   - Either side can deallocate the channel with the **Stop Hosting / Leave
     Room** action.

**Important**: Do not hardcode public TURN servers, fake relay addresses, or
permanent credentials in the code or logs. The relay is opt‑in, off by default,
and credentials are read from the local `turn.json` only.

---

### Troubleshooting

* **Connection problems** - open the **Activity Log** page from the left sidebar
  and click **Copy Log**. The log shows which lookup server answered, which one
  rejected the publish, and which host address the client tried.
* **"Could not reach the room lookup service"** - the PC cannot reach any of the
  public code-lookup servers. Check the internet connection (and any VPN/filter)
  and try again.
* **"Room with code ... was not found"** - the host must keep the room open and
  running. Each new room gets a new 5-letter code; use the current code shown in
  the host's app.
* **"Could not reach the host"** - the room was found on the internet, but the
  host's router blocked the direct UDP connection. The host sends a UDP packet to
  each waiting client to open its NAT (hole punching); keep both apps open for a
  few seconds. If the host's network uses a strict (symmetric) NAT, forward UDP
  port `42420` on the host's router to the host PC, or use the same Wi-Fi.
* **Direct connection with port forwarding** - on the host PC: open the router
  page (usually http://192.168.1.1), add a port forward rule for UDP port `42420`
  to the host PC's local IP (for example `192.168.1.100`). Then, in the host's
  room page, click **Set public address** in the **Direct connection** card and
  enter the public IP shown in the host Activity Log (for example
  `2.145.149.155`, or `2.145.149.155:50000` if the router uses a different
  external port). The host then publishes this address, and friends join with the
  same 5-letter code. If the router's WAN IP is not the same as the public IP in
  the log (for example it starts with `100.64.`), the ISP uses CGNAT and port
  forwarding cannot work.
* **"Cannot create Wintun adapter"** - start the app as Administrator.
* **Ping fails between two clients** - check that both players show **Connected**
  and have different virtual IPs. The built-in Network Diagnostics panel shows
  adapter, UDP, endpoint and forwarding status.
