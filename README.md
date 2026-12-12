# V.Lan.42

Play together over a virtual local network.

V.Lan.42 gives a small group of players one shared **virtual LAN** (`10.77.0.0/16`) even
though everybody sits at home. A game that only broadcasts on the local network finds the
other players.

**The game traffic never touches a server.** Every pair of players builds a direct
WireGuard tunnel between their two PCs, so the ping is the shortest path between them.
Your VPS holds only the database and the management: accounts, rooms, friends, and who
may use the program.

* ** coded by Hossein & Erfan **
* https://github.com/mhbanaei

---

## Who runs what

| | who | what |
|---|---|---|
| `vlan42_server.py` | the management team, on the VPS | accounts and rooms only - started with `start_server.bat` |
| `V.Lan.42.exe` / `vplan42.py` | the players | sign in with a username and a password, then talk to each other directly |

**Players never type a server address.** The address comes only from the team's
`vlan42_servers.txt` (default `v42.ir`) and is bundled into the client build. The login
and register forms ask for a username and a password and nothing else. If a player is
handed an address, it is a bug - report it.

---

## Running the server (the team)

1. Put `vlan42_server.py` and `start_server.bat` in one folder on the VPS.
2. Run **`start_server.bat` as Administrator** once, so it can add the firewall rules.
3. Keep the window open - that window *is* the server, and it answers the team's commands.

The script installs `cryptography`, opens TCP/UDP 4242 in the Windows firewall, writes
`vlan42_servers.txt` if it is missing, detects the public IP of the VPS and adds it to
that file as a fallback, then starts the server.

To use another address: `start_server.bat your-domain-or-ip`.

### Ports

Both directions must be open **twice** - inside Windows *and* in the security panel of
the hosting company:

| port | protocol | used for |
|---|---|---|
| 4242 | TCP | login, rooms, friends, chat (encrypted control channel) |
| 4242 | UDP | one small answer: "this is the address your router shows me" |

UDP is the one people forget. Without it players can log in and see the rooms, but
entering a room fails, because two players behind their routers cannot find each other.

### Files the server creates

| file | what it is |
|---|---|
| `vlan42_server.json` | ports, `udp_timeout`, the `invite_key` that mints invite codes and the `staff` list |
| `vlan42_data/db.sqlite` | accounts, rooms, friends, messages, per-day traffic |
| `vlan42_servers.txt` | the addresses clients try, in order - the team's file, not the players' |
| `vlan42_staff.key` | 32 random bytes written the first time the server runs - the management door |

`vlan42_server.json`, `vlan42_staff.key` and `vlan42_data/` hold live data, the invite key
and the way into the management console. **Do not commit them, and do not copy the key file
to a player's machine** - it is what makes the team the team.

### The management console

**Type them into the window that is running the server** - the one `start_server.bat`
opened. `python vlan42_server.py <words>` next to it works too, from any other window on
that machine.

```
status                  what is running right now
users                   every account: made, last seen, its PC, its rooms, its data
rooms                   every room: owner, members, who is in it now
traffic                 data moved by players (old records only - the game no longer passes here)
set admin <name>        let that account open the panel inside the app
remove admin <name>     take that right back
set limit <room> <n>    how many players a room may hold (2-64)
set room <room> <name>  give a room another name
remove room <room>      delete a room - nobody inherits it
enter room <room>       step into a room as management
help                    this list
```

Typed in the server's own window there is no password: whoever can type there owns the
machine. Over the network the same commands answer either to a stamp made from
`vlan42_staff.key` - that file lives on this server alone, and a stamp is worth one minute -
or to a connection already signed in as an account the team vouched for.

The same facts as a table inside the app: **Settings → Open the console**, which appears
only for an account the team vouched for. *Users / Rooms / Traffic*, a click on a column
header to sort, a box to search, the rooms each account holds listed in its line,
`Make team` / `Remove from team` on a user row, and on a room row its **name and ceiling
typed in the row** with *Save*, plus *Delete* - which asks "Sure?" first and only deletes
on the second click - and *Enter room*, which puts you inside that room the way
`enter room` does from the window. `set admin` opens that panel on the
account's screen the moment you type it - no signing out and back in for them, and
`remove admin` closes it the same way.

Entering a room as management is not a promotion the player can hand out. The server
attaches the connection to the room as an admin carrying one permission no tick in the
interface can set - `manage` - and that permission is only ever written by `enter room`,
which answers to the two doors below. Inside, their line reads **Management** in red where
a player's would read *Owner* or *Admin*, and every room action is theirs: kick, ban,
unban, limit, approve, invite. Nobody inside a room can grant it to themselves or to
another, because no room command writes it - only the console does.

---

## Running the client (the players)

Double-click `V.Lan.42.exe`. First launch asks for a username and a password; tick
*remember me* and the next launch goes straight in.

Inside the app:

* **Rooms** - the rooms you host or belong to, with a crown on the one you own. Up to
  **3 rooms per account**. Create a room by typing its name and pressing the dice for the
  password; the password is 32 characters from the operating system's entropy pool.
  Entering another room leaves the one you are in by itself - no *Leave room* first - and
  the room you already stand in shows **Open** instead of *Enter*, so a click there just
  takes you to its page.
* **Friends** - search by username, send a request, accept or ignore, open a private
  thread. A request or a message updates both sides the moment it lands, and a friend's
  words are heard as well: the message sound is `text.mp3` next to the app (bundled in the
  exe), and Settings → *Message sound* turns it off - off really means silence. Until you
  pick someone, the page is only the list; the chat column - and the drag line beside it -
  appear when a friend is chosen and go away with *Close chat*.
* **Room** - appears in the tab bar only while you are inside one. One clean card per
  player: status dot, name, their ping, and clicking the card copies their virtual IP.
  The list always reads from the top - owner, then admins, then members, each group in
  name order - whether the roster just changed, the tab just opened or the language just
  turned over, and the "waiting for your friends" line stays under it instead of pushing
  everybody down. The room stays attached to the server even when you are the only one
  inside, and it stays attached while you visit the other tabs - only *Leave room* or
  entering a different room lets it go. The buttons are pinned to the bottom of the
  column, so a short window shrinks the player list instead of swallowing them.
* **Logs** - everything the app has to say. Nothing is written to a `.log` file.
* **Settings** - English / فارسی, the message sound, and a card to change your own
  password. The current one is asked for, so a seat left unlocked is not a way in; the
  new one has to be at least 6 characters, every other session of the account is dropped,
  and *remember me* carries on with the new password. For the team, one more card:
  *Open the console*. The page scrolls, so no card is ever out of reach on a short window.

The name of the app is drawn once, in the top bar; a page header only says where you are -
at the corner reading starts from - and thanks the people whose support pays for the
servers, `reymit.ir/42level`, clickable, trailing behind it.

Nothing pops up over the window. A notice - a friend request, a message while you are on
another page, a guest knocking, an invite waiting on the host - is one thin line directly
under the tab bar, on the side the language is read from, with its own buttons when there
is something to answer. The tab it belongs to keeps its red number, so the news is still
there after the line fades, and a line that was waiting on something goes the moment that
thing is answered - being let in, or turned away, retires *Waiting for the host*.

Two columns that share a page - the friends list and its chat, the players and the room
chat - are split by a thin line you can drag, so a long username is read whole instead of
being cut off; the width is remembered while the app is open. Every box you can type in,
and every chat log you read, answers `Ctrl+C`, `Ctrl+V`, `Ctrl+X` and `Ctrl+A`, and a
right-click offers the same four as a menu.

A room does not die with its host. When the owner leaves, ownership moves to the
longest-serving admin and, if there is none, to any other member - so the room and its
chat survive however few players are left. Only an empty room is deleted.

### Roles and permissions

`Owner` → `Admin` → `Member`. Permissions are `kick`, `ban`, `unban`, `limit`, `approve`
and `invite`, and **every one of them belongs to one room only** - nothing is global and
no room borrows another room's rules.

* The owner sets the room's own **defaults per role** (admin panel → *Role defaults* →
  tick → *Save*). Out of the box a member may do nothing but play, and an admin may
  `kick`, `ban`, `unban` and `invite`. Inviting a friend into a room is therefore not
  something a plain member can do, and the owner can turn it on for members - or off for
  admins - for this room alone.
* The owner can also tick permissions **for one person** (admin panel → *Members* → the
  ticks under each name → *Apply*). A tick on a person outranks that role's default, in
  both directions: putting it on grants it, taking it off refuses it even when the room
  default says yes.
* A person with no ticks of their own always follows the room's current default, so
  changing the default afterwards still reaches everybody who was never ticked. Promoting
  somebody writes no ticks at all, for exactly that reason.
* Kicked players can be let back in; banned players cannot join until unbanned. New
  members wait for the host (or an admin with `approve`) before they are inside.
* The **Players** column leads with the ranks - owner at the top, then the admins, then
  the members, each group in name order. The roster key that decides whether the column
  is rebuilt carries every member's role, so the moment somebody is promoted or demoted
  the column reorders itself on the next state the server sends.
* A fourth rank exists but is never granted from inside a room: **Management**, shown in
  red on the player line of whoever entered through the console. It carries every
  permission of that room and nothing can tick it on or off - see the console above.

### Invites

An invite is a **sealed code**, not a link: `xxxx.xxxx.xxxx.xxxx...`

The VPS builds it from the room code and a fingerprint of the room password, encrypts it
with AES-256-GCM under the `invite_key` in `vlan42_server.json`, and hands out the
base64url result in dot groups. Nobody - including the player holding the code - can read
it or guess another one. Only the server opens it. Inside a room, **Copy invite code**
puts that code on the clipboard and answers with a green `Copied ✓` on the button itself,
the same way a player line does when it hands over an IP. Re-rolling the room password retires
every code already in circulation. Six wrong tries in ten minutes cool an account off for
two minutes, and every rejection says the same thing, so nothing leaks which part was
wrong.

`vlan42://join/<code>` is accepted too, for when somebody forwards a click - but the code
inside it is the same sealed token.

---

## Languages

The Settings tab switches the whole interface between English and Persian: the words are
translated, the layout mirrors (left becomes right), the notice line reads from the other
side, and Persian text is drawn in **Vazir** (falling back through `Vazirmatn`, `Vazir FD`,
`Noto Sans Arabic`, `Tahoma` - whatever is installed). The choice is remembered.

What the mirror covers, because a word that is not moved is a word that disappears:

* every page (including the Settings password card), every floating panel (admin, invite,
  the management console) and the notice line under the tabs;
* rows built *after* the switch - room rows, player cards, friend rows, a console table
  redrawn while it is open - caught by the slow pass in `tick()`;
* the inside of scroll lists (Rooms, Players, Friends, Admin panel, the console's tables):
  customtkinter builds them as a canvas holding a frame, and the frame's rows are mirrored
  while the canvas, the scrollbar and the caption are left exactly where customtkinter put
  them;
* grid columns *and* the column that stretches, so a mirrored row keeps its shape instead
  of opening a gap in the middle;
* the **order** inside a packed column: `pack` puts anything it re-packs at the end of its
  stack, so the mirror re-packs the whole group in the order the packer reports (`after=`
  chaining) instead of moving one widget at a time. The packer's order, not the order the
  widgets were born in - a caption built before any player would otherwise land above them;
* the words themselves: Tk has **no bidirectional reordering**. It lays a line's pieces
  down left to right in the order they are written and only turns the letters inside each
  piece. So `bidi()` hands a mixed Persian line over back to front - the piece a reader
  meets first is the one written last - which is why "sara · 10.77.0.7 · نقش: عضو" ends up
  with the name on the right, where Persian reading starts. A line that is all Persian is
  one piece and is left exactly as it is; a RIGHT-TO-LEFT MARK changes nothing in Tk and is
  only kept as a stamp that says "this line has already been written";
* log lines and system chat lines, which are plain text. A line said from a template is
  kept as *shape plus pieces*, so the whole log is told again in the language just picked
  instead of freezing in the words it happened to be written in - and copying it out gives
  the same sentences the screen shows. A player's own message is never rewritten.

The Persian is written the way people speak it, not the way a formal letter reads:
"از دوستت بخواه دوباره برات بفرسته", "رمز جدید باید حداقل ۶ کاراکتر باشه" - and the
spelling and half-spaces (‌) are the ones a Persian reader expects.

A language switch rebuilds the lists it can (rooms, players, friends, the log) *before*
mirroring, never after: mirroring a widget that is about to be destroyed leaves
customtkinter redrawing a canvas that is gone. Turning the language over moves about every
widget the app has, and over half a second of that is a scramble to watch, so the window
and its floating cards are faded out for the swap and come back once - the two languages
trade places instead of shuffling.

Only the geometry managers this app uses itself are touched (`_box`/`_glass` in
`vplan42.py`): a button's own label, an entry's own box, a segmented switch's own buttons
and a scroll list's own canvas and scrollbar belong to customtkinter and are never moved.

---

## Building the exe

```
build_exe.bat
```

Installs `pyinstaller customtkinter cryptography pillow`, bundles `V.Lan.42.ico`,
`text.mp3` and `wintun.dll` (each one only if it is next to the script) and produces a
single **`dist\V.Lan.42.exe`**. Ship that
file next to your `vlan42_servers.txt` if you change the addresses.

## Before you push

`.gitignore` keeps the live state out of the repository: the database, the configs
(`vlan42_server.json` holds the invite key, `vlan42_staff.key` the management door) and
anything ending in `.log`. Look at
`vlan42_servers.txt` before you commit it - it lists your real VPS addresses, and a public
repository publishes them to the world. `v42.ir` alone is usually enough.

`RTC/` is the copy that is safe to put on GitHub: the source (`vplan42.py`,
`vlan42_server.py`, `vlan42_wg.py`), `start_server.bat`, the build files, the icon, the
sound, the tests and this README. It holds no database, no key and no live config. When
the code changes, copy the same files into `RTC/` again - the two copies must stay
identical.

## Tests

Everything runs headless against the real server or the real window - no mocks for the
protocol:

```
python _test/test_rolling.py      # invite sealing, dice, join cooloff
python _test/test_client.py       # protocol, throw-away server on 45242: rooms, invites, the
                                  # machine cap, changing a password, the management console
python _test/test_enter_room.py   # joining, approval, roster, and one packet end to end
python _test/test_wg.py           # the WireGuard tunnel itself: handshake, packet, replay, latency
python _test/test_timeouts.py     # a silent peer is reported by the tunnel, not by the server
python _test/test_rooms_ui.py     # the landing room list
python _test/test_friends_pm.py   # requests, private messages, instant updates
python _test/test_ui_tabs.py      # the real window: tabs, cards, invites, panels, the tables
python _test/test_lang_ui.py      # English <-> Persian: words, geometry, font, mirrored tables
```

Run them one at a time - they share the config file and the test ports.

## Requirements

* Windows 10/11 (the virtual adapter uses WinTUN)
* Python 3.10+ with `cryptography`, `customtkinter`, `pillow`
* Server: nothing else - it is one file and one SQLite database

## Security notes

* The control channel is X25519 → HKDF-SHA256 → AES-256-GCM. There is no TLS anywhere.
* The tunnel between two players is the WireGuard protocol (`vlan42_wg.py`): X25519
  handshake, ChaCha20-Poly1305, BLAKE2s, and the room key is the pre-shared key. A
  handshake therefore completes only between two members of the same room, and the server
  never receives a game packet.
* Room passwords and account passwords are never stored in the clear.
* `vlan42_server.json` holds the invite key - treat it like a secret.
* **The VPS address never reaches a player.** `mask_net()` scrubs every host, IP and port
  the client knows (`learn_net()` collects them from `vlan42_servers.txt` and the built-in
  list) out of every log line, error card and diagnostics report, replacing it with
  "the network". Virtual room IPs (`10.77.0/16`) are left alone - those are the numbers
  players put into their game, and a click on a player line copies one to the clipboard
  and marks the line `Copied ✓`.
* **The management door has two keys, and a player holds neither.** A connection that is
  signed in as an account the team vouched for is let in - which is how the panel inside the
  app works, with no key file on that PC. Any other connection needs a stamp made by a
  process able to read `vlan42_staff.key` (AES-256-GCM over the minute it was minted, AAD
  `vlan42-staff`), and that file lives on the VPS alone; typing into the server's own window
  needs nothing at all, because whoever is at that keyboard owns the machine. So a player
  with the whole source code still cannot make themselves management: the `staff` list lives
  in the server's *own* `vlan42_server.json`, which no client writes, `set admin` only runs
  behind those two doors, a stamp copied off the wire is worthless a minute later, and every
  refusal says the same flat "this is not the management console". Vouching or un-vouching
  reaches the account on their screen the moment it is typed - no signing out and in.
* **Three accounts to a PC, no more.** The app hashes what Windows and the BIOS say about
  the box (`machine_id()`: install GUID, board maker/product/serial, and WMI's UUID and CPU
  signature only if the registry had nothing) and sends only that hash. The server keeps it
  per account and refuses a fourth registration from the same machine; an account made
  before the rule is adopted by the first PC it signs in from, so it cannot dodge the count.
  A box that gives no hash at all is not punished - it registers uncounted and the server
  log says so.
