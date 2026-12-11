# -*- coding: utf-8 -*-
"""The host card must give two addresses: the public one for friends elsewhere, and the
LAN one for players in the same house. Each address is one line, and a click on a line
copies that address and says so.

    python _test/test_host_card.py
"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
TMP = tempfile.mkdtemp(prefix="v42card_")

import vplan42 as vp

vp.CFG_FILE = os.path.join(TMP, "vlan42.json")

OK = True


def check(name, cond, extra=""):
    global OK
    print(("  OK  " if cond else "  FAIL ") + name + (("  <- " + str(extra)) if not cond else ""))
    if not cond:
        OK = False


class FakeHost:
    running = True
    port = 4242
    local_ip = "192.168.1.50"

    def __init__(self, address):
        self.address = address


app = vp.App()
app.deiconify()
app.update()

# ---- both addresses
app.host = FakeHost("203.0.113.9:4242")
check("the card offers the address friends elsewhere use",
      app.host_addresses() == ("203.0.113.9:4242", "192.168.1.50:4242"), app.host_addresses())

# ---- one line per address, painted when the address changes
app.host_shown = "203.0.113.1:4242"
app.sync_host_address()
app.update()
check("the painted card carries the new public address",
      "203.0.113.9:4242" in app.lbl_host.cget("text"), app.lbl_host.cget("text"))
check("and the local one on its own line",
      "192.168.1.50:4242" in app.lbl_lan.cget("text"), app.lbl_lan.cget("text"))
check("the local line is on screen", app.lbl_lan.winfo_manager() == "pack")
check("each line carries its own address to copy",
      (app.lbl_host._addr, app.lbl_lan._addr) == ("203.0.113.9:4242", "192.168.1.50:4242"),
      (app.lbl_host._addr, app.lbl_lan._addr))

# ---- a click copies that address and answers
def click(w):
    """A real mouse lands on the label inside the CTk widget, which is where the binding
    sits; asking the outer frame would test nothing."""
    w._label.event_generate("<Button-1>", x=5, y=5)
    app.update()


app.clipboard_clear()
app.clipboard_append("nothing yet")
click(app.lbl_host)
check("a click on the first line copies the internet address",
      app.clipboard_get() == "203.0.113.9:4242", app.clipboard_get())
check("the line says it copied", "Copied" in app.lbl_host.cget("text"),
      app.lbl_host.cget("text"))

click(app.lbl_lan)
check("a click on the second line copies the local address",
      app.clipboard_get() == "192.168.1.50:4242", app.clipboard_get())

# ---- the short message, in the log, with the real address (never masked)
for _ in range(30):
    app.update()
    time.sleep(0.02)
log = app.logbox.get("1.0", "end")
check("the log says the local address was copied (%r)" % log[-200:],
      "Copied 192.168.1.50:4242 - send it to your friends" in log)

# ---- a PC directly on the internet has no separate local address
app.host = FakeHost("203.0.113.9:4242")
app.host.local_ip = "203.0.113.9"
check("no duplicate line when both addresses are the same",
      app.host_addresses() == ("203.0.113.9:4242", ""), app.host_addresses())
app.paint_card()
app.update()
check("the local line is taken away then", app.lbl_lan.winfo_manager() == "",
      app.lbl_lan.winfo_manager())

# ---- a PC with no network found gets no confusing 127.0.0.1 line
app.host.local_ip = "127.0.0.1"
check("no local line when the LAN address is unknown",
      app.host_addresses()[1] == "", app.host_addresses())

app.destroy()
print("\nRESULT: " + ("host card shows and copies both addresses" if OK
                      else "HOST CARD TEST FAILED"))
sys.exit(0 if OK else 1)
