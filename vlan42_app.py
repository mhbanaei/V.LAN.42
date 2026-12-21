# -*- coding: utf-8 -*-
"""
VLan - host-based Virtual LAN creator.

Three screens:
  Home / Dashboard      - username, Create Room, Join Room, mesh overview
  Room Setup            - Create Room card + Join Existing Room card
  Active Room [HOST/CLIENT] - room ID, stat cards, players, topology, controls
The room creator is the host and forwards all virtual LAN traffic.
"""

import os
import sys
import json
import time
import queue
import threading
import traceback
import ctypes
import webbrowser
from ctypes import wintypes

import customtkinter as ctk
import tkinter as tk
from tkinter import messagebox, simpledialog

import vlan42_core as core
import vlan42_turn as turn
from vlan42_core import (
    APP_NAME, BG, CARD, CARD2, LINE, ACC, ACC_H, ACC_TXT, TXT, MUTED,
    GREEN, YELLOW, RED, BLUE, GRAY, SIDE, GOLD_DIM, GOLD_LINE,
    HostRoom, LanClient, local_checks,
    local_ips, parse_invite, valid_room_code, normalize_code, INV_PREFIX,
    DEFAULT_MTU,
)


def make_relay(log=None):
    """Return a RelaySession if a local turn.json configures a relay, else None.

    The relay is opt-in: it is enabled only when the user has placed a
    ``turn.json`` with a reachable server and credentials. Without it the app
    keeps working exactly as before (pure P2P).
    """
    log = log or (lambda *_: None)
    cfg = turn.load_turn_config()
    if not cfg:
        return None
    try:
        client = turn.make_turn_client(cfg, log=log)
        if client is None:
            return None
        session = turn.RelaySession(client, lifetime=cfg.get("lifetime", 600), log=log)
        return session
    except Exception as ex:
        log(f"[relay] could not initialise TURN relay: {ex}")
        return None

LOGO_FILE = "VLan.ico"
LOGO_IMG = "VLan_logo.png"
CREDIT_NAME = "MhBanaei"
CREDIT_ID = "@MhBanaei"
CREDIT_LINE = f"Coded by {CREDIT_NAME}  •  {CREDIT_ID}"
GITHUB_URL = "https://github.com/MhBanaei"
WIN_W, WIN_H = 680, 640
VERSION = "v1.0.0"
TRAY_CLASS = "VLanTrayHost"
TRAY_TIP = "VLan - virtual LAN"
WM_TRAY = 0x8000 + 42
WM_TRAY_SHOW = 0x8000 + 43
WM_CLOSE = 0x0010
WM_DESTROY = 0x0002
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040
MF_SEPARATOR = 0x0800
TPM_RIGHTBUTTON = 0x0002
TPM_RETURNCMD = 0x0100
FONT = "Segoe UI"
MONO = "Consolas"
WIN_CLASS = "VLanMain"
SINGLE_MUTEX = "Local\\VLan.SingleInstance"
_SINGLE_HANDLE = None
TABLE_COLS = ("Player", "Virtual IP", "Ping", "Status", "Actions")
TABLE_W = (30, 22, 12, 22, 14)


def diag_text(k, v):
    return str(k) + ":", str(v)


def parse_public_addr(text, default_port):
    """Parse 'ip' or 'ip:port' entries (comma or space separated)."""
    out = []
    for part in [p for p in text.replace(",", " ").split() if p]:
        host, port = part, int(default_port)
        if ":" in part:
            host, p = part.rsplit(":", 1)
            if not p.isdigit() or not (1 <= int(p) <= 65535):
                raise ValueError(f"Bad port in '{part}'. Use a number from 1 to 65535.")
            port = int(p)
        if not host or not all(c.isalnum() or c in ".-" for c in host):
            raise ValueError(f"Bad address '{part}'. Example: 2.145.149.155 or 2.145.149.155:42420")
        out.append(f"{host}:{port}" if port != int(default_port) else host)
    return out


class _GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]


class _NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON), ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256), ("uVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", _GUID), ("hBalloonIcon", wintypes.HICON),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                             wintypes.WPARAM, wintypes.LPARAM)


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
        ("hInstance", ctypes.c_void_p), ("hIcon", ctypes.c_void_p),
        ("hCursor", ctypes.c_void_p), ("hbrBackground", ctypes.c_void_p),
        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR),
    ]


class _MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND), ("message", wintypes.UINT),
        ("wParam", wintypes.WPARAM), ("lParam", wintypes.LPARAM),
        ("time", wintypes.DWORD), ("pt", _POINT), ("lPrivate", wintypes.DWORD),
    ]


class _TrayHost:
    """Tray icon with its own hidden window and message loop.

    It does not touch the Tk window procedure. Events go back to Tk through
    the thread-safe queue callbacks. The icon is added again after an Explorer
    restart (TaskbarCreated).
    """

    def __init__(self, icon_path, tip, on_open, on_exit):
        self.icon_path = icon_path
        self.tip = tip
        self.on_open = on_open
        self.on_exit = on_exit
        self.hwnd = None
        self._hicon = None
        self._u = None
        self._s = None
        self._proc = WNDPROC(self._on_message)
        self._taskbar_msg = 0
        self._thread = None
        self._ready = threading.Event()
        self._ok = False

    def start(self, timeout=2.0):
        if sys.platform != "win32":
            return False
        self._thread = threading.Thread(target=self._run, name="VLanTray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout)
        return self._ok

    def stop(self):
        u, hwnd = self._u, self.hwnd
        if u and hwnd:
            try:
                u.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            except Exception:
                pass
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(1.5)

    def _load_api(self):
        u = ctypes.WinDLL("user32", use_last_error=True)
        s = ctypes.WinDLL("shell32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        k32.GetModuleHandleW.restype = ctypes.c_void_p
        u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                     wintypes.WPARAM, wintypes.LPARAM]
        u.DefWindowProcW.restype = ctypes.c_ssize_t
        u.RegisterClassW.argtypes = [ctypes.c_void_p]
        u.RegisterClassW.restype = wintypes.ATOM
        u.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                      wintypes.DWORD, ctypes.c_int, ctypes.c_int,
                                      ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                      ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        u.CreateWindowExW.restype = wintypes.HWND
        u.DestroyWindow.argtypes = [wintypes.HWND]
        u.PostQuitMessage.argtypes = [ctypes.c_int]
        u.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        u.RegisterWindowMessageW.restype = wintypes.UINT
        u.LoadImageW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, wintypes.UINT,
                                 ctypes.c_int, ctypes.c_int, wintypes.UINT]
        u.LoadImageW.restype = ctypes.c_void_p
        u.LoadIconW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        u.LoadIconW.restype = ctypes.c_void_p
        u.DestroyIcon.argtypes = [ctypes.c_void_p]
        u.CreatePopupMenu.restype = ctypes.c_void_p
        u.AppendMenuW.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_size_t,
                                  wintypes.LPCWSTR]
        u.TrackPopupMenu.argtypes = [ctypes.c_void_p, wintypes.UINT, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_int, wintypes.HWND,
                                     ctypes.c_void_p]
        u.TrackPopupMenu.restype = ctypes.c_int
        u.DestroyMenu.argtypes = [ctypes.c_void_p]
        u.SetForegroundWindow.argtypes = [wintypes.HWND]
        u.GetCursorPos.argtypes = [ctypes.POINTER(_POINT)]
        u.GetMessageW.argtypes = [ctypes.POINTER(_MSG), wintypes.HWND,
                                  wintypes.UINT, wintypes.UINT]
        u.GetMessageW.restype = ctypes.c_int
        u.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
        u.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
        u.DispatchMessageW.restype = ctypes.c_ssize_t
        u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                   wintypes.LPARAM]
        s.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATA)]
        s.Shell_NotifyIconW.restype = wintypes.BOOL
        return u, s, k32

    def _create(self, u, s, k32):
        hinst = k32.GetModuleHandleW(None)
        wc = _WNDCLASSW()
        wc.lpfnWndProc = self._proc
        wc.hInstance = hinst
        wc.lpszClassName = TRAY_CLASS
        if not u.RegisterClassW(ctypes.byref(wc)):
            if ctypes.get_last_error() != 1410:  # ERROR_CLASS_ALREADY_EXISTS
                return False
        self._taskbar_msg = u.RegisterWindowMessageW("TaskbarCreated")
        hwnd = u.CreateWindowExW(0, TRAY_CLASS, "VLanTray", 0, 0, 0, 0, 0,
                                 None, None, hinst, None)
        if not hwnd:
            return False
        self.hwnd = hwnd
        hicon = None
        if self.icon_path and os.path.isfile(self.icon_path):
            hicon = u.LoadImageW(None, self.icon_path, IMAGE_ICON, 16, 16, LR_LOADFROMFILE)
            if not hicon:
                hicon = u.LoadImageW(None, self.icon_path, IMAGE_ICON, 0, 0,
                                     LR_LOADFROMFILE | LR_DEFAULTSIZE)
        if not hicon:
            hicon = u.LoadIconW(None, 32512)
        self._hicon = hicon
        if not self._add_icon():
            return False
        self._ok = True
        return True

    def _add_icon(self):
        if not (self._s and self.hwnd and self._hicon):
            return False
        nid = _NOTIFYICONDATA()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATA)
        nid.hWnd = self.hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAY
        nid.hIcon = self._hicon
        nid.szTip = self.tip
        ok = bool(self._s.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)))
        if not ok:
            ok = bool(self._s.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid)))
        return ok

    def _delete_icon(self):
        if self._s and self.hwnd:
            nid = _NOTIFYICONDATA()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATA)
            nid.hWnd = self.hwnd
            nid.uID = 1
            try:
                self._s.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            except Exception:
                pass
        if self._hicon and self._u:
            try:
                self._u.DestroyIcon(self._hicon)
            except Exception:
                pass
            self._hicon = None

    def _menu(self):
        u = self._u
        menu = u.CreatePopupMenu()
        if not menu:
            return
        u.AppendMenuW(menu, 0, 1, "Open VLan")
        u.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        u.AppendMenuW(menu, 0, 2, "Exit VLan")
        pt = _POINT()
        u.GetCursorPos(ctypes.byref(pt))
        u.SetForegroundWindow(self.hwnd)
        cmd = u.TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD,
                               pt.x, pt.y, 0, self.hwnd, None)
        u.PostMessageW(self.hwnd, 0, 0, 0)
        u.DestroyMenu(menu)
        if cmd == 1:
            self.on_open()
        elif cmd == 2:
            self.on_exit()

    def _on_message(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAY:
            ev = lparam & 0xFFFF
            if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                self.on_open()
            elif ev == WM_RBUTTONUP:
                self._menu()
            return 0
        if msg == WM_TRAY_SHOW:
            self.on_open()
            return 0
        if self._taskbar_msg and msg == self._taskbar_msg:
            self._add_icon()
            return 0
        if msg == WM_CLOSE:
            self._u.DestroyWindow(hwnd)
            return 0
        if msg == WM_DESTROY:
            self._delete_icon()
            self._u.PostQuitMessage(0)
            return 0
        return self._u.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _run(self):
        try:
            u, s, k32 = self._load_api()
            self._u, self._s = u, s
            if not self._create(u, s, k32):
                return
            msg = _MSG()
            while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                u.TranslateMessage(ctypes.byref(msg))
                u.DispatchMessageW(ctypes.byref(msg))
        except Exception:
            pass
        finally:
            self._ready.set()


def res_path(name):
    if getattr(sys, "frozen", False):
        for base in (getattr(sys, "_MEIPASS", ""), os.path.dirname(sys.executable)):
            p = os.path.join(base, name)
            if os.path.isfile(p):
                return p
    p = os.path.join(core.APP_DIR, name)
    return p if os.path.isfile(p) else None


def cfg_dir():
    d = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "VLan")
    os.makedirs(d, exist_ok=True)
    return d


CFG_FILE = os.path.join(cfg_dir(), "vlan42_ui.json")


def load_cfg():
    try:
        with open(CFG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cfg(cfg):
    try:
        with open(CFG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


def card(parent, **kw):
    opts = dict(fg_color=CARD, corner_radius=14, border_width=1, border_color=LINE)
    opts.update(kw)
    return ctk.CTkFrame(parent, **opts)


def button(parent, text, cmd, color=ACC, hover=ACC_H, h=36, width=None, **kw):
    opts = dict(height=h, fg_color=color, hover_color=hover,
                text_color=ACC_TXT if color == ACC else TXT,
                font=(FONT, 13, "bold"), corner_radius=6, cursor="hand2")
    if width:
        opts["width"] = width
    opts.update(kw)
    return ctk.CTkButton(parent, text=text, command=cmd, **opts)


def ghost_button(parent, text, cmd, color=TXT, hover=CARD2, border=LINE, h=34, width=None,
                 size=13):
    return button(parent, text, cmd, color="transparent", hover=hover, h=h, width=width,
                  text_color=color, border_width=1, border_color=border,
                  font=(FONT, size, "bold"))


def label(parent, text="", size=13, color=TXT, bold=False, **kw):
    font = (FONT, size, "bold") if bold else (FONT, size)
    return ctk.CTkLabel(parent, text=text, font=font, text_color=color, **kw)


def mono_label(parent, text="", size=13, color=TXT, bold=True, **kw):
    font = (MONO, size, "bold") if bold else (MONO, size)
    return ctk.CTkLabel(parent, text=text, font=font, text_color=color, **kw)


_LOGO_CACHE = {}


def logo_image(size):
    if size in _LOGO_CACHE:
        return _LOGO_CACHE[size]
    path = res_path(LOGO_IMG)
    if not path:
        return None
    try:
        from PIL import Image
        im = Image.open(path)
        img = ctk.CTkImage(light_image=im, dark_image=im, size=(size, size))
        _LOGO_CACHE[size] = img
        return img
    except Exception:
        return None


def logo_mark(parent, size=28, radius=6, font_size=15):
    ci = logo_image(size)
    if ci is not None:
        return ctk.CTkLabel(parent, text="", image=ci, width=size, height=size,
                            fg_color="transparent")
    f = ctk.CTkFrame(parent, fg_color=ACC, corner_radius=radius, width=size, height=size,
                     border_width=1, border_color=ACC_H)
    f.pack_propagate(False)
    label(f, "V", font_size, ACC_TXT, True).place(relx=0.5, rely=0.5, anchor="center")
    return f


def hline(parent, color=LINE):
    f = ctk.CTkFrame(parent, fg_color=color, height=1)
    f.pack(fill="x")
    return f


def draw_laptop(canvas, x, y, color, ip, small=False, solid=False):
    w, h = (34, 21) if small else (48, 30)
    fillcol = color if solid else (CARD2 if color == ACC else BG)
    canvas.create_rectangle(x - w // 2, y - h // 2, x + w // 2, y + h // 2,
                            outline=color, width=2, fill=fillcol)
    canvas.create_polygon(x - w // 2 - 6, y + h // 2 + 1, x + w // 2 + 6, y + h // 2 + 1,
                          x + w // 2 + 2, y + h // 2 + 6, x - w // 2 - 2, y + h // 2 + 6,
                          fill=color, outline=color)
    if ip:
        canvas.create_text(x, y + h // 2 + 14, text=ip, fill=TXT if solid else MUTED,
                           font=(MONO, 10), anchor="n")


class App(ctk.CTk):
    def __init__(self):
        super().__init__(className=WIN_CLASS)
        ctk.set_appearance_mode("dark")
        self.title(f"VLan ({VERSION})")
        self.geometry(f"{WIN_W}x{WIN_H}")
        self.minsize(WIN_W, WIN_H)
        self.maxsize(WIN_W, WIN_H)
        self.resizable(False, False)
        self.configure(fg_color=BG)
        try:
            x = max(0, (self.winfo_screenwidth() - WIN_W) // 2)
            y = max(0, (self.winfo_screenheight() - WIN_H) // 2 - 20)
            self.geometry(f"{WIN_W}x{WIN_H}+{x}+{y}")
        except Exception:
            pass
        self.cfg = load_cfg()
        self.closing = False
        self.host = None
        self.client = None
        self.busy = False
        self.q = queue.Queue()
        self.log_lines = []
        self.page = None
        self.players_sig = None
        self._player_rows = {}
        self._player_uids = None
        self._topo_rows = []
        self._topo_rtt_items = {}
        self._topo_sig = None
        self._last_diag = 0.0
        self.diag_labels = []
        self.diag_vals = []
        ico = res_path(LOGO_FILE)
        if ico:
            try:
                self.iconbitmap(ico)
            except Exception:
                pass
        self.container = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        self.container.pack(fill="both", expand=True)
        self.build_start()
        self._trayed = False
        self._exiting = False
        self._tray_ok = False
        self._tray = None
        self.bind("<Unmap>", self._on_unmap)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.update_idletasks()
        self._tray_ok = self._init_tray()
        self.after(120, self.poll)

    # ---------------------------------------------------------------- queue / log
    def ui(self, *args):
        self.q.put(args)

    def tlog(self, text):
        self.ui("log", str(text))

    def tev(self, ev):
        self.ui("ev", ev)

    def add_log(self, text):
        line = time.strftime("%H:%M:%S ") + str(text).rstrip()
        self.log_lines.append(line)
        self.log_lines = self.log_lines[-300:]
        box = getattr(self, "logbox", None)
        if box is not None and box.winfo_exists():
            box.configure(state="normal")
            box.insert("end", line + "\n")
            box.see("end")
            box.configure(state="disabled")

    def poll(self):
        if self.closing:
            return
        try:
            while True:
                try:
                    item = self.q.get_nowait()
                except queue.Empty:
                    break
                kind = item[0]
                if kind == "log":
                    self.add_log(item[1])
                elif kind == "ev":
                    self.on_ev(item[1])
                elif kind == "started":
                    who, obj = item[1], item[2]
                    self.busy = False
                    if who == "host":
                        self.host = obj
                        self.build_host_page()
                    else:
                        self.client = obj
                        self.build_client_page()
                    self.save_username()
                elif kind == "error":
                    self.busy = False
                    self.set_status(item[1], RED)
                    self.enable_start()
                elif kind == "tray":
                    if item[1] == "open":
                        self.restore_from_tray()
                    elif item[1] == "exit":
                        self.exit_app()
                        return
            self.tick_page()
        except Exception:
            self.add_log("UI error: " + traceback.format_exc(limit=2))
        if not self.closing:
            self.after(120, self.poll)

    def set_status(self, text, color=MUTED):
        lbl = getattr(self, "start_status", None)
        if lbl is not None and lbl.winfo_exists():
            lbl.configure(text=text, text_color=color)

    def enable_start(self):
        for b in getattr(self, "action_buttons", []):
            try:
                b.configure(state="normal")
            except Exception:
                pass

    def disable_start(self):
        for b in getattr(self, "action_buttons", []):
            try:
                b.configure(state="disabled")
            except Exception:
                pass

    def save_username(self):
        try:
            name = self.name_var.get().strip()
            self.cfg["username"] = name
            save_cfg(self.cfg)
        except Exception:
            pass

    # ---------------------------------------------------------------- shared header / badge
    def topbar(self, parent, subtitle, right_widget=None):
        bar = ctk.CTkFrame(parent, fg_color=BG, corner_radius=0, height=48)
        bar.pack(fill="x")
        bar.pack_propagate(False)
        wm = ctk.CTkFrame(bar, fg_color="transparent")
        wm.pack(side="left", padx=16)
        label(wm, "VLan", 14, TXT, True).pack(side="left")
        sep = ctk.CTkFrame(wm, fg_color=LINE, width=1, height=16)
        sep.pack(side="left", padx=10)
        label(wm, subtitle, 12, MUTED).pack(side="left")
        if right_widget is not None:
            right_widget(bar)
        hline(parent)
        return bar

    def status_badge(self, parent, text, color=GREEN, side="left", text_color=TXT):
        tinted = text_color == ACC
        f = ctk.CTkFrame(parent, fg_color=CARD if tinted else CARD2, corner_radius=6,
                         border_width=1, border_color=ACC if tinted else LINE)
        f.pack(side=side)
        dot = label(f, "●", 9, color)
        dot.pack(side="left", padx=(9, 4), pady=4)
        lbl = label(f, text, 10, text_color, True)
        lbl.pack(side="left", padx=(0, 9), pady=4)
        return lbl, dot

    # ---------------------------------------------------------------- home / dashboard
    def clear(self):
        self.players_sig = None
        self.diag_labels = []
        self.diag_vals = []
        self.logbox = None
        self.diag_frame = None
        self.players_frame = None
        self.topo_canvas = None
        self._topo_rows = []
        self._player_rows = {}
        self._player_uids = None
        self._topo_rtt_items = {}
        self._topo_sig = None
        for w in list(self.container.winfo_children()):
            w.destroy()

    def build_start(self):
        self.clear()
        self.page = "start"
        self.title(f"VLan {VERSION}")
        saved = (self.cfg.get("username") or "").strip()
        if saved == "Alex_Host":
            saved = ""
        self.name_var = tk.StringVar(value=saved)

        main = ctk.CTkFrame(self.container, fg_color=BG, corner_radius=0)
        main.pack(fill="both", expand=True)
        self.sidebar(main, active=0)
        right = ctk.CTkFrame(main, fg_color=BG, corner_radius=0)
        right.pack(side="left", fill="both", expand=True)

        # top bar
        top = ctk.CTkFrame(right, fg_color=BG, corner_radius=0, height=48)
        top.pack(fill="x", padx=18, pady=(8, 0))
        top.pack_propagate(False)
        wm = ctk.CTkFrame(top, fg_color="transparent")
        wm.pack(side="left")
        label(wm, "Home", 13, TXT, True).pack(side="left")
        label(wm, VERSION, 11, GRAY).pack(side="left", padx=(8, 0))
        name_box = ctk.CTkFrame(top, fg_color="transparent")
        name_box.pack(side="right")
        label(name_box, "Your name", 11, MUTED).pack(side="left", padx=(0, 10))
        self.name_entry = ctk.CTkEntry(name_box, textvariable=self.name_var,
                                       placeholder_text="Your name", width=140, height=32,
                                       font=(FONT, 12), fg_color=CARD, border_color=LINE,
                                       text_color=TXT, corner_radius=10)
        self.name_entry.pack(side="left")
        self.name_entry.bind("<FocusIn>", lambda _e: self.name_entry.configure(border_color=ACC))
        self.name_entry.bind("<FocusOut>", lambda _e: self.name_entry.configure(
            border_color=LINE, border_width=1))
        self.name_entry.bind("<KeyRelease>", lambda _e: self.name_entry.configure(
            border_color=ACC, border_width=1))

        # footer strip
        foot = ctk.CTkFrame(right, fg_color=BG, corner_radius=0, height=32)
        foot.pack(side="bottom", fill="x", padx=18)
        foot.pack_propagate(False)
        try:
            ips = local_ips()
            ip_txt = ips[0] if ips else "-"
        except Exception:
            ip_txt = "-"
        label(foot, "●", 9, GREEN).pack(side="left")
        label(foot, f"Virtual adapter ready   •   Local IP {ip_txt}   •   P2P engine active",
              10, MUTED).pack(side="left", padx=(6, 0), pady=(0, 2))

        content = ctk.CTkFrame(right, fg_color=BG, corner_radius=0)
        content.pack(fill="both", expand=True, padx=18)
        col = ctk.CTkFrame(content, fg_color="transparent")
        col.pack(fill="x", pady=(4, 0))

        label(col, "VLan", 34, TXT, True, anchor="w").pack(anchor="w")
        label(col, "Instant peer-to-peer virtual LAN. No servers. No registration.",
              13, MUTED, anchor="w", justify="left").pack(anchor="w", pady=(2, 4))
        credit = label(col, CREDIT_LINE, 11, ACC, True, anchor="w", cursor="hand2")
        credit.pack(anchor="w", pady=(0, 14))
        credit.bind("<Button-1>", lambda _e: self.open_github())
        credit.bind("<Enter>", lambda _e: credit.configure(text_color=ACC_H))
        credit.bind("<Leave>", lambda _e: credit.configure(text_color=ACC))

        brow = ctk.CTkFrame(col, fg_color="transparent")
        brow.pack(fill="x")
        brow.grid_columnconfigure(0, weight=1, uniform="hb")
        brow.grid_columnconfigure(1, weight=1, uniform="hb")
        self.btn_create = ctk.CTkButton(
            brow, text="+   Create Room", command=self.on_create_click,
            height=56, corner_radius=12, fg_color=ACC, hover_color=ACC_H,
            text_color=ACC_TXT, font=(FONT, 16, "bold"), cursor="hand2")
        self.btn_create.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.btn_join = ctk.CTkButton(
            brow, text="→   Join Room", command=self.on_join_click,
            height=56, corner_radius=12, fg_color=CARD, hover_color=CARD2,
            text_color=TXT, border_width=1, border_color=LINE,
            font=(FONT, 16, "bold"), cursor="hand2")
        self.btn_join.grid(row=0, column=1, sticky="ew", padx=(6, 0))

        # Join code entry (hidden until Join Room is clicked)
        self.inv_var = tk.StringVar(value="")
        self.join_row = ctk.CTkFrame(col, fg_color="transparent")
        self.join_label = label(self.join_row, "Room Code", 11, MUTED, True, anchor="w")
        self.join_label.pack(fill="x", pady=(0, 4))
        jrow = ctk.CTkFrame(self.join_row, fg_color="transparent")
        jrow.pack(fill="x")
        self.join_entry = ctk.CTkEntry(
            jrow, textvariable=self.inv_var, placeholder_text="e.g. KMPRX",
            height=44, font=(MONO, 18, "bold"), fg_color=CARD2, border_color=LINE,
            text_color=TXT, justify="center", corner_radius=8)
        self.join_entry.pack(side="left", fill="x", expand=True)
        self.join_entry.bind("<FocusIn>", lambda _e: self.join_entry.configure(border_color=ACC))
        self.join_entry.bind("<FocusOut>", lambda _e: self.join_entry.configure(border_color=LINE))
        ghost_button(jrow, "Paste", self.do_paste_code, color=MUTED, h=44, width=80,
                     size=12).pack(side="left", padx=(8, 0))
        self.btn_join_submit = button(jrow, "Join Room", self.do_join, h=44, width=120)
        self.btn_join_submit.pack(side="left", padx=(8, 0))
        self.join_row.pack_forget()
        self.inv_entry = self.join_entry
        self.action_buttons = [self.btn_create, self.btn_join, self.btn_join_submit]

        # topology card
        tc = ctk.CTkFrame(col, fg_color=CARD, corner_radius=16, border_width=1,
                          border_color=LINE)
        tc.pack(fill="x", pady=(16, 0))
        th = ctk.CTkFrame(tc, fg_color="transparent")
        th.pack(fill="x", padx=16, pady=(12, 0))
        label(th, "⑂", 15, ACC, True).pack(side="left")
        label(th, "Network Topology", 13, TXT, True).pack(side="left", padx=(8, 0))
        self._start_mesh = tk.Canvas(tc, width=470, height=210, bg=CARD,
                                     highlightthickness=0, bd=0)
        self._start_mesh.pack(fill="x", padx=8, pady=(0, 6))
        self._start_mesh.bind("<Configure>", lambda _e: self.draw_start_mesh())
        self._home_topo_card = tc

        self.start_status = label(content, "", 10, MUTED, anchor="center")
        self.start_status.pack(side="bottom", fill="x", pady=(0, 2))


    def sidebar(self, parent, active=0):
        side = ctk.CTkFrame(parent, fg_color=CARD, corner_radius=12, width=134,
                            border_width=1, border_color=LINE)
        side.pack(side="left", fill="y", padx=(10, 0), pady=10)
        side.pack_propagate(False)
        logo_mark(side, 44, 10, 24).pack(pady=(18, 6))
        label(side, "VLan", 12, TXT, True).pack(pady=(0, 2))
        label(side, VERSION, 9, GRAY).pack(pady=(0, 14))
        self.side_buttons = []
        specs = (("⌂", "Home", self.build_start), ("▤", "Logs", self.show_log_page))
        active_idx = 1 if active == 2 else 0
        for i, (glyph, text, cmd) in enumerate(specs):
            on = i == active_idx
            b = ctk.CTkButton(side, text=f"{glyph}   {text}", anchor="w", height=38,
                              corner_radius=9, font=(FONT, 11, "bold"),
                              fg_color=CARD2 if on else "transparent",
                              hover_color=CARD2, text_color=ACC if on else MUTED,
                              border_width=0,
                              cursor="hand2", command=cmd)
            b.pack(fill="x", padx=8, pady=2)
            self.side_buttons.append(b)
        cred = ctk.CTkFrame(side, fg_color="transparent", cursor="hand2")
        cred.pack(side="bottom", pady=(0, 14))
        for widget in (label(cred, "Coded by", 9, MUTED),
                       label(cred, CREDIT_NAME, 11, TXT, True),
                       label(cred, CREDIT_ID, 10, ACC, True)):
            widget.pack()
            widget.bind("<Button-1>", lambda _e: self.open_github())
        cred.bind("<Button-1>", lambda _e: self.open_github())

    def show_log_page(self):
        if self.busy:
            return
        self.build_log_page()

    def build_log_page(self):
        self.clear()
        self.page = "log"
        self.title(f"VLan {VERSION} — Activity Log")
        main = ctk.CTkFrame(self.container, fg_color=BG, corner_radius=0)
        main.pack(fill="both", expand=True)
        self.sidebar(main, active=2)
        right = ctk.CTkFrame(main, fg_color=BG, corner_radius=0)
        right.pack(side="left", fill="both", expand=True, padx=16, pady=12)
        top = ctk.CTkFrame(right, fg_color="transparent", height=48)
        top.pack(fill="x")
        top.pack_propagate(False)
        label(top, "Activity Log", 22, TXT, True).pack(side="left", padx=6)
        label(top, "copy this text when you report a connection problem",
              11, MUTED).pack(side="left", padx=(14, 0))
        row = ctk.CTkFrame(right, fg_color="transparent")
        row.pack(fill="x", pady=(6, 8))
        ghost_button(row, "Clear", self.do_clear_log, color=MUTED, h=32, width=70,
                     size=11).pack(side="right")
        button(row, "Copy Log", self.do_copy_log, h=32, width=100).pack(side="right", padx=(0, 6))
        self.logbox = ctk.CTkTextbox(right, fg_color=CARD, border_width=1, border_color=LINE,
                                     text_color=TXT, font=(MONO, 10), corner_radius=8,
                                     wrap="word")
        self.logbox.pack(fill="both", expand=True)
        self.logbox.configure(state="normal")
        if self.log_lines:
            self.logbox.insert("end", "\n".join(self.log_lines[-300:]) + "\n")
            self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def open_github(self):
        try:
            webbrowser.open(GITHUB_URL)
        except Exception:
            pass

    def do_copy_log(self):
        text = "\n".join(self.log_lines[-300:])
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
        except Exception:
            pass
        self.add_log("Log copied to clipboard")

    def do_clear_log(self):
        self.log_lines = []
        box = getattr(self, "logbox", None)
        if box is not None and box.winfo_exists():
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.configure(state="disabled")

    def draw_start_mesh(self):
        cv = getattr(self, "_start_mesh", None)
        if cv is None or not cv.winfo_exists():
            return
        w = cv.winfo_width() or 470
        h = 210
        cv.delete("all")
        cx, cy = w // 2, 82
        dx = max(120, min(200, w // 2 - 80))
        nodes = [(cx - dx, 80, "10.42.0.2"), (cx + dx, 80, "10.42.0.3"),
                 (cx, 148, "10.42.0.4")]
        for nx, ny, _ip in nodes:
            cv.create_line(cx, cy, nx, ny, fill=GOLD_DIM, width=2, dash=(5, 5))
        for r, col in ((46, "#221a0d"), (38, "#33270f"), (30, "#4a3814")):
            cv.create_oval(cx - r, cy - r, cx + r, cy + r, outline=col, width=2)
        cv.create_oval(cx - 28, cy - 28, cx + 28, cy + 28, fill="#2a1f0c",
                       outline=GOLD_DIM, width=1)
        draw_laptop(cv, cx, cy, ACC, "", solid=True)
        for nx, ny, ip in nodes:
            draw_laptop(cv, nx, ny, "#c9c2b6", ip, small=True)
        cv.create_text(cx, h - 8, text="P2P Network Mesh", fill=MUTED, font=(FONT, 9))

    def valid_username(self):
        name = self.name_var.get().strip()
        entry = getattr(self, "name_entry", None)
        ok_entry = entry is not None and entry.winfo_exists()
        if len(name) < 2 or len(name) > 20:
            msg = "Please enter your name first." if not name else "Name must be 2 to 20 characters."
            self.set_status("●  " + msg, RED)
            if ok_entry:
                entry.configure(border_color=RED, border_width=2)
                entry.focus_set()
            return None
        if ok_entry:
            entry.configure(border_color=LINE, border_width=1)
        return name

    def on_create_click(self):
        if self.busy:
            return
        if not self.valid_username():
            return
        self.save_username()
        self.do_create()

    def on_join_click(self):
        if self.busy:
            return
        if not self.valid_username():
            return
        self.save_username()
        self.join_row.pack(fill="x", pady=(10, 0), before=self._home_topo_card)
        self.join_entry.focus_set()

    def do_paste_code(self):
        try:
            txt = self.clipboard_get().strip()
            if txt:
                self.inv_var.set(txt)
                if hasattr(self, "join_entry") and self.join_entry.winfo_exists():
                    self.join_entry.focus_set()
                    self.join_entry.selection_range(0, "end")
        except Exception:
            pass

    def do_create(self):
        if self.busy:
            return
        name = self.valid_username()
        if not name:
            return
        room = f"{name}'s Room"
        pw = ""
        bcast = True
        self.save_username()
        save_cfg(self.cfg)
        self.busy = True
        self.disable_start()
        self.set_status("●  Creating room...", MUTED)

        def work():
            try:
                relay = make_relay(log=self.tlog)
                h = HostRoom(room_name=room, host_name=name, password=pw, discover=bcast,
                             stun=True, log=self.tlog, ev=self.tev, relay=relay)
                h.start()
                if getattr(self, "_exiting", False):
                    h.stop()
                    return
                self.ui("started", "host", h)
            except Exception as ex:
                self.ui("error", str(ex))

        threading.Thread(target=work, daemon=True).start()

    def do_join(self):
        if self.busy:
            return
        name = self.valid_username()
        if not name:
            return
        raw = self.inv_var.get().strip()
        if not raw.upper().startswith(INV_PREFIX):
            code = normalize_code(raw)
            if not valid_room_code(code):
                self.set_status("●  Room code must be 5 English letters.", YELLOW)
                return
            raw = code
        else:
            try:
                parse_invite(raw)
            except ValueError as ex:
                self.set_status("●  " + str(ex), YELLOW)
                return
        self.save_username()
        self.cfg["last_invite"] = raw
        save_cfg(self.cfg)
        self.busy = True
        self.disable_start()
        self.set_status("●  Joining room...", MUTED)

        def work():
            try:
                relay = make_relay(log=self.tlog)
                c = LanClient(raw, name, log=self.tlog, ev=self.tev, relay=relay)
                c.start(timeout=25)
                if getattr(self, "_exiting", False):
                    c.leave()
                    return
                self.ui("started", "client", c)
            except Exception as ex:
                self.ui("error", str(ex))

        threading.Thread(target=work, daemon=True).start()

    # ---------------------------------------------------------------- active room (shared)
    def room_header(self, parent, title, badge_text, badge_color, badge_text_color):
        head = ctk.CTkFrame(parent, fg_color="transparent")
        head.pack(fill="x", pady=(0, 8))
        label(head, title, 19, TXT, True, anchor="w").pack(side="left")
        self.host_badge, self.host_dot = self.status_badge(
            head, badge_text, badge_color, side="right", text_color=badge_text_color)
        return head

    def room_id_strip(self, parent, code, subnet, copy_cmd):
        strip = card(parent)
        strip.pack(fill="x", pady=(0, 8))
        row = ctk.CTkFrame(strip, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=8)
        label(row, "Room ID:", 11, MUTED, anchor="w").pack(side="left")
        self.code_lbl = mono_label(row, code, 19, ACC, True, anchor="w")
        self.code_lbl.pack(side="left", padx=(6, 8))
        ghost_button(row, "Copy", copy_cmd, color=TXT, h=26, width=50, size=10).pack(side="left")
        label(row, subnet, 12, TXT, True, anchor="e").pack(side="right")
        label(row, "Subnet:", 11, MUTED, anchor="e").pack(side="right", padx=(0, 6))

    def stat_cards(self, parent, items):
        cards = ctk.CTkFrame(parent, fg_color="transparent")
        cards.pack(fill="x", pady=(0, 8))
        out = []
        for i, (title, value, color) in enumerate(items):
            cards.grid_columnconfigure(i, weight=1, uniform="sc")
            c = card(cards)
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 4,
                                                        0 if i == len(items) - 1 else 4))
            label(c, title, 9, MUTED, True, anchor="w").pack(fill="x", padx=10, pady=(8, 1))
            v = label(c, value, 12, color, True, anchor="w")
            v.pack(fill="x", padx=10, pady=(0, 8))
            out.append(v)
        return out

    def build_players(self, parent, host=False):
        pc = card(parent)
        pc.pack(fill="x", pady=(0, 8))
        hdr = ctk.CTkFrame(pc, fg_color="transparent")
        hdr.pack(fill="x", padx=12, pady=(9, 4))
        for i, (tx, w) in enumerate(zip(TABLE_COLS, TABLE_W)):
            hdr.grid_columnconfigure(i, weight=w, uniform="pl")
            label(hdr, tx, 9, MUTED, True, anchor="w").grid(row=0, column=i, sticky="w")
        sep = ctk.CTkFrame(pc, fg_color=LINE, height=1)
        sep.pack(fill="x", padx=12, pady=(0, 4))
        self.players_frame = ctk.CTkFrame(pc, fg_color="transparent")
        self.players_frame.pack(fill="x", padx=6, pady=(0, 6))
        self.players_host_mode = host
        self.rebuild_players(force=True)

    def _rows_for_players(self):
        if self.page == "host" and self.host:
            h = self.host
            host_row = {"uid": 0, "name": f"{h.host_name} (You)", "vip": h.host_vip,
                        "online": True, "rtt": None, "is_host": True}
            return [host_row] + [dict(m) for m in h.members_list()]
        if self.page == "client" and self.client:
            c = self.client
            host_row = {"uid": 0, "name": f"{c.host_name} (Host)", "vip": c.host_vip or "-",
                        "online": bool(c.status()["connected"]), "rtt": c.rtt,
                        "is_host": True}
            rows = [host_row] + [dict(m) for m in c.members]
            return sorted(rows, key=lambda m: (0 if m.get("is_host") else 1, m.get("uid", 0)))
        return []

    def _row_name(self, m):
        me = (self.page == "client" and m.get("uid") and self.client
              and m.get("uid") == self.client.uid)
        return m.get("name", "?") + ("  (You)" if me else ""), bool(me or m.get("is_host"))

    def _row_rtt_text(self, m):
        rtt = m.get("rtt")
        return f"{rtt:.0f} ms" if rtt is not None else "—"

    def _row_status(self, m):
        online = bool(m.get("online"))
        text = "● Host" if m.get("is_host") else ("● Connected" if online else "● Offline")
        color = ACC if m.get("is_host") else (GREEN if online else GRAY)
        return text, color

    def rebuild_players(self, force=False):
        rows = self._rows_for_players()
        clean = [{**m, "rtt": None if m.get("rtt") is None else int(round(m["rtt"]))}
                 for m in rows]
        frame = getattr(self, "players_frame", None)
        if frame is None or not frame.winfo_exists():
            return
        uids = [m.get("uid") for m in clean]
        if force or uids != self._player_uids:
            self._player_uids = uids
            for w in list(frame.winfo_children()):
                w.destroy()
            self._player_rows = {}
            if not clean:
                label(frame, "No players yet. Share the room code with your friends.",
                      11, MUTED, anchor="w").pack(fill="x", padx=8, pady=8)
            else:
                for idx, m in enumerate(clean):
                    self.player_row(frame, idx, m)
            self._topo_rows = clean
            self._topo_sig = self._rows_static_sig(clean)
            self.draw_topology()
        else:
            for m in clean:
                self.update_player_row(m)
            self._topo_rows = clean
            topo_sig = self._rows_static_sig(clean)
            if topo_sig != self._topo_sig:
                self._topo_sig = topo_sig
                self.draw_topology()
            else:
                self.update_topo_rtt(clean)
        self.players_sig = json.dumps(clean, sort_keys=True, default=str)

    def _rows_static_sig(self, clean):
        static = [{k: v for k, v in m.items() if k != "rtt"} for m in clean]
        return json.dumps(static, sort_keys=True, default=str)

    def player_row(self, frame, idx, m):
        r = ctk.CTkFrame(frame, fg_color=CARD2 if idx % 2 else "transparent", corner_radius=6)
        r.pack(fill="x", pady=1)
        for i, w in enumerate(TABLE_W):
            r.grid_columnconfigure(i, weight=w, uniform="pl")
        name, bold = self._row_name(m)
        name_lbl = label(r, name, 11, TXT, bold, anchor="w")
        name_lbl.grid(row=0, column=0, sticky="w", padx=(6, 4), pady=6)
        vip = m.get("vip") or "-"
        vip_lbl = mono_label(r, vip, 10, ACC, False, anchor="w")
        vip_lbl.grid(row=0, column=1, sticky="w", padx=(0, 4), pady=6)
        if vip != "-":
            vip_lbl.configure(cursor="hand2")
            try:
                vip_lbl._label.configure(cursor="hand2")
                vip_lbl._canvas.configure(cursor="hand2")
            except Exception:
                pass
            vip_lbl.bind("<Button-1>", lambda _e, v=vip: self.do_copy_ip(v))
        rtt_lbl = label(r, self._row_rtt_text(m), 11, MUTED, anchor="w")
        rtt_lbl.grid(row=0, column=2, sticky="w", padx=(0, 4), pady=6)
        status, color = self._row_status(m)
        status_lbl = label(r, status, 11, color, anchor="w")
        status_lbl.grid(row=0, column=3, sticky="w", padx=(0, 4), pady=6)
        if self.page == "host" and not m.get("is_host") and m.get("uid"):
            ghost_button(r, "Kick", lambda uid=m["uid"]: self.do_kick(uid), color=RED,
                         hover=CARD2, border=RED, h=24, width=44, size=10).grid(
                row=0, column=4, sticky="w", padx=(0, 6), pady=4)
        else:
            label(r, "—", 11, GRAY, anchor="w").grid(row=0, column=4, sticky="w", padx=(0, 6),
                                                     pady=6)
        self._player_rows[m.get("uid")] = {
            "name": name_lbl, "vip": vip_lbl, "rtt": rtt_lbl, "status": status_lbl,
        }

    def update_player_row(self, m):
        w = self._player_rows.get(m.get("uid"))
        if not w:
            return
        name, _bold = self._row_name(m)
        if w["name"].cget("text") != name:
            w["name"].configure(text=name)
        rtt_txt = self._row_rtt_text(m)
        if w["rtt"].cget("text") != rtt_txt:
            w["rtt"].configure(text=rtt_txt)
        status, color = self._row_status(m)
        if w["status"].cget("text") != status:
            w["status"].configure(text=status, text_color=color)

    def build_topology(self, parent):
        tc = card(parent)
        tc.pack(fill="x", pady=(0, 8))
        label(tc, "Network Topology", 10, MUTED, True, anchor="w").pack(
            fill="x", padx=12, pady=(8, 0))
        cv = tk.Canvas(tc, bg=CARD, highlightthickness=0, bd=0, height=112)
        cv.pack(fill="x", padx=8, pady=(2, 6))
        self.topo_canvas = cv
        cv.bind("<Configure>", lambda _e: self.draw_topology())
        self.draw_topology()

    def draw_topology(self):
        cv = getattr(self, "topo_canvas", None)
        if cv is None or not cv.winfo_exists():
            return
        w = max(cv.winfo_width(), 200)
        rows = self._topo_rows
        clients = [m for m in rows if not m.get("is_host")][:4]
        h = 112 if not rows else (24 + len(clients) * 44 if clients else 112)
        if int(float(cv.cget("height"))) != h:
            cv.configure(height=h)
        cv.delete("all")
        self._topo_rtt_items = {}
        if not rows:
            cv.create_text(w // 2, h // 2, text="No players yet", fill=MUTED, font=(FONT, 10))
            return
        host = next((m for m in rows if m.get("is_host")), rows[0])
        hx, hy = 76, h // 2
        for i, m in enumerate(clients):
            cy = int(12 + (h - 24) * (i + 0.5) / len(clients))
            cx = w - 110
            rtt = m.get("rtt")
            rtt_txt = f"{rtt:.0f} ms" if rtt is not None else "—"
            col = ACC if m.get("online") else GRAY
            cv.create_line(hx + 22, hy, cx - 16, cy, fill=LINE if not m.get("online") else
                           ACC, width=1, dash=(4, 4))
            mx, my = (hx + 22 + cx - 16) // 2, (hy + cy) // 2
            item = cv.create_text(mx, my - 7, text=rtt_txt, fill=MUTED, font=(MONO, 8))
            self._topo_rtt_items[m.get("uid")] = item
            draw_laptop(cv, cx, cy, col, m.get("vip") or "", small=True)
        draw_laptop(cv, hx, hy, ACC, host.get("vip") or "")
        if not clients:
            cv.create_text(w - 96, h // 2, text="Waiting for players...", fill=MUTED,
                           font=(FONT, 9))

    def update_topo_rtt(self, rows):
        cv = getattr(self, "topo_canvas", None)
        if cv is None or not cv.winfo_exists():
            return
        for m in rows:
            if m.get("is_host"):
                continue
            item = self._topo_rtt_items.get(m.get("uid"))
            if item is None:
                continue
            txt = self._row_rtt_text(m)
            try:
                cv.itemconfigure(item, text=txt)
            except Exception:
                pass

    def build_diag(self, parent):
        """Build the diagnostics panel once so values update without flicker."""
        diag = card(parent)
        diag.pack(fill="x", pady=(0, 8))
        self.diag_card = diag
        label(diag, "Network Diagnostics", 10, MUTED, True, anchor="w").pack(
            fill="x", padx=12, pady=(8, 4))
        frame = ctk.CTkFrame(diag, fg_color="transparent")
        frame.pack(fill="x", padx=12, pady=(0, 6))
        self.diag_frame = frame
        self.diag_labels = []
        self.diag_vals = []
        for col in range(4):
            frame.grid_columnconfigure(col, weight=1, uniform="dg")
        for i in range(8):
            r, c = divmod(i, 4)
            cell = ctk.CTkFrame(frame, fg_color="transparent")
            cell.grid(row=r, column=c, sticky="w", padx=(0, 6), pady=2)
            k = label(cell, "", 10, MUTED)
            k.pack(side="left")
            v = label(cell, "", 10, TXT, True)
            v.pack(side="left", padx=(4, 0))
            self.diag_labels.append((k, v))
            self.diag_vals.append(None)

    def build_logbox(self, parent):
        label(parent, "Event Log", 10, MUTED, True, anchor="w").pack(
            fill="x", padx=12, pady=(2, 3))
        self.logbox = ctk.CTkTextbox(parent, height=70, fg_color=BG, border_width=1,
                                     border_color=LINE, text_color=MUTED, font=(MONO, 9),
                                     corner_radius=6)
        self.logbox.pack(fill="x", padx=12, pady=(0, 10))
        self.logbox.configure(state="normal")
        if self.log_lines:
            self.logbox.insert("end", "\n".join(self.log_lines[-100:]) + "\n")
            self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def refresh_diag(self):
        frame = getattr(self, "diag_frame", None)
        if frame is None or not frame.winfo_exists() or not self.diag_labels:
            return
        checks = local_checks(host=self.host if self.page == "host" else None,
                              client=self.client if self.page == "client" else None)
        for i, kw in enumerate(self.diag_labels):
            if i >= len(checks):
                sig = None
                ks, vs, color = "", "", TXT
                raw_v = None
            else:
                k, raw_v = checks[i]
                ks, vs = diag_text(k, raw_v)
                color = GREEN if raw_v in ("Yes", "Established") else TXT
                if raw_v in ("No", "Not established"):
                    color = YELLOW
                sig = (ks, vs, color)
            if self.diag_vals[i] == sig:
                continue
            self.diag_vals[i] = sig
            kw[0].configure(text=ks)
            kw[1].configure(text=vs, text_color=color)

    def room_footer(self, parent, red_text, red_cmd):
        foot = ctk.CTkFrame(parent, fg_color="transparent")
        foot.pack(fill="x", pady=(6, 0))
        foot.grid_columnconfigure(0, weight=1)
        self.footer_btn = ghost_button(foot, red_text, red_cmd, color=RED, hover=CARD2,
                                       border=RED, h=42, size=11)
        self.footer_btn.grid(row=0, column=0, sticky="ew")

    def build_direct_card(self, parent):
        box = card(parent)
        box.pack(fill="x", pady=(0, 8))
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=8)
        label(row, "Direct connection", 11, TXT, True).pack(side="left")
        self.adv_lbl = label(row, "", 10, MUTED)
        self.adv_lbl.pack(side="left", padx=(8, 0))
        ghost_button(row, "Set public address", self.do_set_public_address, color=MUTED, h=30,
                     width=140, size=11).pack(side="right")
        self.refresh_adv_label()

    def refresh_adv_label(self):
        lbl = getattr(self, "adv_lbl", None)
        if lbl is None or not lbl.winfo_exists():
            return
        adv = getattr(self.host, "advertise", None) if self.host else None
        if adv:
            lbl.configure(text="Friends connect to " + ", ".join(str(a) for a in adv),
                          text_color=ACC)
        else:
            pub = getattr(self.host, "public", None) if self.host else None
            if pub:
                lbl.configure(text=f"Automatic (hole punching) • public {pub[0]}:{pub[1]}",
                              text_color=MUTED)
            else:
                lbl.configure(text="Automatic (hole punching)", text_color=MUTED)

    def do_set_public_address(self):
        h = self.host
        if not h:
            return
        cur = ", ".join(str(a) for a in h.advertise) if h.advertise else ""
        val = simpledialog.askstring(
            "Direct connection",
            "Enter the public address that friends reach, for example\n"
            "2.145.149.155  or  2.145.149.155:42420\n\n"
            "Use this after you forward UDP port 42420 on your router.\n"
            "Leave the box empty to use automatic hole punching.",
            initialvalue=cur, parent=self)
        if val is None:
            return
        text = val.strip()
        try:
            entries = parse_public_addr(text, h.port)
        except ValueError as ex:
            messagebox.showerror("Direct connection", str(ex), parent=self)
            return
        h.advertise = entries or None
        if h.advertise:
            self.add_log("Direct connection address set: " + ", ".join(h.advertise))
        else:
            self.add_log("Direct connection address cleared - using automatic hole punching")
        self.refresh_adv_label()
        threading.Thread(target=lambda: h._publish_lookup(verbose=True), daemon=True).start()

    # ---------------------------------------------------------------- host page
    def build_host_page(self):
        self.clear()
        self.page = "host"
        self.title("VLan — Active Room [HOST]")
        h = self.host
        bottom = ctk.CTkFrame(self.container, fg_color=BG, corner_radius=0)
        bottom.pack(side="bottom", fill="x", padx=12, pady=(0, 8))
        hline(bottom)
        body = ctk.CTkScrollableFrame(self.container, fg_color=BG, corner_radius=0,
                                      scrollbar_button_color=LINE,
                                      scrollbar_button_hover_color=GRAY)
        body.pack(fill="both", expand=True, padx=12, pady=(8, 4))

        self.room_header(body, h.room_name, "HOSTING  •  ACTIVE", ACC, ACC)
        self.room_id_strip(body, h.room_code, f"{h.base_ip}.0/{h.prefix}",
                           self.do_copy_invite)
        self.stat_cards(body, [
            ("Virtual Network", f"{h.base_ip}.0/{h.prefix}", TXT),
            ("Your Host IP", h.host_vip, ACC),
            ("MTU", f"{DEFAULT_MTU} bytes", TXT),
            ("Encryption", "AES-GCM 256", GREEN),
        ])
        self.build_players(body, host=True)
        self.build_topology(body)
        self.build_direct_card(body)
        self.build_diag(body)
        self.build_logbox(self.diag_card)
        self.room_footer(bottom, "Stop Hosting / Leave Room", self.do_close_room)
        self.refresh_diag()
        self.host_badge.configure(text="HOSTING  •  ACTIVE")
        self.host_dot.configure(text_color=ACC)

    # ---------------------------------------------------------------- client page
    def build_client_page(self):
        self.clear()
        self.page = "client"
        self.title("VLan — Active Room [CLIENT]")
        c = self.client
        bottom = ctk.CTkFrame(self.container, fg_color=BG, corner_radius=0)
        bottom.pack(side="bottom", fill="x", padx=12, pady=(0, 8))
        hline(bottom)
        body = ctk.CTkScrollableFrame(self.container, fg_color=BG, corner_radius=0,
                                      scrollbar_button_color=LINE,
                                      scrollbar_button_hover_color=GRAY)
        body.pack(fill="both", expand=True, padx=12, pady=(8, 4))

        self.room_header(body, c.room_name, "CONNECTED", GREEN, GREEN)
        self.client_notice = label(body, "", 11, YELLOW, anchor="w", justify="left")
        self.client_notice.pack(fill="x", pady=(0, 4))
        code = c.code or c.room_id or "-"
        self.room_id_strip(body, code, f"{c.base_ip or '10.42.0'}.0/{c.prefix}",
                           self.do_copy_code)
        cards = self.stat_cards(body, [
            ("Virtual Network", f"{c.base_ip or '10.42.0'}.0/{c.prefix}", TXT),
            ("Your Virtual IP", c.vip or "-", ACC),
            ("Host IP", c.host_vip or "-", TXT),
            ("Encryption", "AES-GCM 256", GREEN),
        ])
        self.card_vip, self.card_hostip, self.card_enc = cards[1], cards[2], cards[3]
        self.card_rtt = label(body, "", 1, BG)
        self.card_members = label(body, "", 1, BG)
        self.build_players(body, host=False)
        self.build_topology(body)
        self.build_diag(body)
        self.build_logbox(self.diag_card)
        self.room_footer(bottom, "Leave Room", self.do_leave)
        self.refresh_diag()
        self.update_client_status()

    def update_client_status(self):
        c = self.client
        if not c or self.page != "client":
            return
        st = c.status()
        if st["connected"]:
            self.host_badge.configure(text="CONNECTED", text_color=GREEN)
            self.host_dot.configure(text_color=GREEN)
        elif c.running and c.joined.is_set():
            self.host_badge.configure(text="RECONNECTING", text_color=YELLOW)
            self.host_dot.configure(text_color=YELLOW)
        else:
            self.host_badge.configure(text="DISCONNECTED", text_color=RED)
            self.host_dot.configure(text_color=RED)
        self.card_vip.configure(text=st["vip"] or "-")
        self.card_hostip.configure(text=st["host_vip"] or "-")

    # ---------------------------------------------------------------- tick
    def tick_page(self):
        now = time.time()
        if self.page == "host" and self.host:
            self.rebuild_players()
        elif self.page == "client" and self.client:
            self.rebuild_players()
            self.update_client_status()
        if now - self._last_diag > 0.6:
            self._last_diag = now
            self.refresh_diag()

    # ---------------------------------------------------------------- actions
    def do_copy_code(self):
        if self.page == "host" and self.host:
            code = self.host.room_code
        elif self.client:
            code = self.client.code or self.client.room_id
        else:
            return
        self.clipboard_clear()
        self.clipboard_append(code)
        self.add_log("Room code copied: " + str(code))

    def do_copy_invite(self):
        self.do_copy_code()

    def do_copy_ip(self, vip):
        vip = str(vip or "").strip()
        if not vip or vip == "-":
            return
        self.clipboard_clear()
        self.clipboard_append(vip)
        self.add_log("Virtual IP copied: " + vip)

    def do_kick(self, uid):
        if self.host:
            self.host.kick(uid)

    def do_close_room(self):
        h = self.host
        self.host = None
        if h:
            threading.Thread(target=h.stop, daemon=True).start()
        self.build_start()
        self.set_status("Room closed.", MUTED)

    def do_leave(self):
        c = self.client
        self.client = None
        if c:
            threading.Thread(target=c.leave, daemon=True).start()
        self.build_start()
        self.set_status("You left the room.", MUTED)

    # ---------------------------------------------------------------- events
    def on_ev(self, ev):
        if not isinstance(ev, dict):
            return
        t = ev.get("t")
        if t == "invite" and self.page == "host" and hasattr(self, "code_lbl"):
            if self.host and self.host.room_code:
                self.code_lbl.configure(text=self.host.room_code)
            self.refresh_adv_label()
        elif t in ("host_lost", "closed", "kicked", "reconnected") and self.page == "client":
            self.update_client_status()
            if t == "host_lost":
                self.client_notice.configure(
                    text="Lost connection to the host. Reconnecting...", text_color=YELLOW)
                self.add_log("Host connection lost - reconnecting")
            elif t == "reconnected":
                self.client_notice.configure(text="Reconnected to the room!", text_color=GREEN)
                self.add_log("Reconnected to the host")
            elif t == "closed":
                self.client_notice.configure(text="Host closed the room.", text_color=RED)
                self.add_log("Host closed the room")
            elif t == "kicked":
                self.client_notice.configure(text="Host kicked you from the room.",
                                             text_color=RED)
                self.add_log("Host kicked you from the room.")
            if self.client and t in ("closed", "kicked"):
                threading.Thread(target=self.client.stop, kwargs={"send_leave": False},
                                 daemon=True).start()
        elif t == "state":
            self.rebuild_players()
        elif t == "error":
            self.add_log("Error: " + str(ev.get("err")))
            if self.page == "client" and hasattr(self, "client_notice"):
                self.client_notice.configure(text="Error: " + str(ev.get("err")),
                                             text_color=RED)
            elif self.page in ("start", "setup"):
                self.set_status("●  " + str(ev.get("err")), RED)
        elif t in ("join", "leave", "offline"):
            self.rebuild_players()

    # ---------------------------------------------------------------- tray
    def _init_tray(self):
        try:
            self._tray = _TrayHost(
                res_path(LOGO_FILE), TRAY_TIP,
                lambda: self.q.put(("tray", "open")),
                lambda: self.q.put(("tray", "exit")),
            )
            return self._tray.start()
        except Exception:
            return False

    def hide_to_tray(self):
        if self._exiting or self._trayed or not self._tray_ok:
            return
        self._trayed = True
        try:
            self.withdraw()
        except Exception:
            pass

    def restore_from_tray(self):
        if self._exiting:
            return
        self._trayed = False
        try:
            self.deiconify()
            self.state("normal")
            self.lift()
            self.attributes("-topmost", True)
            self.after(150, self._drop_topmost)
            self.focus_force()
        except Exception:
            pass

    def _drop_topmost(self):
        if self._exiting:
            return
        try:
            self.attributes("-topmost", False)
        except Exception:
            pass

    def _on_unmap(self, _event=None):
        if self._trayed or self._exiting or not self._tray_ok:
            return
        try:
            if self.state() == "iconic":
                self.after(10, self.hide_to_tray)
        except Exception:
            pass

    def on_close(self):
        if self._tray_ok:
            self.hide_to_tray()
        else:
            self.exit_app()

    def exit_app(self):
        if self._exiting:
            return
        self._exiting = True
        self.closing = True
        h, c = self.host, self.client
        self.host = self.client = None
        try:
            if h:
                h.stop()
            if c:
                c.leave()
        except Exception:
            pass
        self._tray_ok = False
        if self._tray:
            try:
                self._tray.stop()
            except Exception:
                pass
        try:
            self.destroy()
        except Exception:
            pass


def acquire_single_instance():
    """Return (True, handle) when this is the only running copy of the app."""
    global _SINGLE_HANDLE
    if sys.platform != "win32":
        return True, None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        ctypes.set_last_error(0)
        h = k32.CreateMutexW(None, False, SINGLE_MUTEX)
        if not h:
            return True, None
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            k32.CloseHandle(h)
            return False, None
        _SINGLE_HANDLE = h
        return True, h
    except Exception:
        return True, None


def release_single_instance(handle):
    global _SINGLE_HANDLE
    if not handle or sys.platform != "win32":
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle(handle)
    except Exception:
        pass
    if _SINGLE_HANDLE == handle:
        _SINGLE_HANDLE = None


def signal_existing_instance():
    """Ask the first copy of the app to show its window again."""
    if sys.platform != "win32":
        return
    try:
        u = ctypes.WinDLL("user32", use_last_error=True)
        u.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        u.FindWindowW.restype = wintypes.HWND
        u.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                   wintypes.LPARAM]
        hwnd = u.FindWindowW(TRAY_CLASS, None)
        if hwnd:
            u.PostMessageW(hwnd, WM_TRAY_SHOW, 0, 0)
    except Exception:
        pass


def main():
    ok, _handle = acquire_single_instance()
    if not ok:
        signal_existing_instance()
        return
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
