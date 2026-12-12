#!/usr/bin/env python3
"""
fake_voge_dash.py — a Voge (Carbit/EasyConn PXC) dashboard simulator for the PC.

Lets you test RideScreen AA without the bike. The phone keeps its normal roles:

  phone = SERVER on 10922 (PXC control), 10921 (media control), 10920 (media data)
  dash  = CLIENT, and the dash listens on 10930 for the phone's "MDNS_RESPOND" greeting.

Sequence imitated from the sniffer log (voge_keys.log, session 18:14) and EasyConnProber/PxcHandshake:

  1. phone -> :10930   0x70000010 {"phoneType":"Android","packageName":...}
     dash  -> phone    0x70000011 {"status":true}           (socket closed)
  2. dash connects to phone:10922 (CAR_CTRL)  0x10000  -> 0x10001
     dash  CLIENT_INFO 0x10010 (Voge JSON: channel 37504, flavor 51 …) -> 0x10011
  3. dash connects to phone:10922 (CAR_DATA)  0x20000  -> 0x20001
     dash  0x10040 {"supportFunction":1,"maxNaviIcon":80}, 0x103e0 {"sn":…} -> 0x103e1 + 0x201c0
  4. dash connects to phone:10921  REQ_RV_CONFIG_CAPTURE(16) 1024x512 -> RLY 17 (encoder,w,h,ext)
     REQ_RV_DATA_START(112) -> RLY 113
  5. dash  0x10450 (QUERY_TIME), 0x10740 {"enabled":1}, 0x10630 (then every 60 s)
  6. dash connects to phone:10920  REQ_RV_DATA_NEXT(114) -> [size i32 LE][H.264 access unit], ~17/s
  7. heartbeats: PXC 0x70000000 every 2 s on both 10922 sockets (acks 0x70000001),
                 media REQ_HEARTBEAT(64) every 1 s on 10921 (RLY 65)
  8. touch: media cmdType 32 on 10921, 18-byte LE body: action u16 (2 DOWN, 3 MOVE, 1 UP) | x u16 | y u16 |
            pointerId u16 | timestamp u32 | 6 zero bytes; x/y in the negotiated canvas (RLY 17 w x h).
  9. handlebar key (optional): PXC 0x10350 {"code":…,"type":2} on CAR_CTRL (app: Wi-Fi buttons must be on).

Requirements:  Python 3.9+.  For the video window:  pip install av opencv-python numpy
Without them the simulator still links and pulls frames (headless; --dump saves the raw .h264).

Usage:  python scripts/fake_voge_dash.py            (window, scale 1.0)
        python scripts/fake_voge_dash.py --scale 0.8 --dump out.h264
Keys in the window: mouse = touch · arrows/Enter/Backspace = dash keys (0x10350) · n/p next/prev ·
        space play/pause · +/- volume · a assistant · r drop link (reconnect test) · s screenshot · q/Esc quit
"""

import argparse
import json
import os
import queue
import random
import socket
import string
import struct
import sys
import threading
import time

# ---------------------------------------------------------------- protocol constants
PORT_PROBE, PORT_PXC, PORT_MCTRL, PORT_MDATA = 10930, 10922, 10921, 10920

CMD_MDNS_RESPOND = 0x70000010
CMD_MDNS_RESPOND_ACK = 0x70000011
CMD_HEARTBEAT = 0x70000000
CMD_HEARTBEAT_ACK = 0x70000001
CMD_CHANNEL_CAR_CTRL = 0x10000
CMD_CHANNEL_CAR_DATA = 0x20000
CMD_CLIENT_INFO = 0x10010
CMD_CLIENT_INFO_RLY = 0x10011
CMD_10040 = 0x10040
CMD_CHECK_SN = 0x103E0
CMD_QUERY_TIME = 0x10450
CMD_10740 = 0x10740
CMD_10630 = 0x10630
CMD_SEND_BTN_EVENT = 0x10350

REQ_CONFIG_CAPTURE, RLY_CONFIG_CAPTURE = 16, 17
REQ_TOUCH = 32
REQ_HEARTBEAT, RLY_HEARTBEAT = 64, 65
REQ_DATA_START, RLY_DATA_START = 112, 113
REQ_DATA_NEXT = 114

CMD_NAMES = {
    CMD_HEARTBEAT: "HEARTBEAT", CMD_HEARTBEAT_ACK: "HEARTBEAT_ACK",
    0x10001: "CAR_CTRL ack", 0x20001: "CAR_DATA ack", CMD_CLIENT_INFO_RLY: "CLIENT_INFO reply",
    0x10041: "0x10040 ack", 0x103E1: "CHECK_SN ack", 0x201C0: "CHECK_SN_RESULT",
    0x10451: "QUERY_TIME reply", 0x10741: "0x10740 ack", 0x10631: "0x10630 ack",
    0x10351: "BTN_EVENT ack", 0x20020: "APPSTATUS_FOREGROUND", 0x20030: "APPSTATUS_BACKGROUND",
    0x10601: "HU_TIME_SYNC ack",
}

# EasyConn MultifunctionKey codes (DashButtons.kt)
KEY_CODES = {
    "play_pause": 4167, "next": 4161, "previous": 4162, "vol_up": 4176, "vol_down": 4177,
    "assistant": 4144, "back": 4224, "left": 4355, "right": 4356, "up": 4357, "down": 4358, "enter": 4359,
}

T0 = time.time()


def log(msg):
    msg = msg.replace("—", "-").replace("…", "...")   # Windows consoles (cp1252)
    print(f"{time.strftime('%H:%M:%S')}.{int((time.time() % 1) * 1000):03d} {msg}", flush=True)


def tab_json(d):
    """The Voge firmware's JSON style: '{\\n\\t"key":\\tvalue,\\n…}' (cJSON pretty print)."""
    return "{\n" + ",\n".join(f'\t"{k}":\t{json.dumps(v, ensure_ascii=False)}' for k, v in d.items()) + "\n}"


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed by phone")
        buf += chunk
    return bytes(buf)


class Pxc:
    """16-byte CmdBaseHead framing: cmd u32 | totalLen u32 | cmd^totalLen u32 | 0 u32 (little-endian)."""

    def __init__(self, sock, label):
        self.sock, self.label, self.lock = sock, label, threading.Lock()

    def send(self, cmd, payload=b""):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        total = 16 + len(payload)
        with self.lock:
            self.sock.sendall(struct.pack("<IIII", cmd, total, cmd ^ total, 0) + payload)

    def recv(self):
        cmd, total, magic, _ = struct.unpack("<IIII", recv_exact(self.sock, 16))
        if cmd ^ total != magic:
            raise ValueError(f"bad magic on {self.label}: cmd=0x{cmd:x} len={total}")
        return cmd, (recv_exact(self.sock, total - 16) if total > 16 else b"")


class Media:
    """8-byte ReqBase framing: cmdType s16 | cmdLen u16 | token i32 (little-endian)."""

    def __init__(self, sock, label):
        self.sock, self.label, self.lock = sock, label, threading.Lock()

    def send(self, cmd_type, body=b""):
        with self.lock:
            self.sock.sendall(struct.pack("<hHi", cmd_type, len(body), 0) + body)

    def recv(self):
        cmd_type, length, _token = struct.unpack("<hHi", recv_exact(self.sock, 8))
        return cmd_type, (recv_exact(self.sock, length) if length else b"")


def text(payload, limit=200):
    if not payload:
        return ""
    try:
        s = payload.decode("utf-8")
        return " " + " ".join(s.split())[:limit]
    except UnicodeDecodeError:
        return f" <{len(payload)}b>"


# ---------------------------------------------------------------- the simulated dash
class FakeDash:
    def __init__(self, args):
        self.args = args
        self.session_lock = threading.Lock()
        self.session_id = 0
        self.stop_evt = None
        self.socks = []
        self.ctrl = None          # Pxc on CAR_CTRL
        self.mctrl = None         # Media on 10921
        self.canvas = (args.width, args.height)
        self.state = "waiting for the phone's greeting on :10930"
        self.frames = queue.Queue(maxsize=8)   # raw H.264 AUs for the decoder
        self.stats = {"pulls": 0, "frames": 0, "bytes": 0, "empty": 0}
        self.dump = open(args.dump, "wb") if args.dump else None
        self.quit = threading.Event()

    # ----- 1. greeting server on :10930
    def serve_probe(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.args.bind, PORT_PROBE))
        srv.listen(5)
        log(f"[PROBE] listening on {self.args.bind}:{PORT_PROBE} — tap Connect in the app")
        while not self.quit.is_set():
            try:
                c, addr = srv.accept()
            except OSError:
                break
            threading.Thread(target=self.on_probe, args=(c, addr), daemon=True).start()

    def on_probe(self, c, addr):
        try:
            c.settimeout(5)
            p = Pxc(c, "probe")
            cmd, payload = p.recv()
            log(f"[PROBE] <- {addr[0]} cmd=0x{cmd:08x}{text(payload)}")
            if cmd != CMD_MDNS_RESPOND:
                log("[PROBE] not a MDNS_RESPOND — ignored")
                return
            p.send(CMD_MDNS_RESPOND_ACK, json.dumps({"status": True}))
            log("[PROBE] -> 0x70000011 {\"status\":true} — dialing back")
        except Exception as e:
            log(f"[PROBE] error: {e}")
            return
        finally:
            c.close()
        phone = self.args.phone or addr[0]
        threading.Thread(target=self.run_session, args=(phone,), daemon=True).start()

    # ----- helpers
    def connect(self, phone, port):
        last = None
        for _ in range(20):                       # the phone's servers are up before it greets us
            try:
                s = socket.create_connection((phone, port), timeout=3)
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.settimeout(None)
                self.socks.append(s)
                log(f"[:{port}] connected to {phone}:{port}")
                return s
            except OSError as e:
                last = e
                time.sleep(0.25)
        raise ConnectionError(f"cannot connect to {phone}:{port}: {last}")

    def drop(self, why, stop=None):
        """End the live session. [stop] = the session the caller belongs to: a late error from an old
        session's threads must not end the new one."""
        with self.session_lock:
            if self.stop_evt is None or self.stop_evt.is_set():
                return
            if stop is not None and stop is not self.stop_evt:
                return
            self.stop_evt.set()
            log(f"[SESSION] ending: {why}")
            for s in self.socks:
                try:
                    s.close()
                except OSError:
                    pass
            self.socks = []
            self.ctrl = self.mctrl = None
            self.state = "link dropped — waiting for the phone to greet again"

    def every(self, period, fn, stop):
        def loop():
            while not stop.wait(period):
                try:
                    fn()
                except Exception as e:
                    self.drop(f"periodic send failed: {e}", stop)
                    return
        threading.Thread(target=loop, daemon=True).start()

    def client_info(self):
        info = {
            "sdkVersion": "1.0.13.1",
            "pxcVersion": "1.0.2",
            "uuid": "v23P",
            "supportMic": False,
            "HUID": self.args.huid,
            "HUName": "",
            "transportType": 2,
            "dpi": 0,
            "enableDPI": False,
            "supportConnect": 8,
            "supportFunction": 128,
            "channel": self.args.channel,
            "package_name": "",
            "version_name": "V0.0.1",
            "version_code": "",
            "flavor": self.args.flavor,
            "supportBTCall": False,
            "supportBTSetting": False,
            "supportScreenMirroring": True,
            "supportThirdPartyApp": True,
            "supportLandscapeAdaptive": True,
            "supportRVForAdb": True,
            # The sniffer log cuts CLIENT_INFO here (it was 1060 bytes). The fields below are educated guesses;
            # pass --client-info file.json to send the full original.
            "supportScreenTouch": not self.args.no_touch,
            "supportHID": False,
            "supportSyncCorrectTime": True,   # the real Voge (channel 37504) says true
            "currentHUTime": int((time.time() - T0) * 1000) + 30_000,
        }
        if self.args.client_info:
            with open(self.args.client_info, encoding="utf-8") as f:
                info = json.load(f)
        return tab_json(info)

    # ----- 2..7. the dash session
    def run_session(self, phone):
        with self.session_lock:
            if self.stop_evt is not None and not self.stop_evt.is_set():
                log("[SESSION] new greeting while linked — restarting the session")
                old = self.stop_evt
            else:
                old = None
        if old is not None:
            self.drop("phone greeted again")
        with self.session_lock:
            self.session_id += 1
            stop = self.stop_evt = threading.Event()
        try:
            self._session(phone, stop)
        except Exception as e:
            self.drop(str(e), stop)

    def _pxc_reader(self, pxc, stop, replies):
        while not stop.is_set():
            try:
                cmd, payload = pxc.recv()
            except Exception as e:
                self.drop(f"{pxc.label} closed ({e})", stop)
                return
            name = CMD_NAMES.get(cmd, "?")
            if cmd == CMD_HEARTBEAT:
                pxc.send(CMD_HEARTBEAT_ACK)
            elif cmd == CMD_HEARTBEAT_ACK:
                pass
            else:
                log(f"[{pxc.label}] <- 0x{cmd:x} ({name}) len={len(payload)}{text(payload)}")
                if cmd & 0xF == 0:                 # a phone-initiated message: ack it like the dash (cmd+1)
                    pxc.send(cmd + 1)
            if cmd not in (CMD_HEARTBEAT, CMD_HEARTBEAT_ACK):
                replies.put((cmd, payload))

    def _wait(self, replies, want, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            try:
                cmd, payload = replies.get(timeout=end - time.time())
            except queue.Empty:
                break
            if cmd == want:
                return payload
        raise TimeoutError(f"no 0x{want:x} from the phone within {timeout:.0f} s")

    def _session(self, phone, stop):
        sid = self.session_id
        self.state = f"linking to {phone}…"
        log(f"[SESSION #{sid}] phone {phone}")

        # CAR_CTRL
        ctrl = Pxc(self.connect(phone, PORT_PXC), "CAR_CTRL")
        ctrl_replies = queue.Queue()
        threading.Thread(target=self._pxc_reader, args=(ctrl, stop, ctrl_replies), daemon=True).start()
        ctrl.send(CMD_CHANNEL_CAR_CTRL)
        self._wait(ctrl_replies, CMD_CHANNEL_CAR_CTRL + 1)
        time.sleep(0.12)
        ctrl.send(CMD_CLIENT_INFO, self.client_info())
        log("[CAR_CTRL] -> CLIENT_INFO (channel %s, flavor %s)" % (self.args.channel, self.args.flavor))
        reply = self._wait(ctrl_replies, CMD_CLIENT_INFO_RLY)
        try:
            r = json.loads(reply.decode("utf-8"))
            log(f"[CAR_CTRL] phone CLIENT_INFO: supportScreenTouch={r.get('supportScreenTouch')} "
                f"supportSyncCorrectTime={r.get('supportSyncCorrectTime', '<absent>')} keys={sorted(r.keys())[:12]}…")
        except Exception:
            pass
        self.ctrl = ctrl

        # CAR_DATA
        data = Pxc(self.connect(phone, PORT_PXC), "CAR_DATA")
        data_replies = queue.Queue()
        threading.Thread(target=self._pxc_reader, args=(data, stop, data_replies), daemon=True).start()
        data.send(CMD_CHANNEL_CAR_DATA)
        self._wait(data_replies, CMD_CHANNEL_CAR_DATA + 1)
        self.every(2.0, lambda: ctrl.send(CMD_HEARTBEAT), stop)
        self.every(2.0, lambda: data.send(CMD_HEARTBEAT), stop)

        time.sleep(0.6)
        ctrl.send(CMD_10040, tab_json({"supportFunction": 1, "maxNaviIcon": 80}))
        time.sleep(0.05)
        ctrl.send(CMD_CHECK_SN, tab_json({"sn": self.args.sn}))
        log("[CAR_CTRL] -> 0x10040, 0x103e0 CHECK_SN")
        time.sleep(0.7)

        # media control :10921
        mctrl = Media(self.connect(phone, PORT_MCTRL), ":10921")
        w, h = self.args.width, self.args.height
        body = bytearray(204)
        struct.pack_into("<HHiii", body, 0, w, h, 0, 2, 2)  # w, h, fps=0, wantEncoder=2, 2 (as logged)
        body[22:27] = bytes([0x40, 0x00, 0x01, 0x02, 0x01])  # as logged; ext byte [29] = 0
        token = "".join(random.choice(string.ascii_letters + string.digits + "+/") for _ in range(171)) + "="
        body[32:204] = token.encode()
        mctrl.send(REQ_CONFIG_CAPTURE, bytes(body))
        log(f"[:10921] -> REQ_RV_CONFIG_CAPTURE {w}x{h}")
        t, rly = mctrl.recv()
        if t != RLY_CONFIG_CAPTURE or len(rly) < 8:
            raise ConnectionError(f"expected RLY 17, got {t} ({len(rly)}b)")
        enc, cw, ch = struct.unpack_from("<iHH", rly, 0)
        self.canvas = (cw, ch)
        log(f"[:10921] <- RLY_CONFIG_CAPTURE encoder={enc} canvas={cw}x{ch}")

        started = threading.Event()

        def mctrl_reader():
            while not stop.is_set():
                try:
                    t2, b2 = mctrl.recv()
                except Exception as e:
                    self.drop(f":10921 closed ({e})", stop)
                    return
                if t2 == RLY_DATA_START:
                    started.set()
                    log("[:10921] <- RLY_RV_DATA_START (113)")
                elif t2 != RLY_HEARTBEAT:
                    log(f"[:10921] <- cmdType={t2} len={len(b2)}{text(b2)}")

        threading.Thread(target=mctrl_reader, daemon=True).start()
        time.sleep(0.6)
        mctrl.send(REQ_DATA_START)
        log("[:10921] -> REQ_RV_DATA_START (112)")
        if not started.wait(5):
            raise TimeoutError("no RLY 113 — is Android Auto running on the phone?")
        self.mctrl = mctrl
        self.every(1.0, lambda: mctrl.send(REQ_HEARTBEAT), stop)

        # control messages seen right after DATA_START
        time.sleep(0.3)
        ctrl.send(CMD_QUERY_TIME)
        time.sleep(0.1)
        ctrl.send(CMD_10740, tab_json({"enabled": 1}))
        time.sleep(0.08)
        ctrl.send(CMD_10630)
        log("[CAR_CTRL] -> 0x10450 QUERY_TIME, 0x10740, 0x10630")
        self.every(60.0, lambda: ctrl.send(CMD_10630), stop)

        # media data :10920 — pull frames
        mdata_sock = self.connect(phone, PORT_MDATA)
        self.state = f"streaming from {phone} — canvas {cw}x{ch}"
        self.pull_loop(Media(mdata_sock, ":10920"), mdata_sock, stop)

    def pull_loop(self, mdata, sock, stop):
        min_gap = 1.0 / max(1.0, self.args.fps)
        first = True
        while not stop.is_set():
            t0 = time.time()
            try:
                mdata.send(REQ_DATA_NEXT)
                self.stats["pulls"] += 1
                # The phone answers within ~1.5 s or not at all (nothing queued): never misalign the stream —
                # time out only while waiting for the first byte of the size.
                sock.settimeout(2.5)
                try:
                    head = sock.recv(4)
                except socket.timeout:
                    self.stats["empty"] += 1
                    continue
                if not head:
                    raise ConnectionError("closed by phone")
                sock.settimeout(15)
                head += recv_exact(sock, 4 - len(head))
                size = struct.unpack("<i", head)[0]
                if size <= 0 or size > 16 * 1024 * 1024:
                    raise ValueError(f"absurd frame size {size}")
                au = recv_exact(sock, size)
            except Exception as e:
                self.drop(f":10920 {e}", stop)
                return
            self.stats["frames"] += 1
            self.stats["bytes"] += size
            if first:
                log(f"[:10920] first frame {size} b (starts {au[:6].hex(' ')})")
                first = False
            if self.dump:
                self.dump.write(au)
            try:
                self.frames.put_nowait(au)
            except queue.Full:
                pass                                # decoder behind: drop (next IDR resyncs)
            gap = time.time() - t0
            if gap < min_gap:
                time.sleep(min_gap - gap)

    # ----- input to the phone
    def touch(self, action, x, y, pointer=0):
        m = self.mctrl
        if m is None:
            if action == 2:
                log("[TOUCH] not streaming yet - ignored")
            return
        cw, ch = self.canvas
        x = max(0, min(cw - 1, int(x)))
        y = max(0, min(ch - 1, int(y)))
        body = struct.pack("<HHHHI", action, x, y, pointer, int((time.time() - T0) * 1000) & 0xFFFFFFFF) + bytes(6)
        try:
            m.send(REQ_TOUCH, body)
        except Exception as e:
            self.drop(f"touch send failed: {e}")
            return
        if action != 3:
            log(f"[TOUCH] {'DOWN' if action == 2 else 'UP'} {x},{y}")

    def key(self, name, kind=2):
        c = self.ctrl
        if c is None:
            log("[KEY] not linked yet - ignored")
            return
        code = KEY_CODES[name]
        try:
            c.send(CMD_SEND_BTN_EVENT, tab_json({"code": code, "type": kind}))
            log(f"[KEY] -> 0x10350 {name} code={code} type={kind}")
        except Exception as e:
            self.drop(f"key send failed: {e}")

    # ----- status
    def stats_loop(self):
        last = dict(self.stats)
        while not self.quit.wait(5):
            s = dict(self.stats)
            d = {k: s[k] - last[k] for k in s}
            last = s
            if d["pulls"]:
                log(f"[STATS] 5 s: pulls {d['pulls']} frames {d['frames']} ({d['frames'] / 5:.1f}/s, "
                    f"{d['bytes'] / 5 / 1024:.0f} KiB/s) empty {d['empty']} · total frames {s['frames']}")


# ---------------------------------------------------------------- video window (optional)
def decoder_thread(dash, latest):
    import av  # noqa: F401 (checked by caller)
    codec = av.CodecContext.create("h264", "r")
    decoded = 0
    while not dash.quit.is_set():
        try:
            au = dash.frames.get(timeout=0.5)
        except queue.Empty:
            continue
        try:
            for pkt in codec.parse(au):
                for fr in codec.decode(pkt):
                    latest["img"] = fr.to_ndarray(format="bgr24")
                    decoded += 1
                    if decoded == 1:
                        log(f"[VIDEO] first picture decoded {fr.width}x{fr.height}")
        except Exception as e:
            log(f"[VIDEO] decode error (waiting for the next keyframe): {e}")


def run_window(dash):
    import cv2
    import numpy as np

    latest = {"img": None}
    threading.Thread(target=decoder_thread, args=(dash, latest), daemon=True).start()
    win = "Fake Voge dash"
    cv2.namedWindow(win, cv2.WINDOW_AUTOSIZE)
    view = {"w": 1, "h": 1, "down": False, "last_move": 0.0}

    def to_canvas(x, y):
        cw, ch = dash.canvas
        return x * cw / view["w"], y * ch / view["h"]

    def on_mouse(event, x, y, flags, _):
        if event == cv2.EVENT_LBUTTONDOWN:
            view["down"] = True
            dash.touch(2, *to_canvas(x, y))
        elif event == cv2.EVENT_MOUSEMOVE and view["down"]:
            now = time.time()
            if now - view["last_move"] >= 1 / 60:
                view["last_move"] = now
                dash.touch(3, *to_canvas(x, y))
        elif event == cv2.EVENT_LBUTTONUP and view["down"]:
            view["down"] = False
            dash.touch(1, *to_canvas(x, y))

    cv2.setMouseCallback(win, on_mouse)
    keymap = {
        2424832: "left", 2555904: "right", 2490368: "up", 2621440: "down",       # Windows arrows
        65361: "left", 65363: "right", 65362: "up", 65364: "down",               # X11 arrows
        13: "enter", 10: "enter", 8: "back",
        ord("n"): "next", ord("p"): "previous", ord(" "): "play_pause",
        ord("+"): "vol_up", ord("="): "vol_up", ord("-"): "vol_down", ord("a"): "assistant",
    }
    shot = 0
    while not dash.quit.is_set():
        img = latest["img"]
        cw, ch = dash.canvas
        if img is None:
            img = np.zeros((ch, cw, 3), np.uint8)
            cv2.putText(img, "Fake Voge dash", (30, 60), cv2.FONT_HERSHEY_SIMPLEX, 1.2, (0, 200, 255), 2)
            cv2.putText(img, dash.state, (30, 110), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (220, 220, 220), 1)
        disp_w, disp_h = int(cw * dash.args.scale), int(ch * dash.args.scale)
        if (img.shape[1], img.shape[0]) != (disp_w, disp_h):
            img = cv2.resize(img, (disp_w, disp_h), interpolation=cv2.INTER_AREA)
        view["w"], view["h"] = disp_w, disp_h
        cv2.imshow(win, img)
        k = cv2.waitKeyEx(15)
        if k in (ord("q"), 27):
            break
        if k == ord("r"):
            dash.drop("r pressed (reconnect test)")
            latest["img"] = None
        elif k == ord("s"):
            shot += 1
            name = f"fake_dash_{shot}.png"
            cv2.imwrite(name, img)
            log(f"saved {os.path.abspath(name)}")
        elif k in keymap:
            dash.key(keymap[k])
        try:
            if cv2.getWindowProperty(win, cv2.WND_PROP_VISIBLE) < 1:
                break
        except cv2.error:
            break
    dash.quit.set()
    cv2.destroyAllWindows()


def main():
    ap = argparse.ArgumentParser(description="Voge dash simulator for RideScreen AA (PC side).")
    ap.add_argument("--bind", default="0.0.0.0", help="address to listen on for :10930 (default all)")
    ap.add_argument("--phone", help="phone IP to dial back (default: whoever greeted us on :10930)")
    ap.add_argument("--width", type=int, default=1024, help="canvas width asked in CONFIG_CAPTURE (Voge: 1024)")
    ap.add_argument("--height", type=int, default=512, help="canvas height (Voge: 512)")
    ap.add_argument("--fps", type=float, default=20.0, help="max frame pulls per second (Voge ~17)")
    ap.add_argument("--scale", type=float, default=1.0, help="window scale")
    ap.add_argument("--channel", default="37504", help="CLIENT_INFO channel (Voge 37504)")
    ap.add_argument("--flavor", type=int, default=51, help="CLIENT_INFO flavor (Voge 51)")
    ap.add_argument("--huid", default="DC0D30000000", help="CLIENT_INFO HUID (12 hex; your dash's from the log if you like)")
    ap.add_argument("--sn", default="SIMVOGE0000000000000A", help="serial sent in CHECK_SN (0x103e0)")
    ap.add_argument("--client-info", help="JSON file to send as CLIENT_INFO instead of the built-in one")
    ap.add_argument("--no-touch", action="store_true", help="declare supportScreenTouch=false")
    ap.add_argument("--headless", action="store_true", help="no window, even if av/opencv are installed")
    ap.add_argument("--dump", help="write the raw H.264 stream to this file (play with ffplay)")
    args = ap.parse_args()

    dash = FakeDash(args)
    threading.Thread(target=dash.serve_probe, daemon=True).start()
    threading.Thread(target=dash.stats_loop, daemon=True).start()

    window = not args.headless
    if window:
        try:
            import av  # noqa: F401
            import cv2  # noqa: F401
            import numpy  # noqa: F401
        except ImportError as e:
            log(f"no video window ({e.name} missing): pip install av opencv-python numpy — running headless")
            window = False
    try:
        if window:
            run_window(dash)
        else:
            while not dash.quit.wait(1):
                pass
    except KeyboardInterrupt:
        pass
    dash.quit.set()
    dash.drop("simulator closed")
    if dash.dump:
        dash.dump.close()
        log(f"H.264 saved to {os.path.abspath(args.dump)}  (ffplay -f h264 {args.dump})")


if __name__ == "__main__":
    sys.exit(main())
