"""
Secure Remote Desk - home PC agent
==================================
Run on the PC you want to control. It waits for encrypted connection requests and,
only if the passphrase-derived key AND a fresh authenticator code are valid, streams
the screen and accepts mouse/keyboard input over an encrypted WebRTC link.

There is deliberately NO file transfer, NO clipboard sync and NO shell access.

    python agent.py --setup     # first time: create passphrase + authenticator
    python agent.py             # run the agent
"""
import argparse
import asyncio
import base64
import fractions
import getpass
import hashlib
import json
import logging
import os
import secrets
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)  # True when running as the packaged .exe
APP_DIR = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("RDESK_CONFIG", APP_DIR / "config.json"))
PBKDF2_ITER = 600_000
MAX_CLOCK_SKEW_MS = 90_000
MAX_FAILED = 5
LOCKOUT_SECONDS = 15 * 60
IDLE_TIMEOUT = 30 * 60

log = logging.getLogger("rdesk")


# --------------------------------------------------------------------------- crypto
def norm_id(s: str) -> str:
    return "".join(ch for ch in s.lower() if ch.isalnum())


def derive(passphrase: str, device_id: str):
    import unicodedata
    raw = hashlib.pbkdf2_hmac(
        "sha256",
        unicodedata.normalize("NFKC", passphrase).encode(),
        ("rdesk-v1:" + norm_id(device_id)).encode(),
        PBKDF2_ITER,
        dklen=64,
    )
    key = raw[:32]
    topic_id = hashlib.sha256(raw[32:]).hexdigest()[:40]
    return key, topic_id


def seal(key: bytes, obj: dict, direction: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    iv = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(iv, json.dumps(obj).encode(), ("rdesk-v1:" + direction).encode())
    return base64.b64encode(iv + ct).decode()


def unseal(key: bytes, text: str, direction: str) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    data = base64.b64decode(text)
    pt = AESGCM(key).decrypt(data[:12], data[12:], ("rdesk-v1:" + direction).encode())
    return json.loads(pt)


# --------------------------------------------------------------------------- setup
def setup():
    import pyotp
    print("\n=== Secure Remote Desk - setup ===\n")
    if CONFIG_PATH.exists():
        if input(f"{CONFIG_PATH} exists. Overwrite (old credentials stop working)? [y/N] ").lower() != "y":
            return
    while True:
        p1 = getpass.getpass("Choose a passphrase (min 16 chars, e.g. 4-5 random words): ")
        if len(p1) < 16:
            print("  Too short.")
            continue
        if getpass.getpass("Repeat passphrase: ") != p1:
            print("  Did not match.")
            continue
        break
    raw_id = secrets.token_hex(6)  # 12 hex chars, shown as xxxx-xxxx-xxxx
    device_id = "-".join(raw_id[i:i + 4] for i in range(0, 12, 4))
    print("\nDeriving key (a few seconds)...")
    key, topic_id = derive(p1, device_id)
    totp_secret = pyotp.random_base32()
    cfg = {
        "device_id": device_id,
        "key": key.hex(),
        "topic_id": topic_id,
        "totp_secret": totp_secret,
        "broker_host": "broker.hivemq.com",
        "broker_port": 8884,
        "broker_path": "/mqtt",
        "monitor": 1,
        "fps": 15,
        "max_width": 1600,
    }
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
    try:
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass

    uri = pyotp.TOTP(totp_secret).provisioning_uri(name=f"home-pc ({device_id})", issuer_name="SecureRemoteDesk")
    print("\nSetup complete.\n")
    print(f"  Device ID : {device_id}")
    print("  Passphrase: (the one you just typed - it is NOT stored, only a key derived from it)\n")
    print("Scan this QR code with Google Authenticator / Microsoft Authenticator:\n")
    try:
        import qrcode
        qr = qrcode.QRCode(border=1)
        qr.add_data(uri)
        qr.print_ascii(invert=True)
    except Exception:
        pass
    print(f"\nOr enter this key manually: {totp_secret}\n")
    print("Keep config.json private - anyone with it plus a code could connect.\n")


# --------------------------------------------------------------------------- screen
class ScreenTrack:
    """aiortc video track that captures the screen with mss."""

    def __new__(cls, *a, **kw):
        from aiortc import VideoStreamTrack

        class _Track(VideoStreamTrack):
            def __init__(self, monitor_index, fps, max_width):
                super().__init__()
                self.fps = max(1, min(int(fps), 30))
                self.max_width = int(max_width)
                self.monitor_index = monitor_index
                self.pool = ThreadPoolExecutor(max_workers=1)  # mss must stay on one thread
                self.local = threading.local()
                self._start = None
                self._ts = 0

            def _grab(self):
                import mss
                import numpy as np
                if not hasattr(self.local, "sct"):
                    self.local.sct = mss.mss()
                sct = self.local.sct
                mon = sct.monitors[self.monitor_index if self.monitor_index < len(sct.monitors) else 1]
                shot = sct.grab(mon)
                return np.asarray(shot)  # BGRA

            async def recv(self):
                import av
                if self._start is None:
                    self._start = time.time()
                    self._ts = 0
                else:
                    self._ts += int(90000 / self.fps)
                    wait = self._start + self._ts / 90000 - time.time()
                    if wait > 0:
                        await asyncio.sleep(wait)
                arr = await asyncio.get_running_loop().run_in_executor(self.pool, self._grab)
                frame = av.VideoFrame.from_ndarray(arr, format="bgra")
                h, w = arr.shape[:2]
                if w > self.max_width:
                    nh = int(h * self.max_width / w) // 2 * 2
                    frame = frame.reformat(width=self.max_width // 2 * 2, height=nh, format="yuv420p")
                else:
                    frame = frame.reformat(width=w // 2 * 2, height=h // 2 * 2, format="yuv420p")
                frame.pts = self._ts
                frame.time_base = fractions.Fraction(1, 90000)
                return frame

            def stop(self):
                super().stop()
                self.pool.shutdown(wait=False)

        return _Track(*a, **kw)


# --------------------------------------------------------------------------- input
class InputController:
    def __init__(self, monitor_index):
        from pynput.keyboard import Controller as KB, Key
        from pynput.mouse import Button, Controller as MS
        import mss
        self.kb, self.ms, self.Key, self.Button = KB(), MS(), Key, Button
        with mss.mss() as sct:
            mons = sct.monitors
            self.mon = mons[monitor_index if monitor_index < len(mons) else 1]
        self.pressed_keys = set()
        self.pressed_buttons = set()
        self.codemap = self._build_codemap()

    def _build_codemap(self):
        K = self.Key
        m = {}
        for c in "abcdefghijklmnopqrstuvwxyz":
            m["Key" + c.upper()] = c
        for d in "0123456789":
            m["Digit" + d] = d
        punct = {
            "Minus": "-", "Equal": "=", "BracketLeft": "[", "BracketRight": "]", "Backslash": "\\",
            "Semicolon": ";", "Quote": "'", "Backquote": "`", "Comma": ",", "Period": ".", "Slash": "/",
            "IntlBackslash": "\\", "NumpadDivide": "/", "NumpadMultiply": "*", "NumpadSubtract": "-",
            "NumpadAdd": "+", "NumpadDecimal": ".",
        }
        m.update(punct)
        for d in "0123456789":
            m["Numpad" + d] = d
        named = {
            "Enter": "enter", "NumpadEnter": "enter", "Escape": "esc", "Backspace": "backspace", "Tab": "tab",
            "Space": "space", "ShiftLeft": "shift_l", "ShiftRight": "shift_r", "ControlLeft": "ctrl_l",
            "ControlRight": "ctrl_r", "AltLeft": "alt_l", "AltRight": "alt_r", "MetaLeft": "cmd",
            "MetaRight": "cmd_r", "OSLeft": "cmd", "OSRight": "cmd_r", "CapsLock": "caps_lock",
            "ArrowUp": "up", "ArrowDown": "down", "ArrowLeft": "left", "ArrowRight": "right",
            "Home": "home", "End": "end", "PageUp": "page_up", "PageDown": "page_down",
            "Insert": "insert", "Delete": "delete", "ContextMenu": "menu", "PrintScreen": "print_screen",
            "ScrollLock": "scroll_lock", "Pause": "pause", "NumLock": "num_lock",
        }
        for i in range(1, 21):
            named[f"F{i}"] = f"f{i}"
        for code, name in named.items():
            k = getattr(K, name, None)
            if k is not None:
                m[code] = k
        return m

    def _xy(self, msg):
        x = min(max(float(msg["x"]), 0.0), 1.0)
        y = min(max(float(msg["y"]), 0.0), 1.0)
        return (int(self.mon["left"] + x * (self.mon["width"] - 1)),
                int(self.mon["top"] + y * (self.mon["height"] - 1)))

    def _button(self, b):
        return {0: self.Button.left, 1: self.Button.middle, 2: self.Button.right}.get(int(b))

    def handle(self, msg):
        t = msg.get("t")
        if t == "mm":
            self.ms.position = self._xy(msg)
        elif t in ("md", "mu"):
            btn = self._button(msg.get("b", 0))
            if btn is None:
                return
            if "x" in msg:
                self.ms.position = self._xy(msg)
            if t == "md":
                self.ms.press(btn)
                self.pressed_buttons.add(btn)
            else:
                self.ms.release(btn)
                self.pressed_buttons.discard(btn)
        elif t == "wh":
            dx = max(-20, min(20, int(msg.get("dx", 0))))
            dy = max(-20, min(20, int(msg.get("dy", 0))))
            self.ms.scroll(dx, dy)
        elif t in ("kd", "ku"):
            key = self.codemap.get(str(msg.get("c", "")))
            if key is None:
                k = str(msg.get("k", ""))
                key = k if len(k) == 1 else None  # fallback for unusual layouts
            if key is None:
                return
            if t == "kd":
                self.kb.press(key)
                self.pressed_keys.add(key)
            else:
                self.kb.release(key)
                self.pressed_keys.discard(key)

    def release_all(self):
        for k in list(self.pressed_keys):
            try:
                self.kb.release(k)
            except Exception:
                pass
        for b in list(self.pressed_buttons):
            try:
                self.ms.release(b)
            except Exception:
                pass
        self.pressed_keys.clear()
        self.pressed_buttons.clear()


# --------------------------------------------------------------------------- agent
class Agent:
    def __init__(self, cfg):
        import pyotp
        self.cfg = cfg
        self.key = bytes.fromhex(cfg["key"])
        self.topic_id = cfg["topic_id"]
        self.totp = pyotp.TOTP(cfg["totp_secret"])
        self.seen_nonces = {}
        self.last_totp_counter = -1
        self.failed = 0
        self.locked_until = 0
        self.pc = None
        self.track = None
        self.inp = None
        self.last_input = time.time()
        self.loop = None
        self.mqtt = None

    # ---- MQTT (runs in its own thread, hands messages to asyncio) ----
    def start_mqtt(self):
        import paho.mqtt.client as mqtt
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="rda_" + secrets.token_hex(8), transport="websockets")
        c.tls_set()
        c.ws_set_options(path=self.cfg.get("broker_path", "/mqtt"))
        c.reconnect_delay_set(2, 60)
        topic = f"rdesk/{self.topic_id}/agent"

        def on_connect(client, userdata, flags, rc, props=None):
            if not rc.is_failure:
                client.subscribe(topic, qos=1)
                log.info("Online and waiting for connections (Device ID %s)", self.cfg["device_id"])
            else:
                log.warning("Broker refused connection: %s", rc)

        def on_message(client, userdata, msg):
            if len(msg.payload) > 64 * 1024:
                return
            asyncio.run_coroutine_threadsafe(self.on_signal(msg.payload.decode(errors="ignore")), self.loop)

        def on_disconnect(client, userdata, flags, rc, props=None):
            log.warning("Lost broker connection, reconnecting...")

        c.on_connect, c.on_message, c.on_disconnect = on_connect, on_message, on_disconnect
        c.connect_async(self.cfg["broker_host"], int(self.cfg["broker_port"]), keepalive=60)
        c.loop_start()
        self.mqtt = c

    def reply(self, session, obj):
        obj["session"] = session
        self.mqtt.publish(f"rdesk/{self.topic_id}/c/{session}", seal(self.key, obj, "a2c"), qos=1)

    # ---- authentication ----
    async def on_signal(self, text):
        try:
            msg = unseal(self.key, text, "c2a")
        except Exception:
            return  # not encrypted with our key -> silently ignore (attacker / noise)

        session = str(msg.get("session", ""))
        if not session.isalnum() or len(session) != 32:
            return
        now_ms = time.time() * 1000
        if abs(now_ms - float(msg.get("ts", 0))) > MAX_CLOCK_SKEW_MS:
            log.warning("Rejected request: timestamp out of range (check PC clocks)")
            return self.reply(session, {"type": "error", "error": "Request expired - check the clock on both PCs."})
        nonce = str(msg.get("nonce", ""))
        self.seen_nonces = {n: t for n, t in self.seen_nonces.items() if now_ms - t < 2 * MAX_CLOCK_SKEW_MS}
        if not nonce or nonce in self.seen_nonces:
            log.warning("Rejected replayed request")
            return
        self.seen_nonces[nonce] = now_ms

        if time.time() < self.locked_until:
            mins = int((self.locked_until - time.time()) / 60) + 1
            return self.reply(session, {"type": "error", "error": f"Too many wrong codes. Locked for {mins} more min."})

        code = str(msg.get("totp", ""))
        counter = None
        for off in (-1, 0, 1):
            ctr = int(time.time() // 30) + off
            if secrets.compare_digest(self.totp.at(ctr * 30), code):
                counter = ctr
                break
        if counter is None or counter <= self.last_totp_counter:
            self.failed += 1
            log.warning("Wrong/reused authenticator code (%d/%d)", self.failed, MAX_FAILED)
            if self.failed >= MAX_FAILED:
                self.locked_until = time.time() + LOCKOUT_SECONDS
                self.failed = 0
                log.warning("LOCKED for %d minutes", LOCKOUT_SECONDS // 60)
            return self.reply(session, {"type": "error", "error": "Wrong or already-used code. Wait for a new code."})
        self.failed = 0
        self.last_totp_counter = counter

        if msg.get("type") != "offer" or not isinstance(msg.get("sdp"), str):
            return
        try:
            await self.start_session(session, msg["sdp"])
        except Exception as e:
            log.exception("Session setup failed")
            self.reply(session, {"type": "error", "error": f"Agent error: {e}"})

    # ---- WebRTC session ----
    async def start_session(self, session, offer_sdp):
        from aiortc import RTCConfiguration, RTCIceServer, RTCPeerConnection, RTCSessionDescription

        await self.end_session("replaced by new authenticated session")
        log.info(">>> REMOTE SESSION STARTING <<<")
        try:  # higher quality than aiortc default
            import aiortc.codecs.vpx as vpx
            vpx.MAX_BITRATE = 4_000_000
        except Exception:
            pass

        ice = [RTCIceServer(urls=["stun:stun.l.google.com:19302"])]
        if self.cfg.get("turn_url"):
            ice.append(RTCIceServer(urls=[self.cfg["turn_url"]], username=self.cfg.get("turn_user"),
                                    credential=self.cfg.get("turn_pass")))
        pc = RTCPeerConnection(RTCConfiguration(iceServers=ice))
        self.pc = pc
        self.inp = InputController(int(self.cfg.get("monitor", 1)))
        self.track = ScreenTrack(int(self.cfg.get("monitor", 1)), self.cfg.get("fps", 15), self.cfg.get("max_width", 1600))
        self.last_input = time.time()

        @pc.on("datachannel")
        def on_dc(channel):
            @channel.on("message")
            def on_message(data):
                if pc is not self.pc or not isinstance(data, str) or len(data) > 2048:
                    return
                try:
                    self.inp.handle(json.loads(data))
                    self.last_input = time.time()
                except Exception as e:
                    log.debug("bad input: %s", e)

        @pc.on("connectionstatechange")
        async def on_state():
            log.info("Connection state: %s", pc.connectionState)
            if pc.connectionState in ("failed", "closed") and pc is self.pc:
                await self.end_session(pc.connectionState)

        await pc.setRemoteDescription(RTCSessionDescription(sdp=offer_sdp, type="offer"))
        pc.addTrack(self.track)  # attaches to the browser's recvonly video transceiver
        await pc.setLocalDescription(await pc.createAnswer())
        self.reply(session, {"type": "answer", "sdp": pc.localDescription.sdp})

    async def end_session(self, reason=""):
        pc, self.pc = self.pc, None
        if self.inp:
            self.inp.release_all()
        if self.track:
            try:
                self.track.stop()
            except Exception:
                pass
            self.track = None
        if pc:
            await pc.close()
            log.info("<<< REMOTE SESSION ENDED (%s) >>>", reason)

    async def watchdog(self):
        while True:
            await asyncio.sleep(30)
            if self.pc and time.time() - self.last_input > IDLE_TIMEOUT:
                await self.end_session("idle timeout")

    async def run(self):
        self.loop = asyncio.get_running_loop()
        self.start_mqtt()
        await self.watchdog()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--setup", action="store_true", help="create passphrase and authenticator")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--selftest", action="store_true", help="check that all components load (used by the build)")
    args = ap.parse_args()

    if args.selftest:
        import aiortc, av, mss, numpy, paho.mqtt.client, pyotp, qrcode  # noqa: F401
        from pynput import keyboard, mouse  # noqa: F401
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        k, t = derive("selftest passphrase 123", "aaaa-bbbb-cccc")
        assert unseal(k, seal(k, {"ok": 1}, "x"), "x") == {"ok": 1}
        print("SELFTEST OK")
        return

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s  %(message)s", datefmt="%Y-%m-%d %H:%M:%S",
                        handlers=[logging.StreamHandler(), logging.FileHandler(CONFIG_PATH.with_name("agent.log"))])
    for noisy in ("aioice", "aiortc", "paho"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    if args.setup:
        return setup()
    if not CONFIG_PATH.exists():  # first double-click: run setup, then start
        setup()
        if not CONFIG_PATH.exists():
            return
        print("Starting the agent now...\n")

    if sys.platform == "win32":  # make screen and mouse coordinates match on scaled (125%/150%) displays
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass

    cfg = json.loads(CONFIG_PATH.read_text())
    print(f"Secure Remote Desk agent - Device ID {cfg['device_id']}  (Ctrl+C to stop)")
    try:
        asyncio.run(Agent(cfg).run())
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        logging.exception("Fatal error")
        if FROZEN:  # keep the window open so the error can be read
            input("\nPress Enter to close...")
        raise
