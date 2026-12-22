#!/usr/local/bin/python3
"""
Standalone on-demand VNC server (RFB 3.8) for Sipeed NanoKVM Pro.

Designed to run alongside NanoKVM-Server without replacing NanoKVM mode:
  - Zero idle overhead: sleeps in asyncio/epoll at 0% CPU when no VNC client is connected;
    opens NanoKVM-Server streams and HID WebSocket strictly on-demand after authentication.
  - System-login authentication: verifies username + password directly against NanoKVM-Server's
    POST /api/auth/login (bcrypt-backed WebUI account), supporting:
      * VeNCrypt 0.2 (X509Plain / TLSPlain / Plain) using /etc/kvm/server.crt & server.key
        -> Jump Desktop, TigerVNC, Remmina, Screens, AVNC
      * Apple Diffie-Hellman (RFB Security Type 30)
        -> macOS Screen Sharing (vnc://) and Jump Desktop
      * Optional legacy VNCAuth (type 2 / VeNCrypt X509VNCAuth / TLSVNCAuth) ONLY when
        /etc/kvm/vncpasswd manually exists.
  - Video (zero software transcoding):
      * Open H.264 (RFB encoding 50) from /api/stream/h264/direct for H.264-capable viewers
        (uses NanoKVM's Screen Bitrate, GOP, FPS, and Rate Control Mode).
      * TightJPEG (RFB encoding 7) from /api/stream/mjpeg for Jump Desktop / macOS Screen
        Sharing / RealVNC / Screens (respects the VNC client's TightJPEG quality level 10..100
        via /api/stream/quality without touching H.264/H.265 Bitrate).
      * Automatic Raw (encoding 0) fallback via Pillow for minimal clients.
      * Dynamic DesktopSize resize whenever host resolution changes.
  - HID input via NanoKVM-Server's local /api/ws (shares NanoKVM's HID mutex):
      * QEMU Extended Keys (AT-1 scancodes), standard X11 KeySyms (with Jump Desktop
        missing-Shift workaround), absolute pointer, scroll wheel, Back/Forward buttons.
      * Clean key/button release on disconnect.
      * VNC clipboard paste via configurable chord (default Ctrl+Option/Alt+P) -> POST /api/hid/paste.
"""

import asyncio
import hashlib
import io
import json
import logging
import os
import secrets
import signal
import socket
import ssl
import struct
import sys
import time

import aiohttp
import yaml
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from evdev import ecodes
from PIL import Image as PilImage

# Pre-installed PiKVM libraries on NanoKVM Pro (Python 3.13)
from kvmd.apps.vnc.render import make_text_jpeg
from kvmd.apps.vnc.rfb.crypto import rfb_encrypt_challenge, rfb_make_challenge
from kvmd.apps.vnc.rfb.encodings import RfbClientEncodings, RfbEncodings
from kvmd.keyboard.keysym import SymmapModifiers, build_symmap
from kvmd.keyboard.mappings import AT1_TO_EVDEV, EvdevModifiers, KEYMAP, WEB_TO_EVDEV, X11Modifiers

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [nanokvm-vnc] %(levelname)s: %(message)s",
)
log = logging.getLogger("nanokvm-vnc")

SERVER_YAML_PATH = os.environ.get("KVM_SERVER_YAML", "/etc/kvm/server.yaml")
VNC_CONFIG_PATH = os.environ.get("KVM_VNC_CONFIG", "/etc/kvm/vnc-config.json")
VNCPASSWD_PATH = os.environ.get("KVM_VNCPASSWD", "/etc/kvm/vncpasswd")
KEYMAP_PATH = os.environ.get("KVM_KEYMAP", "/usr/share/kvmd/keymaps/en-us")
VNC_HOST = os.environ.get("KVM_VNC_HOST", "0.0.0.0")
VNC_PORT = int(os.environ.get("KVM_VNC_PORT", "5900"))
SCROLL_RATE = int(os.environ.get("KVM_VNC_SCROLL_RATE", "2"))

DEFAULT_PASTE_HOTKEY = {
    "ctrl": True,
    "alt": True,
    "shift": False,
    "meta": False,
    "code": "KeyP",
}

# Fallback for macOS/iPadOS Option+<letter> Unicode keysyms when Alt is held without Ctrl
MAC_OPTION_UNICODE_TO_EVDEV = {
    0x00E5: ecodes.KEY_A, 0x010000E5: ecodes.KEY_A,  # å (Option+A)
    0x0100222B: ecodes.KEY_B,                         # ∫ (Option+B)
    0x00E7: ecodes.KEY_C, 0x010000E7: ecodes.KEY_C,  # ç (Option+C)
    0x01002202: ecodes.KEY_D,                         # ∂ (Option+D)
    0x01000192: ecodes.KEY_F,                         # ƒ (Option+F)
    0x00A9: ecodes.KEY_G, 0x010000A9: ecodes.KEY_G,  # © (Option+G)
    0x010002D9: ecodes.KEY_H,                         # ˙ (Option+H)
    0x01002206: ecodes.KEY_J,                         # ∆ (Option+J)
    0x010002DA: ecodes.KEY_K,                         # ˚ (Option+K)
    0x00AC: ecodes.KEY_L, 0x010000AC: ecodes.KEY_L,  # ¬ (Option+L)
    0x00B5: ecodes.KEY_M, 0x010000B5: ecodes.KEY_M,  # µ (Option+M)
    0x00F8: ecodes.KEY_O, 0x010000F8: ecodes.KEY_O,  # ø (Option+O)
    0x03C0: ecodes.KEY_P, 0x010003C0: ecodes.KEY_P,  # π (Option+P)
    0x01000153: ecodes.KEY_Q,                         # œ (Option+Q)
    0x00AE: ecodes.KEY_R, 0x010000AE: ecodes.KEY_R,  # ® (Option+R)
    0x00DF: ecodes.KEY_S, 0x010000DF: ecodes.KEY_S,  # ß (Option+S)
    0x01002020: ecodes.KEY_T,                         # † (Option+T)
    0x0100221A: ecodes.KEY_V,                         # √ (Option+V)
    0x01002211: ecodes.KEY_W,                         # ∑ (Option+W)
    0x01002248: ecodes.KEY_X,                         # ≈ (Option+X)
    0x00A5: ecodes.KEY_Y, 0x010000A5: ecodes.KEY_Y,  # ¥ (Option+Y)
    0x010003A9: ecodes.KEY_Z,                         # Ω (Option+Z)
}

# RFC 2409 Second Oakley Group (1024-bit safe prime, 128 bytes) for Apple DH (RFB type 30)
APPLE_DH_GENERATOR = 2
APPLE_DH_KEY_LEN = 128
APPLE_DH_PRIME_BYTES = bytes.fromhex(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
    "FFFFFFFFFFFFFFFF"
)
APPLE_DH_PRIME_INT = int.from_bytes(APPLE_DH_PRIME_BYTES, "big")

# NanoKVM-Server /api/ws message types & USB mouse button bitmasks
WS_HEARTBEAT = 0
WS_KEYBOARD = 1
WS_MOUSE = 2

MOUSE_BTN_LEFT = 1
MOUSE_BTN_RIGHT = 2
MOUSE_BTN_MIDDLE = 4
MOUSE_BTN_BACK = 8
MOUSE_BTN_FORWARD = 16


class RfbError(Exception):
    pass


class RfbClosed(Exception):
    pass


class VncPasteHotkeyConfig:
    """Live-reloading cache for /etc/kvm/vnc-config.json (changes apply immediately without VNC restart)."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._mtime: float = -1.0
        self._last_check: float = 0.0
        self.enabled: bool = True
        self.ctrl: bool = True
        self.alt: bool = True
        self.shift: bool = False
        self.meta: bool = False
        self.code: str = "KeyP"
        self.ev_code: int = WEB_TO_EVDEV.get("KeyP", ecodes.KEY_P)
        self.refresh(force=True)

    def _apply_defaults(self) -> None:
        self.enabled = True
        self.ctrl = bool(DEFAULT_PASTE_HOTKEY["ctrl"])
        self.alt = bool(DEFAULT_PASTE_HOTKEY["alt"])
        self.shift = bool(DEFAULT_PASTE_HOTKEY["shift"])
        self.meta = bool(DEFAULT_PASTE_HOTKEY["meta"])
        self.code = str(DEFAULT_PASTE_HOTKEY["code"])
        self.ev_code = WEB_TO_EVDEV.get(self.code, ecodes.KEY_P)

    def refresh(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self._last_check) < 1.0:
            return
        self._last_check = now
        try:
            st = os.stat(self._path)
            if st.st_mtime == self._mtime:
                return
            with open(self._path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self._mtime = st.st_mtime
            if not isinstance(data, dict):
                self._apply_defaults()
                return
            self.enabled = bool(data.get("pasteHotkeyEnabled", True))
            hk = data.get("pasteHotkey")
            if isinstance(hk, dict):
                code = str(hk.get("code") or "").strip()
                ev = WEB_TO_EVDEV.get(code)
                c = bool(hk.get("ctrl"))
                a = bool(hk.get("alt"))
                s = bool(hk.get("shift"))
                m = bool(hk.get("meta"))
                if ev is not None and (c or a or s or m):
                    self.ctrl, self.alt, self.shift, self.meta = c, a, s, m
                    self.code, self.ev_code = code, ev
                    return
            # Fallback to defaults for hotkey fields if invalid
            self.ctrl = True
            self.alt = True
            self.shift = False
            self.meta = False
            self.code = "KeyP"
            self.ev_code = WEB_TO_EVDEV.get("KeyP", ecodes.KEY_P)
        except FileNotFoundError:
            if self._mtime != -1.0:
                self._mtime = -1.0
                self._apply_defaults()
        except Exception as exc:
            log.warning("Failed reading %s: %s", self._path, exc)

    def label(self) -> str:
        parts = []
        if self.ctrl:
            parts.append("Ctrl")
        if self.alt:
            parts.append("Option/Alt")
        if self.shift:
            parts.append("Shift")
        if self.meta:
            parts.append("Meta")
        key_name = self.code[3:] if self.code.startswith("Key") else (self.code[5:] if self.code.startswith("Digit") else self.code)
        parts.append(key_name)
        return "+".join(parts)


_PASTE_HOTKEY_CFG = VncPasteHotkeyConfig(VNC_CONFIG_PATH)


def load_server_config() -> dict:
    try:
        with open(SERVER_YAML_PATH, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_nanokvm_endpoints(cfg: dict) -> tuple[str, str, str, str]:
    """Return (http_base, ws_base, cert_path, key_path) for local NanoKVM-Server."""
    proto = str(cfg.get("proto") or "https").strip().lower()
    ports = cfg.get("port") if isinstance(cfg.get("port"), dict) else {}
    http_port = int(ports.get("http") or 80)
    https_port = int(ports.get("https") or 443)

    cert = cfg.get("cert") if isinstance(cfg.get("cert"), dict) else {}
    crt = str(cert.get("crt") or "server.crt")
    key = str(cert.get("key") or "server.key")
    if not os.path.isabs(crt):
        crt = os.path.join("/etc/kvm", crt)
    if not os.path.isabs(key):
        key = os.path.join("/etc/kvm", key)

    use_https = proto != "http" and os.path.isfile(crt) and os.path.isfile(key)
    if use_https:
        return f"https://127.0.0.1:{https_port}", f"wss://127.0.0.1:{https_port}", crt, key
    return f"http://127.0.0.1:{http_port}", f"ws://127.0.0.1:{http_port}", crt, key


def load_optional_vncpasses() -> set[str]:
    """Optional power-user fallback: classic VNCAuth passwords ONLY if /etc/kvm/vncpasswd exists."""
    passes: set[str] = set()
    try:
        with open(VNCPASSWD_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if line:
                    passes.add(line)
    except FileNotFoundError:
        pass
    except Exception as exc:
        log.warning("Could not read %s: %s", VNCPASSWD_PATH, exc)
    return passes


def read_initial_resolution() -> tuple[int, int]:
    """Best-effort initial resolution from lt6911 procfs (falls back to 1920x1080)."""
    for w_path, h_path in (
        ("/proc/lt6911_info/width", "/proc/lt6911_info/height"),
        ("/etc/kvm/width", "/etc/kvm/height"),
    ):
        try:
            with open(w_path, "r", encoding="utf-8") as fw, open(h_path, "r", encoding="utf-8") as fh:
                w = int(fw.read().strip())
                h = int(fh.read().strip())
                if 160 <= w <= 4096 and 120 <= h <= 2400:
                    return w, h
        except Exception:
            continue
    return 1920, 1080


# ===== Frame Dimension Parsers (Zero-Decode) =====

def parse_jpeg_dimensions(data: bytes) -> tuple[int, int] | None:
    """Fast JPEG SOF marker parser returning (width, height) without decoding pixels."""
    if len(data) < 4 or data[0] != 0xFF or data[1] != 0xD8:
        return None
    i = 2
    n = len(data)
    while i + 3 < n:
        if data[i] != 0xFF:
            i += 1
            continue
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker = data[i]
        i += 1
        if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
            continue
        if i + 2 > n:
            break
        seg_len = (data[i] << 8) | data[i + 1]
        if seg_len < 2 or i + seg_len > n:
            break
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            if seg_len >= 7:
                height = (data[i + 3] << 8) | data[i + 4]
                width = (data[i + 5] << 8) | data[i + 6]
                if width > 0 and height > 0:
                    return width, height
            return None
        i += seg_len
    return None


class _BitReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._bit_pos = 0
        self._total_bits = len(data) * 8

    def read_bits(self, count: int) -> int:
        if self._bit_pos + count > self._total_bits:
            raise ValueError("EOF")
        val = 0
        for _ in range(count):
            byte_idx = self._bit_pos >> 3
            bit_idx = 7 - (self._bit_pos & 7)
            val = (val << 1) | ((self._data[byte_idx] >> bit_idx) & 1)
            self._bit_pos += 1
        return val

    def read_ue(self) -> int:
        zeros = 0
        while self.read_bits(1) == 0:
            zeros += 1
            if zeros > 32:
                raise ValueError("Bad Exp-Golomb")
        return ((1 << zeros) - 1) + (self.read_bits(zeros) if zeros else 0)

    def read_se(self) -> int:
        u = self.read_ue()
        return (u + 1) >> 1 if (u & 1) else -(u >> 1)


def _remove_epb(nal: bytes) -> bytes:
    """Strip H.264 emulation prevention bytes (00 00 03 -> 00 00)."""
    out = bytearray()
    i = 0
    n = len(nal)
    while i < n:
        if i + 2 < n and nal[i] == 0 and nal[i + 1] == 0 and nal[i + 2] == 3:
            out.extend((0, 0))
            i += 3
        else:
            out.append(nal[i])
            i += 1
    return bytes(out)


def parse_h264_sps_dimensions(annexb: bytes) -> tuple[int, int] | None:
    """Extract (width, height) from any SPS NAL unit (type 7) inside an Annex-B H.264 buffer."""
    n = len(annexb)
    i = 0
    while i + 4 < n:
        start = -1
        if annexb[i] == 0 and annexb[i + 1] == 0:
            if annexb[i + 2] == 1:
                start = i + 3
            elif i + 3 < n and annexb[i + 2] == 0 and annexb[i + 3] == 1:
                start = i + 4
        if start == -1:
            i += 1
            continue
        # Find next start code
        j = start
        while j + 3 < n:
            if annexb[j] == 0 and annexb[j + 1] == 0 and (annexb[j + 2] == 1 or (annexb[j + 2] == 0 and annexb[j + 3] == 1)):
                break
            j += 1
        else:
            j = n
        if start < j and (annexb[start] & 0x1F) == 7:
            dims = _decode_sps_rbsp(_remove_epb(annexb[start + 1 : j]))
            if dims:
                return dims
        i = j
    return None


def _decode_sps_rbsp(rbsp: bytes) -> tuple[int, int] | None:
    try:
        br = _BitReader(rbsp)
        profile_idc = br.read_bits(8)
        br.read_bits(16)  # constraint flags + level_idc
        br.read_ue()  # seq_parameter_set_id

        chroma_format_idc = 1
        separate_colour_plane_flag = 0
        if profile_idc in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
            chroma_format_idc = br.read_ue()
            if chroma_format_idc == 3:
                separate_colour_plane_flag = br.read_bits(1)
            br.read_ue()  # bit_depth_luma_minus8
            br.read_ue()  # bit_depth_chroma_minus8
            br.read_bits(1)  # qpprime_y_zero_transform_bypass_flag
            if br.read_bits(1):  # seq_scaling_matrix_present_flag
                cnt = 8 if chroma_format_idc != 3 else 12
                for idx in range(cnt):
                    if br.read_bits(1):
                        size = 16 if idx < 6 else 64
                        last_scale = next_scale = 8
                        for _ in range(size):
                            if next_scale != 0:
                                delta = br.read_se()
                                next_scale = (last_scale + delta + 256) % 256
                            last_scale = last_scale if next_scale == 0 else next_scale

        br.read_ue()  # log2_max_frame_num_minus4
        poc_type = br.read_ue()
        if poc_type == 0:
            br.read_ue()
        elif poc_type == 1:
            br.read_bits(1)
            br.read_se()
            br.read_se()
            for _ in range(br.read_ue()):
                br.read_se()
        br.read_ue()  # max_num_ref_frames
        br.read_bits(1)  # gaps_in_frame_num_value_allowed_flag

        pic_w_mbs = br.read_ue() + 1
        pic_h_map_units = br.read_ue() + 1
        frame_mbs_only = br.read_bits(1)
        if not frame_mbs_only:
            br.read_bits(1)
        br.read_bits(1)  # direct_8x8_inference_flag

        crop_l = crop_r = crop_t = crop_b = 0
        if br.read_bits(1):  # frame_cropping_flag
            crop_l = br.read_ue()
            crop_r = br.read_ue()
            crop_t = br.read_ue()
            crop_b = br.read_ue()

        chroma_array = 0 if separate_colour_plane_flag else chroma_format_idc
        if chroma_array == 0:
            crop_unit_x = 1
            crop_unit_y = 2 - frame_mbs_only
        else:
            sub_w = 2 if chroma_format_idc in (1, 2) else 1
            sub_h = 2 if chroma_format_idc == 1 else 1
            crop_unit_x = sub_w
            crop_unit_y = sub_h * (2 - frame_mbs_only)

        width = pic_w_mbs * 16 - (crop_l + crop_r) * crop_unit_x
        height = (2 - frame_mbs_only) * pic_h_map_units * 16 - (crop_t + crop_b) * crop_unit_y
        if 160 <= width <= 4096 and 120 <= height <= 2400:
            return width, height
    except Exception:
        return None
    return None


# ===== Local NanoKVM-Server Bridge =====

class NanoKvmBridge:
    """Per-VNC-client local bridge to NanoKVM-Server HTTP + WebSockets."""

    def __init__(self, cfg: dict) -> None:
        self._cfg = cfg
        self.http_base, self.ws_base, self.cert_path, self.key_path = get_nanokvm_endpoints(cfg)
        self._ssl = False if self.http_base.startswith("https://") else None
        self._session: aiohttp.ClientSession | None = None
        self._hid_ws: aiohttp.ClientWebSocketResponse | None = None
        self._hid_lock = asyncio.Lock()
        self._heartbeat_task: asyncio.Task | None = None
        self._hid_reader_task: asyncio.Task | None = None
        self._token: str = ""
        self._logged_first_key: bool = False
        self._logged_first_mouse: bool = False

        # HID state (kept cleanly synchronized and released on close)
        self._modifiers: int = 0
        self._pressed_keys: list[int] = []  # up to 6 USB HID usage IDs
        self._mouse_buttons: int = 0
        self._mouse_x: int = 16384
        self._mouse_y: int = 16384

    async def open(self) -> None:
        if self._session is None:
            connector = aiohttp.TCPConnector(ssl=self._ssl)
            self._session = aiohttp.ClientSession(connector=connector)

    async def close(self) -> None:
        for task_attr in ("_heartbeat_task", "_hid_reader_task"):
            task = getattr(self, task_attr)
            if task:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                setattr(self, task_attr, None)
        if self._hid_ws and not self._hid_ws.closed:
            try:
                await self.release_all_hid()
            except Exception:
                pass
            try:
                await self._hid_ws.close()
            except Exception:
                pass
            self._hid_ws = None
        if self._session:
            await self._session.close()
            self._session = None

    def _headers(self) -> dict[str, str]:
        h = {"Accept": "application/json"}
        if self._token:
            h["Cookie"] = f"nano-kvm-token={self._token}"
        return h

    async def verify_login(self, username: str, password: str) -> bool:
        """Verify credentials against NanoKVM-Server's bcrypt-backed /api/auth/login."""
        await self.open()
        assert self._session is not None
        try:
            async with self._session.post(
                f"{self.http_base}/api/auth/login",
                json={"username": username, "password": password},
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status != 200:
                    return False
                body = await resp.json(content_type=None)
                if not isinstance(body, dict) or body.get("code") != 0:
                    return False
                data = body.get("data")
                if isinstance(data, dict) and isinstance(data.get("token"), str):
                    self._token = data["token"]
                return True
        except Exception as exc:
            log.error("Local /api/auth/login check failed: %s", exc)
            return False

    async def set_stream_mode(self, mode: str) -> bool:
        await self.open()
        assert self._session is not None
        try:
            async with self._session.post(
                f"{self.http_base}/api/stream/mode",
                json={"mode": mode},
                headers=self._headers(),
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                return resp.status == 200
        except Exception as exc:
            log.warning("Failed setting stream mode %s: %s", mode, exc)
            return False

    async def set_mjpeg_quality(self, quality: int) -> None:
        """Forward VNC TightJPEG quality (10..100) to NanoKVM's MJPEG quality (never touches Bitrate)."""
        q = max(10, min(100, int(quality)))
        await self.open()
        assert self._session is not None
        try:
            async with self._session.post(
                f"{self.http_base}/api/stream/quality",
                json={"quality": q},
                headers=self._headers(),
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                body = await resp.text()
                if resp.status != 200:
                    log.warning("Set MJPEG quality=%d returned HTTP %d: %s", q, resp.status, body[:120])
                else:
                    log.info("Applied MJPEG quality=%d (resp=%s)", q, body.strip()[:120])
        except Exception as exc:
            log.warning("Failed setting MJPEG quality=%d: %s", q, exc)

    async def paste_text(self, text: str) -> None:
        if not text:
            return
        await self.open()
        assert self._session is not None
        # NanoKVM /api/hid/paste accepts printable ASCII (chunked <= 1024 chars)
        ascii_text = "".join(ch for ch in text if 0x20 <= ord(ch) <= 0x7E or ch in "\r\n\t")
        if not ascii_text:
            return
        for off in range(0, len(ascii_text), 1000):
            chunk = ascii_text[off : off + 1000]
            try:
                async with self._session.post(
                    f"{self.http_base}/api/hid/paste",
                    json={"content": chunk},
                    headers=self._headers(),
                    timeout=aiohttp.ClientTimeout(total=30),
                ) as resp:
                    if resp.status != 200:
                        break
            except Exception as exc:
                log.warning("Paste failed: %s", exc)
                break

    async def connect_hid_ws(self) -> None:
        await self.open()
        assert self._session is not None
        if self._hid_reader_task and not self._hid_reader_task.done():
            self._hid_reader_task.cancel()
        if self._heartbeat_task and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()
        self._hid_ws = await self._session.ws_connect(
            f"{self.ws_base}/api/ws",
            headers=self._headers(),
            ssl=self._ssl,
            autoping=True,
        )
        # Immediate heartbeat + reader loop (must drain server messages/pings so WS never stalls/closes)
        await self._hid_ws.send_bytes(bytes([WS_HEARTBEAT]))
        self._hid_reader_task = asyncio.create_task(self._hid_ws_reader_loop(self._hid_ws))
        self._heartbeat_task = asyncio.create_task(self._hid_heartbeat_loop())
        log.info("Connected local HID WebSocket %s/api/ws", self.ws_base)

    async def _hid_ws_reader_loop(self, ws: aiohttp.ClientWebSocketResponse) -> None:
        try:
            async for msg in ws:
                if msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                    log.warning("Local HID /api/ws ended: type=%s code=%s exc=%s", msg.type, ws.close_code, ws.exception())
                    break
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("Local HID /api/ws reader error: %s", exc)

    async def _hid_heartbeat_loop(self) -> None:
        while self._hid_ws and not self._hid_ws.closed:
            await asyncio.sleep(10)
            try:
                async with self._hid_lock:
                    if self._hid_ws and not self._hid_ws.closed:
                        await self._hid_ws.send_bytes(bytes([WS_HEARTBEAT]))
            except Exception as exc:
                log.warning("Local HID heartbeat failed: %s", exc)
                break

    async def _send_hid(self, payload: bytes) -> None:
        async with self._hid_lock:
            if self._hid_ws is None or self._hid_ws.closed:
                log.warning("Local HID /api/ws was closed — reconnecting")
                try:
                    assert self._session is not None
                    self._hid_ws = await self._session.ws_connect(
                        f"{self.ws_base}/api/ws",
                        headers=self._headers(),
                        ssl=self._ssl,
                        autoping=True,
                    )
                    await self._hid_ws.send_bytes(bytes([WS_HEARTBEAT]))
                    self._hid_reader_task = asyncio.create_task(self._hid_ws_reader_loop(self._hid_ws))
                except Exception as exc:
                    log.warning("Local HID /api/ws reconnect failed: %s", exc)
                    return
            await self._hid_ws.send_bytes(payload)
            if payload[0] == WS_KEYBOARD and not self._logged_first_key:
                self._logged_first_key = True
                log.info("First HID keyboard report sent: %s", payload.hex())
            elif payload[0] == WS_MOUSE and not self._logged_first_mouse:
                self._logged_first_mouse = True
                log.info("First HID mouse report sent: %s", payload.hex())

    async def send_evdev_key(self, ev_code: int, pressed: bool) -> None:
        mapped = KEYMAP.get(ev_code)
        if not mapped:
            return
        usb = mapped.usb
        if usb.is_mod:
            if pressed:
                if self._modifiers & usb.code:
                    return
                self._modifiers |= usb.code
            else:
                if not (self._modifiers & usb.code):
                    return
                self._modifiers &= ~usb.code
        else:
            if pressed:
                if usb.code in self._pressed_keys or len(self._pressed_keys) >= 6:
                    return
                self._pressed_keys.append(usb.code)
            else:
                if usb.code not in self._pressed_keys:
                    return
                self._pressed_keys.remove(usb.code)
        report = bytearray(9)
        report[0] = WS_KEYBOARD
        report[1] = self._modifiers & 0xFF
        report[2] = 0
        for idx, code in enumerate(self._pressed_keys[:6]):
            report[3 + idx] = code & 0xFF
        await self._send_hid(bytes(report))

    async def release_keyboard(self) -> None:
        if self._modifiers == 0 and not self._pressed_keys:
            return
        self._modifiers = 0
        self._pressed_keys.clear()
        await self._send_hid(bytes([WS_KEYBOARD, 0, 0, 0, 0, 0, 0, 0, 0]))

    async def send_mouse_move(self, x_abs: int, y_abs: int) -> None:
        self._mouse_x = max(1, min(32767, x_abs))
        self._mouse_y = max(1, min(32767, y_abs))
        await self._send_mouse_report(wheel=0)

    async def send_mouse_button(self, mask: int, pressed: bool) -> None:
        if pressed:
            self._mouse_buttons |= mask
        else:
            self._mouse_buttons &= ~mask
        await self._send_mouse_report(wheel=0)

    async def send_mouse_wheel(self, delta_y: int) -> None:
        w = max(-127, min(127, delta_y))
        if w != 0:
            await self._send_mouse_report(wheel=w)

    async def _send_mouse_report(self, wheel: int) -> None:
        payload = struct.pack(
            "<BBHHb",
            WS_MOUSE,
            self._mouse_buttons & 0xFF,
            self._mouse_x & 0xFFFF,
            self._mouse_y & 0xFFFF,
            max(-127, min(127, wheel)),
        )
        await self._send_hid(payload)

    async def release_all_hid(self) -> None:
        self._modifiers = 0
        self._pressed_keys.clear()
        self._mouse_buttons = 0
        await self._send_hid(bytes([WS_KEYBOARD, 0, 0, 0, 0, 0, 0, 0, 0]))
        await self._send_mouse_report(wheel=0)

    async def iter_h264_frames(self):
        """Yield (is_key: bool, data: bytes, width: int|None, height: int|None) from /api/stream/h264/direct."""
        await self.open()
        assert self._session is not None
        await self.set_stream_mode("h264-direct")
        async with self._session.ws_connect(
            f"{self.ws_base}/api/stream/h264/direct",
            headers=self._headers(),
            ssl=self._ssl,
            max_msg_size=8 * 1024 * 1024,
        ) as ws:
            last_w: int | None = None
            last_h: int | None = None
            async for msg in ws:
                if msg.type == aiohttp.WSMsgType.BINARY:
                    raw = msg.data
                    if len(raw) < 10:
                        continue
                    is_key = raw[0] == 1
                    nal_data = raw[9:]
                    if is_key or last_w is None:
                        dims = parse_h264_sps_dimensions(nal_data)
                        if dims:
                            last_w, last_h = dims
                    yield is_key, nal_data, last_w, last_h
                elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                    break

    async def iter_mjpeg_frames(self, quality: int | None = None):
        """Yield (jpeg_bytes: bytes, width: int, height: int) from /api/stream/mjpeg."""
        await self.open()
        assert self._session is not None
        await self.set_stream_mode("mjpeg")
        if quality and 10 <= quality <= 100:
            await self.set_mjpeg_quality(quality)

        timeout = aiohttp.ClientTimeout(total=None, sock_connect=10, sock_read=30)
        async with self._session.get(
            f"{self.http_base}/api/stream/mjpeg",
            headers=self._headers(),
            timeout=timeout,
        ) as resp:
            if resp.status != 200:
                raise RuntimeError(f"MJPEG HTTP {resp.status}")
            buf = bytearray()
            async for chunk in resp.content.iter_any():
                buf.extend(chunk)
                while True:
                    soi = buf.find(b"\xff\xd8")
                    if soi == -1:
                        if len(buf) > 1:
                            del buf[:-1]
                        break
                    if soi > 0:
                        del buf[:soi]
                    eoi = buf.find(b"\xff\xd9", 2)
                    if eoi == -1:
                        if len(buf) > 6 * 1024 * 1024:
                            buf.clear()
                        break
                    frame = bytes(buf[: eoi + 2])
                    del buf[: eoi + 2]
                    dims = parse_jpeg_dimensions(frame)
                    if dims:
                        yield frame, dims[0], dims[1]


# ===== RFB 3.8 Session Handler =====

_SYMMAP_CACHE: dict[int, dict[int, int]] | None = None


def get_symmap() -> dict[int, dict[int, int]]:
    global _SYMMAP_CACHE
    if _SYMMAP_CACHE is None:
        _SYMMAP_CACHE = build_symmap(KEYMAP_PATH)
    return _SYMMAP_CACHE


class VncSession:
    """Full RFB 3.8 server session supporting VeNCrypt, Apple DH (30), H.264 (50), TightJPEG (7), and Raw (0)."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        peer = writer.get_extra_info("peername")
        self._remote = f"[{peer[0]}]:{peer[1]}" if peer else "unknown"

        self._cfg = load_server_config()
        self._bridge = NanoKvmBridge(self._cfg)
        self._vncpasses = load_optional_vncpasses()
        self._auth_disabled = str(self._cfg.get("authentication") or "enable").strip().lower() == "disable"

        self._width, self._height = read_initial_resolution()
        self._name = f"{socket.gethostname()} - NanoKVM"
        self._rfb_version = 8
        self._encodings = RfbClientEncodings(frozenset())
        self._encodings_ready = asyncio.Event()
        self._authorized_event = asyncio.Event()

        # Client pixel format (used for Raw fallback and client-driven MJPEG quality)
        self._bpp = 32
        self._depth = 24
        self._big_endian = False
        self._r_shift = 16
        self._g_shift = 8
        self._b_shift = 0

        self._write_lock = asyncio.Lock()
        self._fb_allow = asyncio.Event()
        self._fb_cont_updates = False
        self._fb_reset_h264 = True
        self._fb_has_key = False
        self._fb_queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=4)

        self._stream_mode: str = ""
        self._applied_jpeg_quality: int = 0
        self._stream_restart_event = asyncio.Event()
        self._logged_first_frame: bool = False

        # Apple Remote Desktop (security type 30) session key & 0x10 encrypted input
        self._ard_aes_key: bytes | None = None
        self._ard_key_layout: str = ""
        self._ard_pointer_logged: bool = False
        self._ard_unknown_seen: set[tuple[int, bytes]] = set()
        self._unmapped_keysym_logs: int = 0

        # Input state
        self._mods = 0
        self._held_evdev: set[int] = set()
        self._suppressed_keys: set[int] = set()
        self._mouse_buttons: dict[int, bool] = {}
        self._last_move = (-1, -1)
        self._clipboard = ""

    # ----- Low-level RFB I/O -----

    async def _read_exact(self, n: int) -> bytes:
        try:
            return await self._reader.readexactly(n)
        except (ConnectionError, asyncio.IncompleteReadError) as exc:
            raise RfbClosed(str(exc)) from exc

    async def _read_u8(self) -> int:
        return (await self._read_exact(1))[0]

    async def _read_struct(self, fmt: str) -> tuple:
        full = ">" + fmt
        return struct.unpack(full, await self._read_exact(struct.calcsize(full)))

    async def _write(self, data: bytes, drain: bool = True) -> None:
        try:
            self._writer.write(data)
            if drain:
                await self._writer.drain()
        except ConnectionError as exc:
            raise RfbClosed(str(exc)) from exc

    async def _write_reason(self, text: str, drain: bool = True) -> None:
        raw = text.encode("utf-8", "ignore")
        await self._write(struct.pack(">L", len(raw)) + raw, drain=drain)

    async def _write_fb_header(self, width: int, height: int, encoding: int, drain: bool = False) -> None:
        await self._write(
            struct.pack(">BxHHHHHl", 0, 1, 0, 0, width, height, encoding),
            drain=drain,
        )

    # ----- Main Lifecycle -----

    async def run(self) -> None:
        log.info("%s connected", self._remote)
        tasks: list[asyncio.Task] = []
        try:
            await self._handshake_version()
            await self._handshake_security()
            await self._handshake_init()
            await self._bridge.connect_hid_ws()
            self._authorized_event.set()

            tasks = [
                asyncio.create_task(self._client_read_loop(), name="rfb-read"),
                asyncio.create_task(self._stream_reader_loop(), name="rfb-stream"),
                asyncio.create_task(self._fb_sender_loop(), name="rfb-send"),
            ]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            for t in done:
                exc = t.exception()
                if exc and not isinstance(exc, (RfbClosed, asyncio.CancelledError)):
                    log.info("%s closed with: %s", self._remote, exc)
        except (RfbClosed, asyncio.CancelledError):
            pass
        except (RfbError, ssl.SSLError) as exc:
            log.warning("%s RFB/TLS error: %s", self._remote, exc)
        except Exception:
            log.exception("%s unexpected error", self._remote)
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await self._bridge.close()
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            log.info("%s disconnected", self._remote)

    # ----- Handshake & Authentication -----

    async def _handshake_version(self) -> None:
        await self._write(b"RFB 003.008\n")
        resp = (await self._read_exact(12)).decode("ascii", "ignore")
        if not resp.startswith("RFB 003.") or not resp.endswith("\n"):
            raise RfbError(f"Invalid RFB version: {resp!r}")
        minor = resp[8:11]
        if minor in ("008", "889"):  # 003.889 is Apple Screen Sharing
            self._rfb_version = 8
        elif minor == "007":
            self._rfb_version = 7
        else:
            self._rfb_version = 3
        log.info("%s RFB version %s", self._remote, resp.strip())

    async def _send_security_result(self, ok: bool, reason: str = "") -> None:
        if ok:
            await self._write(struct.pack(">L", 0))
        else:
            await self._write(struct.pack(">L", 1), drain=(self._rfb_version < 8))
            if self._rfb_version >= 8:
                await self._write_reason(reason or "Authentication failed")
            raise RfbError(reason or "Authentication failed")

    async def _handshake_security(self) -> None:
        sec_types: list[int] = []
        if self._auth_disabled:
            sec_types.append(1)  # None
        else:
            if self._rfb_version > 3:
                sec_types.append(19)  # VeNCrypt (Jump Desktop, TigerVNC, Remmina, Screens)
                sec_types.append(30)  # Apple DH (macOS Screen Sharing, Jump Desktop)
            if self._vncpasses:
                sec_types.append(2)   # Optional legacy VNCAuth (only if /etc/kvm/vncpasswd exists)

        if not sec_types:
            if self._rfb_version > 3:
                await self._write(b"\x00", drain=False)
                await self._write_reason("No compatible security type (requires RFB 3.7+)")
            else:
                await self._write(struct.pack(">L", 0), drain=False)
                await self._write_reason("No compatible security type")
            raise RfbError("No compatible security type for RFB 3.3 client")

        if self._rfb_version > 3:
            await self._write(bytes([len(sec_types)] + sec_types))
            chosen = await self._read_u8()
            if chosen not in sec_types:
                raise RfbError(f"Client chose unsupported security type: {chosen}")
        else:
            chosen = sec_types[0]
            await self._write(struct.pack(">L", chosen))

        if chosen == 1:
            log.info("%s auth: None (authentication disabled)", self._remote)
            if self._rfb_version >= 8:
                await self._send_security_result(True)
        elif chosen == 19:
            await self._auth_vencrypt()
        elif chosen == 30:
            await self._auth_apple_dh()
        elif chosen == 2:
            await self._auth_vncpass()
        else:
            raise RfbError(f"Unhandled security type: {chosen}")

    async def _auth_vencrypt(self) -> None:
        await self._write(struct.pack(">BB", 0, 2))  # VeNCrypt 0.2
        maj, minor = await self._read_struct("BB")
        if (maj, minor) != (0, 2):
            await self._write(b"\x01")
            raise RfbError(f"Unsupported VeNCrypt version {maj}.{minor}")
        await self._write(b"\x00")

        has_cert = os.path.isfile(self._bridge.cert_path) and os.path.isfile(self._bridge.key_path)
        subtypes: list[int] = []
        if has_cert:
            subtypes.append(262)  # X509Plain (preferred: standard TLS 1.2/1.3 + WebUI login)
        subtypes.append(259)      # TLSPlain (anonymous TLS + WebUI login)
        subtypes.append(256)      # Plain (fallback inside VeNCrypt)
        if self._vncpasses:
            if has_cert:
                subtypes.append(261)  # X509VNCAuth
            subtypes.append(258)      # TLSVNCAuth
            subtypes.append(2)        # VNCAuth

        await self._write(struct.pack(">B" + "L" * len(subtypes), len(subtypes), *subtypes))
        (chosen,) = await self._read_struct("L")
        if chosen not in subtypes:
            raise RfbError(f"Client chose unsupported VeNCrypt subtype: {chosen}")

        log.info("%s auth: VeNCrypt subtype %d", self._remote, chosen)

        # Start TLS for X509* (261, 262) or anonymous TLS* (258, 259)
        if chosen in (261, 262):
            await self._write(b"\x01")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(self._bridge.cert_path, self._bridge.key_path)
            await self._writer.start_tls(ctx, ssl_handshake_timeout=10.0)
        elif chosen in (258, 259):
            await self._write(b"\x01")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            await self._writer.start_tls(ctx, ssl_handshake_timeout=10.0)

        if chosen in (256, 259, 262):
            u_len, p_len = await self._read_struct("LL")
            if u_len > 256 or p_len > 256:
                raise RfbError("Credentials too long")
            user = (await self._read_exact(u_len)).decode("utf-8", "ignore").strip()
            passwd = (await self._read_exact(p_len)).decode("utf-8", "ignore")
            ok = bool(user) and await self._bridge.verify_login(user, passwd)
            log.info("%s VeNCrypt user %r -> %s", self._remote, user, "OK" if ok else "DENIED")
            await self._send_security_result(ok, "Invalid NanoKVM username or password")
        else:
            await self._auth_vncpass()

    async def _auth_apple_dh(self) -> None:
        """RFB Security Type 30 (Apple Diffie-Hellman / macOS Screen Sharing & Jump Desktop)."""
        priv = secrets.randbits(256) | 1
        pub_s = pow(APPLE_DH_GENERATOR, priv, APPLE_DH_PRIME_INT).to_bytes(APPLE_DH_KEY_LEN, "big")
        await self._write(
            struct.pack(">HH", APPLE_DH_GENERATOR, APPLE_DH_KEY_LEN)
            + APPLE_DH_PRIME_BYTES
            + pub_s
        )

        # Client sends: 128-byte AES-128-ECB encrypted credentials, THEN 128-byte client DH pubkey
        ciphertext = await self._read_exact(128)
        pub_c_bytes = await self._read_exact(APPLE_DH_KEY_LEN)

        pub_c = int.from_bytes(pub_c_bytes, "big")
        shared = pow(pub_c, priv, APPLE_DH_PRIME_INT).to_bytes(APPLE_DH_KEY_LEN, "big")
        aes_key = hashlib.md5(shared).digest()
        decryptor = Cipher(algorithms.AES(aes_key), modes.ECB()).decryptor()
        plain = decryptor.update(ciphertext) + decryptor.finalize()

        user = plain[:64].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        passwd = plain[64:128].split(b"\x00", 1)[0].decode("utf-8", "ignore")
        ok = bool(user) and await self._bridge.verify_login(user, passwd)
        log.info("%s Apple-DH user %r -> %s", self._remote, user, "OK" if ok else "DENIED")
        if ok:
            self._ard_aes_key = aes_key
        await self._send_security_result(ok, "Invalid NanoKVM username or password")

    async def _auth_vncpass(self) -> None:
        challenge = rfb_make_challenge()
        await self._write(challenge)
        response = await self._read_exact(16)
        ok = any(
            rfb_encrypt_challenge(challenge, p.encode("utf-8", "ignore")) == response
            for p in self._vncpasses
        )
        log.info("%s VNCAuth -> %s", self._remote, "OK" if ok else "DENIED")
        await self._send_security_result(ok, "Invalid VNC password")

    async def _handshake_init(self) -> None:
        await self._read_u8()  # shared-flag
        name_bytes = self._name.encode("utf-8", "ignore")
        init_pkt = (
            struct.pack(">HH", self._width, self._height)
            + struct.pack(">BB??HHHBBBxxx", 32, 24, False, True, 255, 255, 255, 16, 8, 0)
            + struct.pack(">L", len(name_bytes))
            + name_bytes
        )
        await self._write(init_pkt)

    # ----- Client Message Loop -----

    async def _client_read_loop(self) -> None:
        while True:
            msg_type = await self._read_u8()
            if msg_type == 0:
                await self._handle_set_pixel_format()
            elif msg_type == 1:
                await self._handle_fix_colour_map_entries()
            elif msg_type == 2:
                await self._handle_set_encodings()
            elif msg_type == 3:
                await self._handle_fb_update_request()
            elif msg_type == 4:
                await self._handle_key_event()
            elif msg_type == 5:
                await self._handle_pointer_event()
            elif msg_type == 6:
                await self._handle_client_cut_text()
            elif msg_type == 16 and self._ard_aes_key is not None:
                await self._handle_ard_key_event()
            elif msg_type == 150:
                await self._handle_enable_cont_updates()
            elif msg_type == 248:
                await self._handle_client_fence()
            elif msg_type == 251:
                await self._handle_set_desktop_size()
            elif msg_type == 255:
                await self._handle_qemu_event()
            else:
                peek = await self._read_available(32, timeout=0.15)
                raise RfbError(
                    f"Unsupported RFB client message type: {msg_type} (0x{msg_type:02x})"
                    + (f" next[{len(peek)}]={peek.hex()}" if peek else "")
                )

    async def _read_available(self, max_bytes: int, timeout: float = 0.25) -> bytes:
        buf = bytearray()
        deadline = asyncio.get_running_loop().time() + timeout
        while len(buf) < max_bytes:
            rem = deadline - asyncio.get_running_loop().time()
            if rem <= 0:
                break
            try:
                chunk = await asyncio.wait_for(self._reader.read(max_bytes - len(buf)), timeout=rem)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf)

    async def _handle_fix_colour_map_entries(self) -> None:
        _first, count = await self._read_struct("x HH")
        if count:
            await self._read_exact(count * 6)

    async def _handle_set_pixel_format(self) -> None:
        bpp, depth, big_e, true_c, _rm, _gm, _bm, rs, gs, bs = await self._read_struct("xxx BB?? HHH BBB xxx")
        prev_bpp, prev_depth = self._bpp, self._depth
        self._bpp = bpp
        self._depth = depth
        self._big_endian = bool(big_e)
        self._r_shift = rs
        self._g_shift = gs
        self._b_shift = bs
        log.info(
            "%s SetPixelFormat: bpp=%d depth=%d big_endian=%s true_color=%s",
            self._remote,
            bpp,
            depth,
            bool(big_e),
            bool(true_c),
        )
        # Clients like Jump Desktop adjust mid-session quality via color depth (8/16/32 bpp)
        if self._stream_mode == "mjpeg" and (bpp != prev_bpp or depth != prev_depth):
            if bpp <= 8 or depth <= 8:
                mapped_q = 25
            elif bpp <= 16 or depth <= 16:
                mapped_q = 50
            else:
                mapped_q = self._encodings.tight_jpeg_quality or 80
            if mapped_q != self._applied_jpeg_quality:
                self._applied_jpeg_quality = mapped_q
                await self._bridge.set_mjpeg_quality(mapped_q)

    async def _handle_set_encodings(self) -> None:
        (count,) = await self._read_struct("x H")
        if count == 0 or count > 1024:
            raise RfbError(f"Invalid SetEncodings count: {count}")
        encs = await self._read_struct("l" * count)
        self._encodings = RfbClientEncodings(frozenset(encs))

        want_mode = "h264-direct" if self._encodings.has_h264 else "mjpeg"
        want_q = self._encodings.tight_jpeg_quality if self._encodings.has_tight else 0
        log.info(
            "%s SetEncodings: h264=%s tight=%s tight_q=%d resize=%s cont=%s ext_keys=%s ext_mouse=%s -> mode=%s (encs=%s)",
            self._remote,
            self._encodings.has_h264,
            self._encodings.has_tight,
            want_q,
            self._encodings.has_resize,
            self._encodings.has_cont_updates,
            self._encodings.has_ext_keys,
            self._encodings.has_ext_mouse,
            want_mode,
            list(encs[:24]),
        )

        async with self._write_lock:
            if self._encodings.has_cont_updates:
                await self._write(b"\x96")  # EndOfContinuousUpdates (150) signals support
            if self._encodings.has_ext_keys:
                await self._write_fb_header(0, 0, RfbEncodings.EXT_KEYS, drain=True)
            if self._encodings.has_ext_mouse:
                await self._write_fb_header(0, 0, RfbEncodings.EXT_MOUSE, drain=True)

        # Dynamically update MJPEG quality if client adjusted its TightJPEG quality slider
        if want_mode == "mjpeg" and want_q >= 10 and want_q != self._applied_jpeg_quality:
            self._applied_jpeg_quality = want_q
            if self._stream_mode == "mjpeg":
                await self._bridge.set_mjpeg_quality(want_q)

        if self._stream_mode and self._stream_mode != want_mode:
            self._stream_mode = want_mode
            self._stream_restart_event.set()
        else:
            self._stream_mode = want_mode

        self._encodings_ready.set()

    async def _handle_fb_update_request(self) -> None:
        _inc, _x, _y, _w, _h = await self._read_struct("? HH HH")
        if not self._fb_cont_updates:
            self._fb_allow.set()

    async def _handle_enable_cont_updates(self) -> None:
        enabled, _x, _y, _w, _h = await self._read_struct("B HH HH")
        self._fb_cont_updates = bool(enabled)
        if self._fb_cont_updates:
            self._fb_allow.set()
        else:
            async with self._write_lock:
                await self._write(b"\x96")

    # ----- Input Handlers -----

    def _update_mods_x11(self, code: int, state: bool) -> bool:
        mod = 0
        if code in X11Modifiers.SHIFTS:
            mod = SymmapModifiers.SHIFT
        elif code == X11Modifiers.ALTGR:
            mod = SymmapModifiers.ALTGR
        elif code in X11Modifiers.CTRLS:
            mod = SymmapModifiers.CTRL
        if not mod:
            return False
        if state:
            self._mods |= mod
        else:
            self._mods &= ~mod
        return True

    def _update_mods_evdev(self, ev_code: int, state: bool) -> None:
        mod = 0
        if ev_code in EvdevModifiers.SHIFTS:
            mod = SymmapModifiers.SHIFT
        elif ev_code == EvdevModifiers.ALT_RIGHT:
            mod = SymmapModifiers.ALTGR
        elif ev_code in EvdevModifiers.CTRLS:
            mod = SymmapModifiers.CTRL
        if mod:
            if state:
                self._mods |= mod
            else:
                self._mods &= ~mod

    async def _handle_evdev_key(self, ev_key: int, state: bool) -> None:
        """Route an evdev key event through the configurable simultaneous paste chord before forwarding."""
        if state:
            self._held_evdev.add(ev_key)
            if ev_key in self._suppressed_keys:
                return
        else:
            self._held_evdev.discard(ev_key)
            if ev_key in self._suppressed_keys:
                self._suppressed_keys.discard(ev_key)
                return

        if state and ev_key not in EvdevModifiers.ALL:
            _PASTE_HOTKEY_CFG.refresh()
            if _PASTE_HOTKEY_CFG.enabled and ev_key == _PASTE_HOTKEY_CFG.ev_code:
                ctrl_held = bool(self._held_evdev & EvdevModifiers.CTRLS)
                alt_held = bool(self._held_evdev & EvdevModifiers.ALTS)
                shift_held = bool(self._held_evdev & EvdevModifiers.SHIFTS)
                meta_held = bool(self._held_evdev & EvdevModifiers.METAS)
                if (
                    ctrl_held == _PASTE_HOTKEY_CFG.ctrl
                    and alt_held == _PASTE_HOTKEY_CFG.alt
                    and shift_held == _PASTE_HOTKEY_CFG.shift
                    and meta_held == _PASTE_HOTKEY_CFG.meta
                ):
                    self._suppressed_keys.add(ev_key)
                    await self._bridge.release_keyboard()
                    await self._trigger_clipboard_paste()
                    return

        await self._bridge.send_evdev_key(ev_key, state)

    async def _dispatch_x11_key(self, down: bool, keysym: int) -> None:
        state = bool(down)
        is_mod = self._update_mods_x11(keysym, state)

        # Some clients send ASCII control codes 0x01..0x1A when Ctrl is held
        if not is_mod and 1 <= keysym <= 26 and (self._held_evdev & EvdevModifiers.CTRLS):
            keysym += 0x60

        variants = get_symmap().get(keysym)
        if not variants:
            # Fallback for macOS/iPadOS Option+<letter> Unicode characters when Alt is held
            if (self._held_evdev & EvdevModifiers.ALTS) and keysym in MAC_OPTION_UNICODE_TO_EVDEV:
                await self._handle_evdev_key(MAC_OPTION_UNICODE_TO_EVDEV[keysym], state)
                return
            if self._unmapped_keysym_logs < 10:
                self._unmapped_keysym_logs += 1
                log.info("%s unmapped X11 keysym 0x%x (down=%s)", self._remote, keysym, state)
            return
        fake_shift = False
        if is_mod:
            ev_key = variants.get(0)
        else:
            ev_key = variants.get(self._mods)
            if ev_key is None and (self._mods & SymmapModifiers.CTRL):
                ev_key = variants.get(self._mods & ~SymmapModifiers.CTRL)
            if ev_key is None:
                ev_key = variants.get(0)
            # Jump Desktop sometimes omits explicit Shift keydown for shifted symbols
            if ev_key is None and self._mods == 0 and SymmapModifiers.SHIFT in variants:
                ev_key = variants[SymmapModifiers.SHIFT]
                fake_shift = True
        if ev_key:
            if fake_shift:
                await self._handle_evdev_key(EvdevModifiers.SHIFT_LEFT, True)
            await self._handle_evdev_key(ev_key, state)
            if fake_shift:
                await self._handle_evdev_key(EvdevModifiers.SHIFT_LEFT, False)

    async def _handle_key_event(self) -> None:
        down, keysym = await self._read_struct("? xx L")
        await self._dispatch_x11_key(bool(down), keysym)

    def _decrypt_ard_block(self, block16: bytes) -> tuple[str, tuple] | None:
        """
        Decrypt an Apple ARD 0x10 AES-128-ECB input block (16 bytes).
        Returns:
          - ("pointer", (buttons, x, y))
          - ("key", (down, keysym, layout, plain))
          - None if unrecognized
        """
        assert self._ard_aes_key is not None
        decryptor = Cipher(algorithms.AES(self._ard_aes_key), modes.ECB()).decryptor()
        plain = decryptor.update(block16) + decryptor.finalize()

        # 1) Right-aligned ARD PointerEvent (live-verified with Jump Desktop):
        #    [0x00 * 10][0xFF][buttons:1][x:u16be][y:u16be]
        if plain[:10] == b"\x00" * 10 and plain[10] == 0xFF:
            buttons = plain[11]
            to_x, to_y = struct.unpack(">HH", plain[12:16])
            return ("pointer", (buttons, to_x, to_y))

        # 2) Right-aligned ARD KeyEvent (mirrors RFC 6143 KeyEvent with 0xFF marker):
        #    [0x00 * 8][0xFF][down:1][pad:2][keysym:u32be]
        if plain[:8] == b"\x00" * 8 and plain[8] == 0xFF and plain[9] in (0, 1):
            keysym = struct.unpack(">L", plain[12:16])[0]
            return ("key", (bool(plain[9]), keysym, "right", plain))

        # 3) Left-aligned ARD KeyEventBlock (macOS Screen Sharing / MyVNC):
        #    [0xFF][down:1][...keysym:4...][stamp:4..8]
        if plain[0] == 0xFF and plain[1] in (0, 1):
            down = bool(plain[1])
            ks_packed = struct.unpack(">L", plain[2:6])[0]
            ks_aligned = struct.unpack(">L", plain[4:8])[0]
            if self._ard_key_layout == "aligned":
                return ("key", (down, ks_aligned, "aligned", plain))
            if self._ard_key_layout == "packed":
                return ("key", (down, ks_packed, "packed", plain))
            if plain[2:6] == b"\x00\x00\x00\x00" and 0 < ks_aligned <= 0x01FFFFFF:
                return ("key", (down, ks_aligned, "aligned", plain))
            if 0 < ks_packed <= 0x01FFFFFF:
                return ("key", (down, ks_packed, "packed", plain))
            if plain[2:4] == b"\x00\x00" and 0 < ks_aligned <= 0x01FFFFFF:
                return ("key", (down, ks_aligned, "aligned", plain))
            if ks_packed == 0 and ks_aligned == 0:
                return ("key", (down, 0, "", plain))

        return None

    async def _handle_ard_key_event(self) -> None:
        """Handle Apple Remote Desktop message type 16 (0x10): [0x10][sub:1][aes_block:16]."""
        sub = await self._read_u8()
        block16 = await self._read_exact(16)
        assert self._ard_aes_key is not None
        parsed = self._decrypt_ard_block(block16)
        if parsed is not None:
            kind, payload = parsed
            if kind == "pointer":
                buttons, to_x, to_y = payload
                if not self._ard_pointer_logged:
                    self._ard_pointer_logged = True
                    log.info(
                        "%s ARD 0x10 PointerEvent active (sub=0x%02x btn=0x%02x pos=%d,%d)",
                        self._remote,
                        sub,
                        buttons,
                        to_x,
                        to_y,
                    )
                await self._dispatch_pointer(buttons, to_x, to_y)
                return
            if kind == "key":
                down, keysym, layout, plain = payload
                if layout and not self._ard_key_layout:
                    self._ard_key_layout = layout
                    log.info(
                        "%s ARD 0x10 KeyEvent active (sub=0x%02x layout=%s keysym=0x%x)",
                        self._remote,
                        sub,
                        layout,
                        keysym,
                    )
                if keysym:
                    await self._dispatch_x11_key(down, keysym)
                return

        # Keep session alive (exact 18-byte framing consumed) and log unique unrecognized patterns
        decryptor = Cipher(algorithms.AES(self._ard_aes_key), modes.ECB()).decryptor()
        plain = decryptor.update(block16) + decryptor.finalize()
        sig = (sub, plain[:11])
        if sig not in self._ard_unknown_seen and len(self._ard_unknown_seen) < 10:
            self._ard_unknown_seen.add(sig)
            log.info(
                "%s ARD 0x10 (sub=0x%02x) unrecognized plain=%s (ignored, keeping session alive)",
                self._remote,
                sub,
                plain.hex(),
            )

    async def _handle_client_fence(self) -> None:
        """RFB ClientFence (248) — echo ServerFence if request bit (0x80000000) is set."""
        flags, length = await self._read_struct("xxx L B")
        payload = await self._read_exact(length) if length else b""
        if flags & 0x80000000:
            reply_flags = flags & 0x00000007
            async with self._write_lock:
                await self._write(struct.pack(">BxxxLB", 248, reply_flags, len(payload)) + payload, drain=True)

    async def _handle_set_desktop_size(self) -> None:
        """RFB SetDesktopSize (251) — drain cleanly (HDMI host controls resolution)."""
        _w, _h, num_screens = await self._read_struct("x HH B x")
        if num_screens:
            await self._read_exact(num_screens * 16)

    async def _handle_qemu_event(self) -> None:
        sub_type, down, code = await self._read_struct("B H xxxx L")
        if sub_type != 0:
            raise RfbError(f"Unsupported QEMU sub-message: {sub_type}")
        if code == 0xB7:
            code = 0x54  # PrintScreen alias
        if code & 0x80:
            code = (0xE0 << 8) | (code & ~0x80)
        ev_key = AT1_TO_EVDEV.get(code, 0)
        if ev_key:
            self._update_mods_evdev(ev_key, bool(down))
            await self._handle_evdev_key(ev_key, bool(down))

    async def _dispatch_pointer(self, buttons: int, to_x: int, to_y: int, ext_buttons: int = 0) -> None:
        if buttons & (0x08 | 0x10):
            wheel = SCROLL_RATE if (buttons & 0x08) else -SCROLL_RATE
            await self._bridge.send_mouse_wheel(wheel)

        if self._last_move != (to_x, to_y) and self._width > 1 and self._height > 1:
            self._last_move = (to_x, to_y)
            x_abs = round((max(0, min(self._width - 1, to_x)) / (self._width - 1)) * 32766) + 1
            y_abs = round((max(0, min(self._height - 1, to_y)) / (self._height - 1)) * 32766) + 1
            await self._bridge.send_mouse_move(x_abs, y_abs)

        # Apple Remote Desktop / Screen Sharing (security type 30) swaps bits 1 & 2:
        # 0x02 = Right click, 0x04 = Middle click (whereas standard RFB uses 0x02 = Middle, 0x04 = Right).
        if self._ard_aes_key is not None:
            btn_map = (
                (MOUSE_BTN_LEFT, bool(buttons & 0x01)),
                (MOUSE_BTN_RIGHT, bool(buttons & 0x02)),
                (MOUSE_BTN_MIDDLE, bool(buttons & 0x04)),
                (MOUSE_BTN_BACK, bool(ext_buttons & 0x02)),
                (MOUSE_BTN_FORWARD, bool(ext_buttons & 0x01)),
            )
        else:
            btn_map = (
                (MOUSE_BTN_LEFT, bool(buttons & 0x01)),
                (MOUSE_BTN_MIDDLE, bool(buttons & 0x02)),
                (MOUSE_BTN_RIGHT, bool(buttons & 0x04)),
                (MOUSE_BTN_BACK, bool(ext_buttons & 0x02)),
                (MOUSE_BTN_FORWARD, bool(ext_buttons & 0x01)),
            )

        for mask, state in btn_map:
            if self._mouse_buttons.get(mask, False) != state:
                self._mouse_buttons[mask] = state
                await self._bridge.send_mouse_button(mask, state)

    async def _handle_pointer_event(self) -> None:
        buttons, to_x, to_y = await self._read_struct("B HH")
        ext_buttons = 0
        if self._encodings.has_ext_mouse and (buttons & 0x80):
            ext_buttons = await self._read_u8()
        await self._dispatch_pointer(buttons, to_x, to_y, ext_buttons)

    async def _handle_client_cut_text(self) -> None:
        (length,) = await self._read_struct("xxx l")
        if length < 0:
            # Extended Clipboard protocol uses negative int32 length; drain safely
            rem = -length
            while rem > 0:
                chunk = min(rem, 16384)
                await self._read_exact(chunk)
                rem -= chunk
            return
        if length > 65536:
            # Drain oversized clipboard cleanly without blowing RAM
            rem = length
            while rem > 0:
                chunk = min(rem, 16384)
                await self._read_exact(chunk)
                rem -= chunk
            return
        raw = await self._read_exact(length)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw.decode("latin-1", "ignore")
        self._clipboard = text
        _PASTE_HOTKEY_CFG.refresh()
        if _PASTE_HOTKEY_CFG.enabled:
            log.info("%s ClientCutText received (%d chars; press %s to type)", self._remote, len(text), _PASTE_HOTKEY_CFG.label())
        else:
            log.info("%s ClientCutText received (%d chars; paste hotkey disabled)", self._remote, len(text))

    async def _run_paste(self, text: str) -> None:
        await asyncio.sleep(0.06)
        await self._bridge.paste_text(text)

    async def _trigger_clipboard_paste(self) -> None:
        if self._clipboard:
            log.info("%s VNC paste hotkey (%s) -> typing %d chars", self._remote, _PASTE_HOTKEY_CFG.label(), len(self._clipboard))
            asyncio.create_task(self._run_paste(self._clipboard))
        else:
            log.info("%s VNC paste hotkey (%s) pressed (clipboard empty)", self._remote, _PASTE_HOTKEY_CFG.label())

    # ----- On-Demand Video Streaming & RFB Frame Sender -----

    def _enqueue_frame(self, frame: dict) -> None:
        if self._fb_queue.full():
            try:
                old = self._fb_queue.get_nowait()
                # Preserve H.264 keyframes when dropping stale backlog
                if frame["fmt"] == "h264" and old["fmt"] == "h264" and old.get("key") and not frame.get("key"):
                    merged = dict(old)
                    merged["data"] = old["data"] + frame["data"]
                    if len(merged["data"]) <= 4 * 1024 * 1024:
                        self._fb_queue.put_nowait(merged)
                        return
            except asyncio.QueueEmpty:
                pass
        try:
            self._fb_queue.put_nowait(frame)
        except asyncio.QueueFull:
            pass

    async def _stream_reader_loop(self) -> None:
        await self._authorized_event.wait()
        try:
            await asyncio.wait_for(self._encodings_ready.wait(), timeout=10.0)
        except asyncio.TimeoutError:
            self._stream_mode = "mjpeg"

        while True:
            self._stream_restart_event.clear()
            mode = self._stream_mode or "mjpeg"
            try:
                if mode == "h264-direct":
                    log.info("%s starting on-demand H.264 stream", self._remote)
                    async for is_key, data, w, h in self._bridge.iter_h264_frames():
                        if self._stream_restart_event.is_set():
                            break
                        if not data:
                            continue
                        self._enqueue_frame({
                            "fmt": "h264",
                            "key": is_key,
                            "data": data,
                            "width": w or self._width,
                            "height": h or self._height,
                        })
                else:
                    q = self._applied_jpeg_quality or (self._encodings.tight_jpeg_quality or None)
                    log.info("%s starting on-demand MJPEG stream (quality=%s)", self._remote, q or "default")
                    async for jpeg, w, h in self._bridge.iter_mjpeg_frames(quality=q):
                        if self._stream_restart_event.is_set():
                            break
                        self._enqueue_frame({
                            "fmt": "jpeg",
                            "key": True,
                            "data": jpeg,
                            "width": w,
                            "height": h,
                        })
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("%s stream (%s) interrupted: %s", self._remote, mode, exc)
                if self._encodings.has_tight and self._encodings.tight_jpeg_quality > 0:
                    try:
                        msg_jpg = await make_text_jpeg(
                            self._width, self._height, self._encodings.tight_jpeg_quality, "Waiting for signal ..."
                        )
                        self._enqueue_frame({
                            "fmt": "jpeg",
                            "key": True,
                            "data": msg_jpg,
                            "width": self._width,
                            "height": self._height,
                        })
                    except Exception:
                        pass
                await asyncio.sleep(1.0)

    async def _send_resize_if_needed(self, w: int, h: int) -> bool:
        if w == self._width and h == self._height:
            return True
        if not self._encodings.has_resize:
            return False
        async with self._write_lock:
            await self._write_fb_header(w, h, RfbEncodings.RESIZE, drain=True)
            self._width = w
            self._height = h
            self._fb_reset_h264 = True
            self._fb_has_key = False
        log.info("%s resized FB -> %dx%d", self._remote, w, h)
        return True

    async def _send_tight_jpeg(self, jpeg: bytes) -> None:
        length = len(jpeg)
        if length > 4194303:
            return
        if length <= 127:
            hdr = bytes([0x9F, length & 0x7F])
        elif length <= 16383:
            hdr = bytes([0x9F, (length & 0x7F) | 0x80, (length >> 7) & 0x7F])
        else:
            hdr = bytes([0x9F, (length & 0x7F) | 0x80, ((length >> 7) & 0x7F) | 0x80, (length >> 14) & 0xFF])
        async with self._write_lock:
            await self._write_fb_header(self._width, self._height, RfbEncodings.TIGHT, drain=False)
            await self._write(hdr + jpeg, drain=True)
            self._fb_reset_h264 = True

    async def _send_h264(self, nal_data: bytes) -> None:
        flags = 1 if self._fb_reset_h264 else 0
        async with self._write_lock:
            await self._write_fb_header(self._width, self._height, RfbEncodings.H264, drain=False)
            await self._write(struct.pack(">LL", len(nal_data), flags) + nal_data, drain=True)
            self._fb_reset_h264 = False

    async def _send_raw_from_jpeg(self, jpeg: bytes) -> None:
        def _decode_rgbx() -> bytes:
            with PilImage.open(io.BytesIO(jpeg)) as img:
                if img.size != (self._width, self._height):
                    img = img.resize((self._width, self._height))
                rgba = img.convert("RGBA")
                # Default RFB little-endian 32bpp is BGRX (r_shift=16, g_shift=8, b_shift=0)
                if not self._big_endian and self._r_shift == 16 and self._b_shift == 0:
                    r, g, b, a = rgba.split()
                    return PilImage.merge("RGBA", (b, g, r, a)).tobytes()
                return rgba.tobytes()

        raw = await asyncio.to_thread(_decode_rgbx)
        async with self._write_lock:
            await self._write_fb_header(self._width, self._height, 0, drain=False)
            await self._write(raw, drain=True)

    async def _fb_sender_loop(self) -> None:
        while True:
            await self._fb_allow.wait()
            if not self._fb_cont_updates:
                self._fb_allow.clear()

            frame = await self._fb_queue.get()
            # Drain/coalesce any queued frames so we stay lowest-latency
            while not self._fb_queue.empty():
                nxt = self._fb_queue.get_nowait()
                if nxt["fmt"] == "jpeg" or frame["fmt"] != nxt["fmt"]:
                    frame = nxt
                elif nxt["fmt"] == "h264":
                    if nxt["key"] or nxt["width"] != frame["width"] or nxt["height"] != frame["height"] or len(frame["data"]) + len(nxt["data"]) > 4 * 1024 * 1024:
                        frame = nxt
                    else:
                        frame["data"] += nxt["data"]

            w, h = frame["width"], frame["height"]
            if w != self._width or h != self._height:
                resized = await self._send_resize_if_needed(w, h)
                if not resized and frame["fmt"] == "jpeg":
                    def _scale_jpeg(src: bytes, tw: int, th: int, q: int) -> bytes:
                        with PilImage.open(io.BytesIO(src)) as img:
                            out = io.BytesIO()
                            img.resize((tw, th)).save(out, format="JPEG", quality=max(10, min(95, q or 80)))
                            return out.getvalue()
                    frame["data"] = await asyncio.to_thread(
                        _scale_jpeg, frame["data"], self._width, self._height, self._encodings.tight_jpeg_quality
                    )

            if frame["fmt"] == "h264":
                if not self._encodings.has_h264:
                    continue
                if frame["key"]:
                    self._fb_has_key = True
                if not self._fb_has_key:
                    self._fb_allow.set()
                    continue
                await self._send_h264(frame["data"])
                if not self._logged_first_frame:
                    self._logged_first_frame = True
                    log.info("%s first H.264 frame sent (%dx%d, %d B)", self._remote, self._width, self._height, len(frame["data"]))
            else:
                if self._encodings.has_tight and self._encodings.tight_jpeg_quality > 0:
                    await self._send_tight_jpeg(frame["data"])
                    if not self._logged_first_frame:
                        self._logged_first_frame = True
                        log.info("%s first TightJPEG frame sent (%dx%d, %d B)", self._remote, self._width, self._height, len(frame["data"]))
                else:
                    await self._send_raw_from_jpeg(frame["data"])
                    if not self._logged_first_frame:
                        self._logged_first_frame = True
                        log.info("%s first Raw frame sent (%dx%d)", self._remote, self._width, self._height)


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    session = VncSession(reader, writer)
    await session.run()


async def main_async() -> None:
    server = await asyncio.start_server(handle_client, VNC_HOST, VNC_PORT)
    addrs = ", ".join(str(s.getsockname()) for s in (server.sockets or []))
    log.info("NanoKVM VNC listening on %s (video strictly on-demand)", addrs)

    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except NotImplementedError:
            pass

    async with server:
        await stop_ev.wait()
    log.info("NanoKVM VNC stopped")


if __name__ == "__main__":
    try:
        asyncio.run(main_async())
    except KeyboardInterrupt:
        sys.exit(0)
