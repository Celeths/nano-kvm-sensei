#!/usr/local/bin/python3
"""
Lightweight local HTTPS/HTTP control bridge for NanoKVM Pro extras.

Features:
  - Uses NanoKVM Pro's existing TLS cert (/etc/kvm/server.crt & server.key) when HTTPS is active
  - Authenticates browser requests using NanoKVM's existing `nano-kvm-token` JWT cookie:
      * Verifies locally via HS256 if /etc/kvm/server.yaml specifies a non-empty jwt.secretKey
      * Otherwise verifies live against NanoKVM-Server's own /api/auth/account (handling
        NanoKVM-Server's default in-memory generated JWT secret cleanly, with a 30s cache)
  - Strict same-hostname CORS with credentials
  - Sleeps in asyncio/epoll at ~0% CPU when idle
  - Endpoints:
      * GET/POST /api/vnc              (enable/disable & start/stop nanokvm-vnc.service + paste hotkey)
      * GET/POST /api/edid-wake        (toggle Refresh EDID on Wake for kvm-sleep.service)
      * GET/POST /api/edid-passthrough (live EDID passthrough toggle + wake override)
      * GET/POST /api/custom-edid      (on-the-fly 256-byte CVT-RB custom EDID generator & flasher)
      * POST     /api/paste            (direct /dev/hidg0 variable-speed typer, 1..1000 ms/keystroke)
      * GET      /api/touch            (multi-touch USB HID gadget availability)
      * WS       /ws/touch             (low-latency binary multi-touch -> FunctionFS / hidg3 bridge)
"""

import asyncio
import base64
import errno
import hashlib
import hmac
import json
import logging
import math
import os
import select
import signal
import socket
import ssl
import struct
import threading
import time
from urllib.parse import urlparse

import aiohttp
import yaml
from aiohttp import web

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [kvm-extras] %(levelname)s: %(message)s",
)
log = logging.getLogger("kvm-extras")

SERVER_YAML_PATH = os.environ.get("KVM_SERVER_YAML", "/etc/kvm/server.yaml")
VNC_CONFIG_PATH = os.environ.get("KVM_VNC_CONFIG", "/etc/kvm/vnc-config.json")
EDID_WAKE_CONFIG_PATH = os.environ.get("KVM_EDID_WAKE_CONFIG", "/etc/kvm/edid-wake.json")
CUSTOM_EDID_CONFIG_PATH = os.environ.get("KVM_CUSTOM_EDID_CONFIG", "/etc/kvm/custom-edid.json")
EDID_DIR = os.environ.get("KVM_EDID_DIR", "/etc/kvm/edid")
STOCK_EDID_DIR = os.environ.get("KVM_STOCK_EDID_DIR", "/kvmcomm/edid")
LT6911_PROC_DIR = os.environ.get("KVM_LT6911_PROC_DIR", "/proc/lt6911_info")
CUSTOM_EDID_FILENAME = "kvm-custom-live.edid"
CUSTOM_EDID_SERIAL_B12 = 0x7E
CUSTOM_EDID_MIN_W = 1
CUSTOM_EDID_MAX_W = 4095
CUSTOM_EDID_MIN_H = 1
CUSTOM_EDID_MAX_H = 4095
CUSTOM_EDID_MIN_FPS = 1
CUSTOM_EDID_MAX_FPS = 240
CUSTOM_EDID_MAX_PCLK_KHZ = 340000
SLEEP_SERVICE = os.environ.get("KVM_SLEEP_SERVICE", "kvm-sleep.service")
SLEEP_DROPIN_PATH = os.environ.get(
    "KVM_SLEEP_DROPIN",
    "/etc/systemd/system/kvm-sleep.service.d/kvm-edid-wake.conf",
)
LISTEN_HOST = os.environ.get("KVM_EXTRAS_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("KVM_EXTRAS_PORT", "8443"))
VNC_SERVICE = os.environ.get("KVM_VNC_SERVICE", "nanokvm-vnc.service")
VNC_PORT = int(os.environ.get("KVM_VNC_PORT", "5900"))
KEYBOARD_HIDG_PATH = os.environ.get("KVM_KEYBOARD_HIDG", "/dev/hidg0")
TOUCH_SOCK_PATH = os.environ.get("KVM_TOUCH_SOCK", "/run/kvm-touch.sock")
TOUCH_STATE_PATH = os.environ.get("KVM_TOUCH_STATE", "/run/kvm-touch.state")
TOUCH_HIDG_PATH = os.environ.get("KVM_TOUCH_HIDG", "/dev/hidg3")
TOUCH_MAX_CONTACTS = 10
TOUCH_INPUT_REPORT_ID = 1
TOUCH_REPORT_LEN = 64
PASTE_MIN_DELAY_MS = 1.0
PASTE_MAX_DELAY_MS = 1000.0
PASTE_DEFAULT_DELAY_MS = 10.0
PASTE_MAX_CHARS = 65536
TOKEN_CACHE_TTL = 30.0

DEFAULT_PASTE_HOTKEY = {
    "ctrl": True,
    "alt": True,
    "shift": False,
    "meta": False,
    "code": "KeyP",
}

VALID_HOTKEY_CODES = frozenset({
    *(f"Key{chr(c)}" for c in range(ord("A"), ord("Z") + 1)),
    *(f"Digit{d}" for d in range(10)),
    *(f"F{n}" for n in range(1, 13)),
    "Enter", "Tab", "Space", "Backspace", "Delete", "Insert",
    "Home", "End", "PageUp", "PageDown",
    "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight",
    "Minus", "Equal", "BracketLeft", "BracketRight", "Backslash",
    "Semicolon", "Quote", "Backquote", "Comma", "Period", "Slash",
    "PrintScreen", "Pause",
})


class ServerConfigCache:
    """Caches /etc/kvm/server.yaml and auto-reloads whenever mtime changes."""

    def __init__(self, path: str) -> None:
        self._path = path
        self._mtime: float = -1.0
        self._data: dict = {}

    def get(self) -> dict:
        try:
            st = os.stat(self._path)
            if st.st_mtime != self._mtime:
                with open(self._path, "r", encoding="utf-8") as f:
                    loaded = yaml.safe_load(f) or {}
                if isinstance(loaded, dict):
                    self._data = loaded
                    self._mtime = st.st_mtime
        except FileNotFoundError:
            self._data = {}
            self._mtime = -1.0
        except Exception as exc:
            log.warning("Failed reading %s: %s", self._path, exc)
        return self._data

    def resolve_cert_paths(self) -> tuple[str, str]:
        cfg = self.get()
        cert = cfg.get("cert") if isinstance(cfg.get("cert"), dict) else {}
        crt = str(cert.get("crt") or "server.crt")
        key = str(cert.get("key") or "server.key")
        if not os.path.isabs(crt):
            crt = os.path.join("/etc/kvm", crt)
        if not os.path.isabs(key):
            key = os.path.join("/etc/kvm", key)
        return crt, key

    def is_https_enabled(self) -> bool:
        cfg = self.get()
        proto = str(cfg.get("proto") or "https").strip().lower()
        if proto == "http":
            return False
        crt, key = self.resolve_cert_paths()
        return os.path.isfile(crt) and os.path.isfile(key)

    def nanokvm_scheme_and_port(self) -> tuple[str, int]:
        cfg = self.get()
        ports = cfg.get("port") if isinstance(cfg.get("port"), dict) else {}
        if self.is_https_enabled():
            return "https", int(ports.get("https") or 443)
        return "http", int(ports.get("http") or 80)

    def auth_enabled(self) -> bool:
        cfg = self.get()
        return str(cfg.get("authentication") or "enable").strip().lower() != "disable"

    def jwt_secret(self) -> str:
        cfg = self.get()
        jwt_cfg = cfg.get("jwt") if isinstance(cfg.get("jwt"), dict) else {}
        return str(jwt_cfg.get("secretKey") or "")


cfg_cache = ServerConfigCache(SERVER_YAML_PATH)
_verified_tokens: dict[str, float] = {}


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def verify_nanokvm_jwt(token: str, secret: str) -> bool:
    """Verify an HS256 JWT issued by NanoKVM-Server using only stdlib crypto."""
    if not token or not secret:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        if header.get("alg") != "HS256":
            return False
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, actual_sig):
            return False
        payload = json.loads(_b64url_decode(payload_b64))
        now = time.time()
        exp = payload.get("exp")
        if isinstance(exp, (int, float)) and now > float(exp) + 30:
            return False
        nbf = payload.get("nbf")
        if isinstance(nbf, (int, float)) and now < float(nbf) - 30:
            return False
        return True
    except Exception:
        return False


def _strip_v4mapped(ip: str) -> str:
    ip = (ip or "").strip()
    if ip.startswith("::ffff:"):
        return ip[7:]
    return ip


def _is_loopback(ip: str) -> bool:
    ip = _strip_v4mapped(ip)
    return ip == "::1" or ip.startswith("127.")


async def verify_token_via_nanokvm(request: web.Request, token: str) -> bool:
    """
    Validate token against NanoKVM-Server's live /api/auth/account endpoint.
    Uses non-loopback local sockname + real client remote IP in X-Forwarded-For so
    NanoKVM-Server's CheckToken executes its real in-memory ParseJWT check.
    """
    if not token:
        return False

    now = time.monotonic()
    tok_hash = hashlib.sha256(token.encode("utf-8", "ignore")).hexdigest()
    cached_exp = _verified_tokens.get(tok_hash)
    if cached_exp and cached_exp > now:
        return True

    # Prune expired cache entries opportunistically
    if len(_verified_tokens) > 64:
        for k in [k for k, v in _verified_tokens.items() if v <= now]:
            _verified_tokens.pop(k, None)

    scheme, port = cfg_cache.nanokvm_scheme_and_port()
    sock_ip = ""
    if request.transport is not None:
        sockname = request.transport.get_extra_info("sockname")
        if sockname:
            sock_ip = _strip_v4mapped(str(sockname[0]))
    target_host = sock_ip if (sock_ip and not _is_loopback(sock_ip) and sock_ip not in ("0.0.0.0", "::")) else "127.0.0.1"
    if ":" in target_host:
        url = f"{scheme}://[{target_host}]:{port}/api/auth/account"
    else:
        url = f"{scheme}://{target_host}:{port}/api/auth/account"

    remote_ip = _strip_v4mapped(request.remote or "")
    headers = {
        "Accept": "application/json",
        "Cookie": f"nano-kvm-token={token}",
        "Authorization": f"Bearer {token}",
    }
    if remote_ip and not _is_loopback(remote_ip):
        headers["X-Forwarded-For"] = remote_ip
        headers["X-Real-IP"] = remote_ip

    session: aiohttp.ClientSession | None = request.app.get("http_client")
    if session is None:
        return False

    try:
        async with session.get(
            url,
            headers=headers,
            ssl=False if scheme == "https" else None,
            timeout=aiohttp.ClientTimeout(total=5),
        ) as resp:
            if resp.status != 200:
                log.info("Token rejected by NanoKVM-Server (%s -> HTTP %d)", url, resp.status)
                return False
            data = await resp.json(content_type=None)
            if isinstance(data, dict) and data.get("code") == 0:
                _verified_tokens[tok_hash] = now + TOKEN_CACHE_TTL
                return True
            return False
    except Exception as exc:
        log.warning("Live token verification against %s failed: %s", url, exc)
        return False


def _same_host_origin(request: web.Request) -> str | None:
    origin = request.headers.get("Origin")
    if not origin:
        return None
    try:
        parsed_origin = urlparse(origin)
        if parsed_origin.scheme not in ("http", "https") or not parsed_origin.hostname:
            return None
        req_host = request.host.split(":")[0].strip("[]").lower()
        orig_host = parsed_origin.hostname.strip("[]").lower()
        if orig_host == req_host or orig_host in ("127.0.0.1", "localhost", "::1"):
            return origin
    except Exception:
        return None
    return None


def _apply_cors(request: web.Request, response: web.StreamResponse) -> web.StreamResponse:
    origin = _same_host_origin(request)
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, Accept"
        response.headers["Vary"] = "Origin"
    return response


async def _is_authenticated(request: web.Request) -> bool:
    if not cfg_cache.auth_enabled():
        return True
    if _is_loopback(request.remote or ""):
        return True
    token = request.cookies.get("nano-kvm-token", "")
    if not token:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr[7:].strip()
    if not token and request.path.startswith("/ws/"):
        token = request.query.get("token", "").strip()
    if not token:
        return False

    secret = cfg_cache.jwt_secret()
    if secret and verify_nanokvm_jwt(token, secret):
        return True
    return await verify_token_via_nanokvm(request, token)


@web.middleware
async def cors_and_auth_middleware(request: web.Request, handler):
    if request.method == "OPTIONS":
        resp = web.Response(status=204)
        return _apply_cors(request, resp)

    # Block cross-site WebSocket hijacking (same-host Origin required if Origin is present)
    if request.path.startswith("/ws/") and request.headers.get("Origin"):
        if not _same_host_origin(request):
            return web.json_response({"code": -1, "msg": "forbidden origin"}, status=403)

    if not await _is_authenticated(request):
        resp = web.json_response({"code": -1, "msg": "unauthorized"}, status=401)
        return _apply_cors(request, resp)

    try:
        resp = await handler(request)
    except web.HTTPException as exc:
        return _apply_cors(request, exc)
    if isinstance(resp, web.WebSocketResponse) or resp.prepared:
        return resp
    return _apply_cors(request, resp)


async def _run_systemctl(*args: str) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        "systemctl",
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, err = await proc.communicate()
    return proc.returncode or 0, out.decode("utf-8", "ignore").strip(), err.decode("utf-8", "ignore").strip()


def _normalize_hotkey(raw: object) -> dict | None:
    if not isinstance(raw, dict):
        return None
    code = str(raw.get("code") or "").strip()
    if code not in VALID_HOTKEY_CODES:
        return None
    hk = {
        "ctrl": bool(raw.get("ctrl")),
        "alt": bool(raw.get("alt")),
        "shift": bool(raw.get("shift")),
        "meta": bool(raw.get("meta")),
        "code": code,
    }
    if not (hk["ctrl"] or hk["alt"] or hk["shift"] or hk["meta"]):
        return None
    return hk


def _load_vnc_config() -> dict:
    cfg = {
        "pasteHotkeyEnabled": True,
        "pasteHotkey": dict(DEFAULT_PASTE_HOTKEY),
    }
    try:
        with open(VNC_CONFIG_PATH, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            if isinstance(loaded.get("pasteHotkeyEnabled"), bool):
                cfg["pasteHotkeyEnabled"] = loaded["pasteHotkeyEnabled"]
            hk = _normalize_hotkey(loaded.get("pasteHotkey"))
            if hk is not None:
                cfg["pasteHotkey"] = hk
    except FileNotFoundError:
        pass
    except Exception as exc:
        log.warning("Failed reading %s: %s", VNC_CONFIG_PATH, exc)
    return cfg


def _save_vnc_config(cfg: dict) -> None:
    parent = os.path.dirname(VNC_CONFIG_PATH) or "/etc/kvm"
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{VNC_CONFIG_PATH}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    os.replace(tmp_path, VNC_CONFIG_PATH)


async def _vnc_status() -> dict:
    rc_active, _, _ = await _run_systemctl("is-active", "--quiet", VNC_SERVICE)
    rc_enabled, _, _ = await _run_systemctl("is-enabled", "--quiet", VNC_SERVICE)
    active = rc_active == 0
    enabled = rc_enabled == 0
    vnc_cfg = _load_vnc_config()
    return {
        "enabled": active,
        "bootEnabled": enabled,
        "active": active,
        "port": VNC_PORT,
        "pasteHotkeyEnabled": vnc_cfg["pasteHotkeyEnabled"],
        "pasteHotkey": vnc_cfg["pasteHotkey"],
    }


_edid_hw_lock = asyncio.Lock()


def _read_proc(name: str) -> str:
    try:
        with open(os.path.join(LT6911_PROC_DIR, name), "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except OSError:
        return ""


def _write_proc(name: str, text: str) -> None:
    with open(os.path.join(LT6911_PROC_DIR, name), "w", encoding="utf-8") as f:
        f.write(text)


def _hw_passthrough_info() -> dict:
    loopout_on = _read_proc("loopout_power").lower() == "on"
    tx_raw = _read_proc("hdmi_tx_status").lower()
    tx_supported = bool(tx_raw) and tx_raw != "unsupport"
    monitor_connected = tx_supported and tx_raw not in ("extract", "unknown", "off", "0", "disconnected")
    return {
        "loopoutOn": loopout_on,
        "monitorConnected": monitor_connected,
        "canPassthrough": bool(loopout_on and monitor_connected),
    }


def _load_edid_wake_config() -> dict:
    cfg: dict = {
        "refreshEdidOnWake": True,
        "edidPassthrough": None,  # None = auto/unset, True = explicitly ON, False = explicitly OFF (overrides wake)
    }
    try:
        with open(EDID_WAKE_CONFIG_PATH, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            if isinstance(loaded.get("refreshEdidOnWake"), bool):
                cfg["refreshEdidOnWake"] = loaded["refreshEdidOnWake"]
            if isinstance(loaded.get("edidPassthrough"), bool):
                cfg["edidPassthrough"] = loaded["edidPassthrough"]
    except FileNotFoundError:
        pass
    except Exception as exc:
        log.warning("Failed reading %s: %s", EDID_WAKE_CONFIG_PATH, exc)
    return cfg


def _save_edid_wake_config(cfg: dict) -> None:
    parent = os.path.dirname(EDID_WAKE_CONFIG_PATH) or "/etc/kvm"
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{EDID_WAKE_CONFIG_PATH}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    os.replace(tmp_path, EDID_WAKE_CONFIG_PATH)


async def _apply_edid_passthrough_hw(enable: bool) -> None:
    """
    Switch the LT86102UXC HDMI splitter between pure monitor EDID and KVM EDID.
      - enable=True:  power-cycle hdmi_power while LT6911UXC is OFF so the splitter latches
                      only the HDMI OUT monitor's EDID, then silently wake LT6911UXC.
      - enable=False: ensure LT6911UXC is ON, then power-cycle hdmi_power so the splitter
                      presents the KVM's own EDID to the host.
    """
    async with _edid_hw_lock:
        if enable:
            await asyncio.to_thread(_write_proc, "hdmi_power", "0")
            await asyncio.to_thread(_write_proc, "power", "0")
            await asyncio.sleep(0.15)
            await asyncio.to_thread(_write_proc, "hdmi_power", "1")
            await asyncio.sleep(0.6)
            await asyncio.to_thread(_write_proc, "power", "1")
        else:
            await asyncio.to_thread(_write_proc, "power", "1")
            await asyncio.sleep(0.1)
            await asyncio.to_thread(_write_proc, "hdmi_power", "0")
            await asyncio.sleep(0.15)
            await asyncio.to_thread(_write_proc, "hdmi_power", "1")


async def _edid_wake_status() -> dict:
    cfg = _load_edid_wake_config()
    hw = _hw_passthrough_info()
    try:
        rc_active, _, _ = await _run_systemctl("is-active", "--quiet", SLEEP_SERVICE)
        low_power_active = rc_active == 0
    except Exception:
        low_power_active = False

    ep = cfg["edidPassthrough"]
    # Off by default unless explicitly enabled (and hardware supports passthrough)
    ep_active = bool(hw["canPassthrough"] and ep is True)

    ep_override = bool(ep is False and not cfg["refreshEdidOnWake"])
    return {
        "refreshEdidOnWake": cfg["refreshEdidOnWake"],
        "edidPassthrough": ep,
        "edidPassthroughActive": ep_active,
        "edidPassthroughOverride": ep_override,
        "loopoutOn": hw["loopoutOn"],
        "monitorConnected": hw["monitorConnected"],
        "canPassthrough": hw["canPassthrough"],
        "lowPowerActive": low_power_active,
        "shimInstalled": os.path.isfile(SLEEP_DROPIN_PATH),
    }


def _edid_checksum(block127: bytes) -> bytes:
    assert len(block127) == 127
    return block127 + bytes([(-sum(block127)) & 0xFF])


def _encode_pnp_id(code: str) -> bytes:
    c1, c2, c3 = (ord(ch) - ord("A") + 1 for ch in code)
    return struct.pack(">H", (c1 << 10) | (c2 << 5) | c3)


def _cvt_rb_timing(hactive: int, vactive: int, vrefresh: float) -> tuple:
    """
    Compute VESA CVT-RB timing parameters within NanoKVM Pro's 340 MHz HDMI capture limit.
    Uses CVT-RBv1 (hblank=160) up to 300 MHz, and CVT-RBv2 (hblank=80) up to 340 MHz.
    Returns (pclk_khz, ha, hb, hfp, hs, va, vb, vfp, vs, hpol, vpol).
    """
    for hblank, hfp, hsync, cap_khz in ((160, 48, 32, 300000), (80, 8, 32, CUSTOM_EDID_MAX_PCLK_KHZ)):
        htotal = hactive + hblank
        denom = 1.0 - 460e-6 * vrefresh
        if denom <= 0.05:
            continue
        vblank_min_lines = max(6, math.ceil((460e-6 * vactive * vrefresh) / denom))
        vfp = 3
        vsync = 5 if (hactive * 9 == vactive * 16) else (4 if (hactive * 3 == vactive * 4) else 6)
        vbp = max(6, vblank_min_lines - vfp - vsync)
        vblank = vfp + vsync + vbp
        vtotal = vactive + vblank
        pclk_10khz = max(1, round((htotal * vtotal * vrefresh) / 10000.0))
        pclk_khz = pclk_10khz * 10
        if pclk_khz <= cap_khz and 1 <= pclk_10khz <= 65535 and vblank < 4096:
            return (pclk_khz, hactive, hblank, hfp, hsync, vactive, vblank, vfp, vsync, 1, 0)
    raise ValueError(f"{hactive}x{vactive}@{vrefresh:g}Hz exceeds the {CUSTOM_EDID_MAX_PCLK_KHZ // 1000} MHz KVM limit")


def _max_fps_for_res(width: int, height: int) -> int:
    lo, hi, best = CUSTOM_EDID_MIN_FPS, CUSTOM_EDID_MAX_FPS, 0
    while lo <= hi:
        mid = (lo + hi) // 2
        try:
            _cvt_rb_timing(width, height, float(mid))
            best = mid
            lo = mid + 1
        except ValueError:
            hi = mid - 1
    return best


def _build_custom_edid_bytes(width: int, height: int, fps: int, revision: int = 1) -> tuple[bytes, float]:
    """Generate a strict 256-byte EDID 1.4 + CTA-861 profile for a single WxH@Hz mode."""
    timing = _cvt_rb_timing(width, height, float(fps))
    pclk_khz, ha, hb, hfp, hs, va, vb, vfp, vs, hpol, vpol = timing
    pclk_10khz = pclk_khz // 10

    # Aspect-matched physical display size (~60 cm diagonal)
    diag = math.hypot(width, height) or 1.0
    w_cm = max(16, min(120, round(60.0 * width / diag)))
    h_cm = max(10, min(120, round(60.0 * height / diag)))
    h_mm, v_mm = w_cm * 10, h_cm * 10

    dtd = bytearray(18)
    dtd[0] = pclk_10khz & 0xFF
    dtd[1] = (pclk_10khz >> 8) & 0xFF
    dtd[2] = ha & 0xFF
    dtd[3] = hb & 0xFF
    dtd[4] = ((ha >> 4) & 0xF0) | ((hb >> 8) & 0x0F)
    dtd[5] = va & 0xFF
    dtd[6] = vb & 0xFF
    dtd[7] = ((va >> 4) & 0xF0) | ((vb >> 8) & 0x0F)
    dtd[8] = hfp & 0xFF
    dtd[9] = hs & 0xFF
    dtd[10] = ((vfp & 0x0F) << 4) | (vs & 0x0F)
    dtd[11] = (
        (((hfp >> 8) & 0x03) << 6)
        | (((hs >> 8) & 0x03) << 4)
        | (((vfp >> 4) & 0x03) << 2)
        | ((vs >> 4) & 0x03)
    )
    dtd[12] = h_mm & 0xFF
    dtd[13] = v_mm & 0xFF
    dtd[14] = ((h_mm >> 4) & 0xF0) | ((v_mm >> 8) & 0x0F)
    dtd[17] = 0x18 | ((vpol & 1) << 2) | ((hpol & 1) << 1)

    name_str = f"KVM {width}x{height}"[:13]
    name_raw = name_str.encode("ascii", "ignore")
    if len(name_raw) < 13:
        name_raw = name_raw + b"\n" + b" " * (12 - len(name_raw))
    name_desc = bytes([0x00, 0x00, 0x00, 0xFC, 0x00]) + name_raw

    min_v = max(1, min(24, int(fps)))
    max_v = min(255, max(60, math.ceil(pclk_khz * 1000.0 / ((ha + hb) * (va + vb)))))
    h_khz = pclk_khz / float(ha + hb)
    min_h = max(1, min(15, int(math.floor(h_khz))))
    max_h = min(255, max(80, math.ceil(h_khz) + 5))
    range_desc = bytes([
        0x00, 0x00, 0x00, 0xFD, 0x00,
        min_v, max_v, min_h, max_h, 34, 0x01,
        0x0A, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    ])

    rev = max(1, int(revision)) & 0xFFFFFF
    b0 = bytearray(127)
    b0[0:8] = bytes.fromhex("00ffffffffffff00")
    b0[8:10] = _encode_pnp_id("KVM")
    b0[10:12] = struct.pack("<H", 0x010E)
    b0[12:16] = bytes([CUSTOM_EDID_SERIAL_B12, rev & 0xFF, (rev >> 8) & 0xFF, (rev >> 16) & 0xFF])
    b0[16:18] = bytes([0x01, 0x24])
    b0[18:20] = bytes([0x01, 0x04])
    b0[20:25] = bytes([0xA2, w_cm, h_cm, 0x78, 0x1A])
    b0[25:35] = bytes.fromhex("ee91a3544c99260f5054")
    b0[35:38] = bytes([0x00, 0x00, 0x00])
    b0[38:54] = bytes([0x01, 0x01] * 8)
    b0[54:72] = bytes(dtd)
    b0[72:90] = bytes([0x00, 0x00, 0x00, 0x10] + [0x00] * 14)
    b0[90:108] = name_desc
    b0[108:126] = range_desc
    b0[126] = 1
    block0 = _edid_checksum(bytes(b0))

    adb = bytes([(1 << 5) | 3, 0x09, 0x04, 0x07])
    sadb = bytes([(4 << 5) | 3, 0x01, 0x00, 0x00])
    hdmi14 = bytes([(3 << 5) | 7, 0x03, 0x0C, 0x00, 0x10, 0x00, 0x00, 0x44])
    vcdb = bytes([(7 << 5) | 2, 0x00, 0x4A])
    dbc = adb + sadb + hdmi14 + vcdb
    dtd_offset = 4 + len(dbc)
    b1 = bytes([0x02, 0x03, dtd_offset, 0xF0]) + dbc + (b"\x00" * (127 - dtd_offset))
    block1 = _edid_checksum(b1)
    return block0 + block1, round(pclk_khz / 1000.0, 2)


def _read_edid_flag() -> str:
    try:
        with open(os.path.join(EDID_DIR, "edid_flag"), "r", encoding="utf-8", errors="ignore") as f:
            return f.read().strip()
    except OSError:
        return ""


def _resolve_edid_file(key: str) -> str | None:
    key = (key or "").strip()
    if not key or "/" in key or "\\" in key or ".." in key:
        return None
    candidates = [
        os.path.join(EDID_DIR, key),
        os.path.join(STOCK_EDID_DIR, key),
    ]
    if not key.endswith(".bin") and not key.endswith(".edid"):
        candidates.append(os.path.join(STOCK_EDID_DIR, f"{key}.bin"))
        candidates.append(os.path.join(EDID_DIR, f"{key}.bin"))
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def _flash_edid_sync(edid_bytes: bytes, flag_name: str) -> None:
    if len(edid_bytes) != 256:
        raise ValueError(f"Expected 256-byte EDID, got {len(edid_bytes)}")
    os.makedirs(EDID_DIR, exist_ok=True)
    flag_path = os.path.join(EDID_DIR, "edid_flag")
    flag_tmp = f"{flag_path}.tmp"
    with open(flag_tmp, "w", encoding="utf-8") as f:
        f.write(flag_name)
    os.replace(flag_tmp, flag_path)
    with open(os.path.join(LT6911_PROC_DIR, "edid"), "wb") as f:
        f.write(edid_bytes)


def _load_custom_edid_config() -> dict:
    cfg = {
        "enabled": False,
        "width": 1920,
        "height": 1080,
        "fps": 60,
        "revision": 1,
        "previousEdid": "E54-1080P60FPS",
    }
    try:
        with open(CUSTOM_EDID_CONFIG_PATH, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            if isinstance(loaded.get("enabled"), bool):
                cfg["enabled"] = loaded["enabled"]
            if isinstance(loaded.get("width"), int) and CUSTOM_EDID_MIN_W <= loaded["width"] <= CUSTOM_EDID_MAX_W:
                cfg["width"] = loaded["width"]
            if isinstance(loaded.get("height"), int) and CUSTOM_EDID_MIN_H <= loaded["height"] <= CUSTOM_EDID_MAX_H:
                cfg["height"] = loaded["height"]
            if isinstance(loaded.get("fps"), int) and CUSTOM_EDID_MIN_FPS <= loaded["fps"] <= CUSTOM_EDID_MAX_FPS:
                cfg["fps"] = loaded["fps"]
            if isinstance(loaded.get("revision"), int) and loaded["revision"] >= 1:
                cfg["revision"] = loaded["revision"]
            prev = loaded.get("previousEdid")
            if isinstance(prev, str) and prev.strip() and prev.strip() != CUSTOM_EDID_FILENAME:
                cfg["previousEdid"] = prev.strip()
    except FileNotFoundError:
        pass
    except Exception as exc:
        log.warning("Failed reading %s: %s", CUSTOM_EDID_CONFIG_PATH, exc)
    return cfg


def _save_custom_edid_config(cfg: dict) -> None:
    parent = os.path.dirname(CUSTOM_EDID_CONFIG_PATH) or "/etc/kvm"
    os.makedirs(parent, exist_ok=True)
    tmp_path = f"{CUSTOM_EDID_CONFIG_PATH}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    os.replace(tmp_path, CUSTOM_EDID_CONFIG_PATH)


def _validate_custom_edid_params(width: object, height: object, fps: object) -> tuple[int, int, int, float, int]:
    if isinstance(width, bool) or isinstance(height, bool) or isinstance(fps, bool):
        raise ValueError("width, height, and fps must be integers")
    try:
        w = int(width)
        h = int(height)
        r = int(round(float(fps)))
    except (TypeError, ValueError) as exc:
        raise ValueError("width, height, and fps must be valid numbers") from exc

    if w < CUSTOM_EDID_MIN_W or w > CUSTOM_EDID_MAX_W:
        raise ValueError(f"width must be between {CUSTOM_EDID_MIN_W} and {CUSTOM_EDID_MAX_W}")
    if h < CUSTOM_EDID_MIN_H or h > CUSTOM_EDID_MAX_H:
        raise ValueError(f"height must be between {CUSTOM_EDID_MIN_H} and {CUSTOM_EDID_MAX_H}")

    max_fps = _max_fps_for_res(w, h)
    if max_fps < CUSTOM_EDID_MIN_FPS:
        raise ValueError(f"{w}x{h} exceeds the {CUSTOM_EDID_MAX_PCLK_KHZ // 1000} MHz KVM pixel-clock limit")
    if r < CUSTOM_EDID_MIN_FPS or r > max_fps:
        raise ValueError(f"refresh rate for {w}x{h} must be between {CUSTOM_EDID_MIN_FPS} and {max_fps} Hz")

    timing = _cvt_rb_timing(w, h, float(r))
    pclk_mhz = round(timing[0] / 1000.0, 2)
    return w, h, r, pclk_mhz, max_fps


async def _custom_edid_status() -> dict:
    cfg = _load_custom_edid_config()
    wake_status = await _edid_wake_status()
    flag = _read_edid_flag()
    active = bool(cfg["enabled"] and flag == CUSTOM_EDID_FILENAME and not wake_status["edidPassthroughActive"])
    if cfg["enabled"] and flag and flag != CUSTOM_EDID_FILENAME:
        cfg["enabled"] = False
        try:
            _save_custom_edid_config(cfg)
        except Exception:
            pass
    try:
        timing = _cvt_rb_timing(cfg["width"], cfg["height"], float(cfg["fps"]))
        pclk_mhz = round(timing[0] / 1000.0, 2)
    except ValueError:
        pclk_mhz = 0.0
    max_fps = _max_fps_for_res(cfg["width"], cfg["height"])
    return {
        "enabled": active,
        "active": active,
        "width": cfg["width"],
        "height": cfg["height"],
        "fps": cfg["fps"],
        "pclkMhz": pclk_mhz,
        "maxFps": max_fps,
        "maxPclkMhz": CUSTOM_EDID_MAX_PCLK_KHZ // 1000,
        "edidKey": CUSTOM_EDID_FILENAME,
        "previousEdid": cfg["previousEdid"],
    }


async def handle_health(_request: web.Request) -> web.Response:
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": {
            "features": [
                "vnc",
                "vnc-paste-hotkey",
                "edid-wake",
                "edid-passthrough",
                "custom-edid",
                "multitouch",
                "paste-speed",
            ]
        },
    })


def _build_hid_ascii_map() -> dict[str, tuple[int, int]]:
    """Standard US-QWERTY USB HID Usage Page 0x07 (modifier_mask, keycode) for ASCII."""
    shift = 0x02
    table: dict[str, tuple[int, int]] = {
        "\n": (0x00, 0x28),
        "\t": (0x00, 0x2B),
        " ": (0x00, 0x2C),
        "-": (0x00, 0x2D), "_": (shift, 0x2D),
        "=": (0x00, 0x2E), "+": (shift, 0x2E),
        "[": (0x00, 0x2F), "{": (shift, 0x2F),
        "]": (0x00, 0x30), "}": (shift, 0x30),
        "\\": (0x00, 0x31), "|": (shift, 0x31),
        ";": (0x00, 0x33), ":": (shift, 0x33),
        "'": (0x00, 0x34), '"': (shift, 0x34),
        "`": (0x00, 0x35), "~": (shift, 0x35),
        ",": (0x00, 0x36), "<": (shift, 0x36),
        ".": (0x00, 0x37), ">": (shift, 0x37),
        "/": (0x00, 0x38), "?": (shift, 0x38),
    }
    for idx in range(26):
        lo = chr(ord("a") + idx)
        hi = chr(ord("A") + idx)
        code = 0x04 + idx
        table[lo] = (0x00, code)
        table[hi] = (shift, code)
    digits = [
        ("1", "!", 0x1E), ("2", "@", 0x1F), ("3", "#", 0x20), ("4", "$", 0x21), ("5", "%", 0x22),
        ("6", "^", 0x23), ("7", "&", 0x24), ("8", "*", 0x25), ("9", "(", 0x26), ("0", ")", 0x27),
    ]
    for d, s, code in digits:
        table[d] = (0x00, code)
        table[s] = (shift, code)
    return table


HID_ASCII_MAP = _build_hid_ascii_map()
HID_KEY_UP_REPORT = bytes(8)
_paste_lock = threading.Lock()


def _write_hidg_blocking(fd: int, report: bytes, timeout: float = 0.5) -> bool:
    _, wlist, _ = select.select([], [fd], [], timeout)
    if not wlist:
        return False
    os.write(fd, report)
    return True


def _type_hid_text(content: str, delay_ms: float, shift_enter: bool) -> int:
    """
    Type raw text directly to /dev/hidg0 with exact per-keystroke pacing.
    Unmapped non-ASCII characters are skipped without altering remaining text.
    """
    if not content:
        return 0
    delay_sec = max(PASTE_MIN_DELAY_MS, min(PASTE_MAX_DELAY_MS, float(delay_ms))) / 1000.0
    # Split cycle cleanly into key-down hold + key-up gap (min 1 ms each for 1000 Hz USB HID)
    hold_sec = max(0.001, min(delay_sec * 0.4, 0.015))
    gap_sec = max(0.001, delay_sec - hold_sec)

    # Normalize CRLF/CR into single newline markers without replacing any other characters
    seq = content.replace("\r\n", "\n").replace("\r", "\n")

    with _paste_lock:
        fd = os.open(KEYBOARD_HIDG_PATH, os.O_WRONLY | os.O_NONBLOCK)
        typed = 0
        try:
            # Ensure clean modifier/key state before starting
            _write_hidg_blocking(fd, HID_KEY_UP_REPORT, timeout=0.5)
            time.sleep(0.002)
            for ch in seq:
                entry = HID_ASCII_MAP.get(ch)
                if entry is None:
                    continue
                mod, keycode = entry
                if ch == "\n" and shift_enter:
                    mod = 0x02  # Left Shift + Enter
                down_rep = bytes([mod, 0, keycode, 0, 0, 0, 0, 0])
                if not _write_hidg_blocking(fd, down_rep, timeout=0.5):
                    break
                time.sleep(hold_sec)
                if not _write_hidg_blocking(fd, HID_KEY_UP_REPORT, timeout=0.5):
                    break
                typed += 1
                time.sleep(gap_sec)
        finally:
            try:
                _write_hidg_blocking(fd, HID_KEY_UP_REPORT, timeout=0.2)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass
        return typed


async def handle_paste_post(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"code": -1, "msg": "invalid json"}, status=400)

    if not isinstance(body, dict) or not isinstance(body.get("content"), str):
        return web.json_response({"code": -1, "msg": "expected string 'content'"}, status=400)

    content = body["content"]
    if len(content) > PASTE_MAX_CHARS:
        return web.json_response(
            {"code": -1, "msg": f"content exceeds {PASTE_MAX_CHARS} characters"},
            status=400,
        )

    raw_delay = body.get("delayMs", PASTE_DEFAULT_DELAY_MS)
    try:
        delay_ms = float(raw_delay)
    except (TypeError, ValueError):
        delay_ms = PASTE_DEFAULT_DELAY_MS
    delay_ms = max(PASTE_MIN_DELAY_MS, min(PASTE_MAX_DELAY_MS, delay_ms))
    shift_enter = bool(body.get("shiftEnter", False))

    if not os.path.exists(KEYBOARD_HIDG_PATH):
        return web.json_response({"code": -1, "msg": f"{KEYBOARD_HIDG_PATH} unavailable"}, status=503)

    try:
        typed = await asyncio.to_thread(_type_hid_text, content, delay_ms, shift_enter)
    except OSError as exc:
        log.warning("HID paste write failed: %s", exc)
        return web.json_response({"code": -1, "msg": f"HID write failed: {exc}"}, status=500)

    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": {"typed": typed, "delayMs": delay_ms, "shiftEnter": shift_enter},
    })


class TouchSink:
    """Non-blocking bridge sending 64-byte HID multi-touch reports to FunctionFS or /dev/hidg3."""

    def __init__(self, sock_path: str, state_path: str, hidg_path: str) -> None:
        self._sock_path = sock_path
        self._state_path = state_path
        self._hidg_path = hidg_path
        self._dgram: socket.socket | None = None
        self._hidg_fd: int = -1
        self._last_scan_time: int = 0

    def status(self) -> dict:
        if os.path.exists(self._sock_path):
            usb_active = True
            try:
                with open(self._state_path, "r", encoding="ascii") as f:
                    usb_active = f.read().strip() == "1"
            except OSError:
                usb_active = False
            return {
                "available": True,
                "mode": "ffs",
                "usbActive": usb_active,
                "maxContacts": TOUCH_MAX_CONTACTS,
            }
        if os.path.exists(self._hidg_path):
            return {
                "available": True,
                "mode": "hidg",
                "usbActive": True,
                "maxContacts": TOUCH_MAX_CONTACTS,
            }
        return {
            "available": False,
            "mode": "none",
            "usbActive": False,
            "maxContacts": TOUCH_MAX_CONTACTS,
        }

    def next_scan_time(self) -> int:
        ticks = int(time.monotonic() * 10000) & 0xFFFF
        if ticks == self._last_scan_time:
            ticks = (self._last_scan_time + 1) & 0xFFFF
        self._last_scan_time = ticks
        return ticks

    def pack_report(self, contacts: list[tuple[int, int, int, int]]) -> bytes:
        """
        Pack up to 10 contacts [(cid, flags, x, y), ...] into a 64-byte HID Input Report ID 1.
        Slot layout: [flags:u8][contact_id:u8][x:u16le][y:u16le]
        Footer:      [scan_time:u16le][contact_count:u8]
        """
        buf = bytearray(TOUCH_REPORT_LEN)
        buf[0] = TOUCH_INPUT_REPORT_ID
        count = min(len(contacts), TOUCH_MAX_CONTACTS)
        for i in range(count):
            cid, flags, x, y = contacts[i]
            x = 0 if x < 0 else (32767 if x > 32767 else x)
            y = 0 if y < 0 else (32767 if y > 32767 else y)
            struct.pack_into("<BBHH", buf, 1 + i * 6, flags & 0x07, cid & 0x7F, x, y)
        struct.pack_into("<HB", buf, 61, self.next_scan_time(), count)
        return bytes(buf)

    def _close_hidg(self) -> None:
        if self._hidg_fd >= 0:
            try:
                os.close(self._hidg_fd)
            except OSError:
                pass
            self._hidg_fd = -1

    def send_report(self, report: bytes) -> bool:
        if len(report) != TOUCH_REPORT_LEN:
            return False

        # Primary: FunctionFS gadget helper via local Unix DGRAM socket
        if os.path.exists(self._sock_path):
            if self._dgram is None:
                try:
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                    s.setblocking(False)
                    self._dgram = s
                except OSError:
                    self._dgram = None
            if self._dgram is not None:
                try:
                    self._dgram.sendto(report, self._sock_path)
                    return True
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        return False
                    # Helper may have restarted or vanished; fall through to hidg fallback

        # Fallback: standard f_hid /dev/hidg3
        if os.path.exists(self._hidg_path):
            if self._hidg_fd < 0:
                try:
                    self._hidg_fd = os.open(self._hidg_path, os.O_WRONLY | os.O_NONBLOCK)
                except OSError:
                    return False
            try:
                os.write(self._hidg_fd, report)
                return True
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    return False
                self._close_hidg()
                return False
        return False

    def close(self) -> None:
        if self._dgram is not None:
            try:
                self._dgram.close()
            except OSError:
                pass
            self._dgram = None
        self._close_hidg()


touch_sink = TouchSink(TOUCH_SOCK_PATH, TOUCH_STATE_PATH, TOUCH_HIDG_PATH)


def process_touch_frame(
    payload: bytes,
    active_contacts: dict[int, tuple[int, int]],
    sink: TouchSink,
) -> list[bytes]:
    """
    Parse a compact client frame `[count:1][cid:1, flags:1, x:u16le, y:u16le] * count`,
    update `active_contacts` in-place, and build 1 (or 2 if >10) 64-byte HID reports
    guaranteeing proper Parallel Mode Tip=0 lift transitions for every released contact.
    """
    if not payload:
        return []
    count = payload[0]
    if count > TOUCH_MAX_CONTACTS or len(payload) < 1 + count * 6:
        return []

    incoming: list[tuple[int, int, int, int]] = []
    seen_ids: set[int] = set()
    for i in range(count):
        cid, flags, x, y = struct.unpack_from("<BBHH", payload, 1 + i * 6)
        cid &= 0x7F
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        x = 0 if x < 0 else (32767 if x > 32767 else x)
        y = 0 if y < 0 else (32767 if y > 32767 else y)
        tip = bool(flags & 0x01)
        conf = 0x04 if (flags & 0x04) else 0x00
        hid_flags = (0x03 | conf) if tip else conf  # Tip+InRange when down, 0 when lifted
        incoming.append((cid, hid_flags, x, y))

    # Any previously active contact absent from this frame must be explicitly lifted
    lifts: list[tuple[int, int, int, int]] = []
    for old_cid, (old_x, old_y) in list(active_contacts.items()):
        if old_cid not in seen_ids:
            lifts.append((old_cid, 0x04, old_x, old_y))  # Tip=0, InRange=0, Confidence=1
            active_contacts.pop(old_cid, None)

    downs: list[tuple[int, int, int, int]] = []
    for cid, hid_flags, x, y in incoming:
        if hid_flags & 0x01:
            active_contacts[cid] = (x, y)
            downs.append((cid, hid_flags, x, y))
        else:
            active_contacts.pop(cid, None)
            lifts.append((cid, hid_flags, x, y))

    if not lifts and not downs:
        return []

    reports: list[bytes] = []
    combined = lifts + downs
    if len(combined) <= TOUCH_MAX_CONTACTS:
        reports.append(sink.pack_report(combined))
    else:
        if lifts:
            reports.append(sink.pack_report(lifts[:TOUCH_MAX_CONTACTS]))
        if downs:
            reports.append(sink.pack_report(downs[:TOUCH_MAX_CONTACTS]))
    return reports


async def handle_touch_get(_request: web.Request) -> web.Response:
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": touch_sink.status(),
    })


async def handle_touch_ws(request: web.Request) -> web.WebSocketResponse:
    ws = web.WebSocketResponse(heartbeat=25.0, max_msg_size=4096)
    await ws.prepare(request)
    remote = request.remote or "unknown"
    status = touch_sink.status()
    log.info("Multi-touch WS connected from %s (mode=%s, available=%s)", remote, status["mode"], status["available"])

    active_contacts: dict[int, tuple[int, int]] = {}
    try:
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.BINARY:
                reports = process_touch_frame(msg.data, active_contacts, touch_sink)
                for rep in reports:
                    touch_sink.send_report(rep)
            elif msg.type == aiohttp.WSMsgType.TEXT:
                if msg.data == "ping":
                    await ws.send_str("pong")
                elif msg.data == "release" and active_contacts:
                    for rep in process_touch_frame(b"\x00", active_contacts, touch_sink):
                        touch_sink.send_report(rep)
            elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.ERROR):
                break
    finally:
        if active_contacts:
            for rep in process_touch_frame(b"\x00", active_contacts, touch_sink):
                touch_sink.send_report(rep)
        log.info("Multi-touch WS disconnected (%s)", remote)
    return ws


async def handle_edid_wake_get(_request: web.Request) -> web.Response:
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": await _edid_wake_status(),
    })


async def handle_edid_wake_post(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"code": -1, "msg": "invalid json"}, status=400)

    if not isinstance(body, dict) or not isinstance(body.get("refreshEdidOnWake"), bool):
        return web.json_response(
            {"code": -1, "msg": "expected boolean 'refreshEdidOnWake'"},
            status=400,
        )

    cfg = _load_edid_wake_config()
    cfg["refreshEdidOnWake"] = body["refreshEdidOnWake"]
    try:
        _save_edid_wake_config(cfg)
    except Exception as exc:
        log.error("Failed saving %s: %s", EDID_WAKE_CONFIG_PATH, exc)
        return web.json_response(
            {"code": -1, "msg": f"failed saving edid-wake config: {exc}"},
            status=500,
        )

    log.info("Refresh EDID on Wake updated: refreshEdidOnWake=%s", cfg["refreshEdidOnWake"])
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": await _edid_wake_status(),
    })


async def handle_edid_passthrough_get(_request: web.Request) -> web.Response:
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": await _edid_wake_status(),
    })


async def handle_edid_passthrough_post(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"code": -1, "msg": "invalid json"}, status=400)

    if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
        return web.json_response(
            {"code": -1, "msg": "expected boolean 'enabled'"},
            status=400,
        )

    want_enabled = body["enabled"]
    skip_hw = bool(body.get("skipHw", False))
    hw = _hw_passthrough_info()
    if want_enabled and not hw["canPassthrough"]:
        if not hw["loopoutOn"]:
            msg = "Enable HDMI Passthrough in Settings -> Device first"
        else:
            msg = "No monitor detected on HDMI OUT"
        return web.json_response({"code": -1, "msg": msg}, status=400)

    cfg = _load_edid_wake_config()
    cfg["edidPassthrough"] = want_enabled
    try:
        _save_edid_wake_config(cfg)
    except Exception as exc:
        log.error("Failed saving %s: %s", EDID_WAKE_CONFIG_PATH, exc)
        return web.json_response({"code": -1, "msg": f"failed saving config: {exc}"}, status=500)

    if want_enabled:
        c_cfg = _load_custom_edid_config()
        if c_cfg["enabled"]:
            c_cfg["enabled"] = False
            try:
                _save_custom_edid_config(c_cfg)
            except Exception:
                pass

    if not skip_hw:
        try:
            await _apply_edid_passthrough_hw(want_enabled)
        except Exception as exc:
            log.error("Failed applying EDID passthrough=%s: %s", want_enabled, exc)
            return web.json_response({"code": -1, "msg": f"failed switching HDMI passthrough EDID: {exc}"}, status=500)

    log.info("EDID Passthrough updated: enabled=%s skipHw=%s", want_enabled, skip_hw)
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": await _edid_wake_status(),
    })


async def handle_custom_edid_get(_request: web.Request) -> web.Response:
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": await _custom_edid_status(),
    })


async def handle_custom_edid_post(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"code": -1, "msg": "invalid json"}, status=400)

    if not isinstance(body, dict):
        return web.json_response({"code": -1, "msg": "expected JSON object"}, status=400)

    cfg = _load_custom_edid_config()
    has_dims = any(k in body for k in ("width", "height", "fps"))
    want_enabled = body.get("enabled")
    want_refresh = bool(body.get("refresh", False))

    if want_enabled is not None and not isinstance(want_enabled, bool):
        return web.json_response({"code": -1, "msg": "expected boolean 'enabled'"}, status=400)
    if not has_dims and want_enabled is None and not want_refresh:
        return web.json_response(
            {"code": -1, "msg": "expected 'width'/'height'/'fps', 'enabled', or 'refresh'"},
            status=400,
        )

    w = body.get("width", cfg["width"])
    h = body.get("height", cfg["height"])
    fps = body.get("fps", cfg["fps"])
    try:
        w, h, fps, pclk_mhz, _max_fps = _validate_custom_edid_params(w, h, fps)
    except ValueError as exc:
        return web.json_response({"code": -1, "msg": str(exc)}, status=400)

    cfg["width"] = w
    cfg["height"] = h
    cfg["fps"] = fps

    currently_active = bool(cfg["enabled"] and _read_edid_flag() == CUSTOM_EDID_FILENAME)
    target_enabled = want_enabled if want_enabled is not None else currently_active

    if target_enabled and (want_enabled is True or want_refresh or not currently_active):
        cur_flag = _read_edid_flag()
        if cur_flag and cur_flag != CUSTOM_EDID_FILENAME:
            cfg["previousEdid"] = cur_flag
        cfg["revision"] = (cfg["revision"] % 0xFFFFFF) + 1
        cfg["enabled"] = True

        edid_bytes, pclk_mhz = _build_custom_edid_bytes(w, h, fps, cfg["revision"])
        out_path = os.path.join(EDID_DIR, CUSTOM_EDID_FILENAME)
        try:
            os.makedirs(EDID_DIR, exist_ok=True)
            tmp_edid = f"{out_path}.tmp"
            with open(tmp_edid, "wb") as f:
                f.write(edid_bytes)
            os.replace(tmp_edid, out_path)
            _save_custom_edid_config(cfg)
        except Exception as exc:
            log.error("Failed writing custom EDID file: %s", exc)
            return web.json_response({"code": -1, "msg": f"failed saving custom EDID: {exc}"}, status=500)

        wake_before = await _edid_wake_status()
        need_splitter_cycle = bool(wake_before["edidPassthroughActive"])
        if need_splitter_cycle or wake_before["edidPassthrough"] is True:
            wake_cfg = _load_edid_wake_config()
            wake_cfg["edidPassthrough"] = False
            try:
                _save_edid_wake_config(wake_cfg)
            except Exception:
                pass

        try:
            async with _edid_hw_lock:
                await asyncio.to_thread(_flash_edid_sync, edid_bytes, CUSTOM_EDID_FILENAME)
            if need_splitter_cycle:
                await _apply_edid_passthrough_hw(False)
        except Exception as exc:
            log.error("Failed flashing custom EDID %dx%d@%dHz: %s", w, h, fps, exc)
            return web.json_response({"code": -1, "msg": f"failed flashing custom EDID: {exc}"}, status=500)

        log.info("Custom EDID applied: %dx%d@%dHz (%.2f MHz, rev=%d)", w, h, fps, pclk_mhz, cfg["revision"])

    elif want_enabled is False:
        cfg["enabled"] = False
        try:
            _save_custom_edid_config(cfg)
        except Exception as exc:
            return web.json_response({"code": -1, "msg": f"failed saving custom EDID config: {exc}"}, status=500)

        prev_key = cfg["previousEdid"] or "E54-1080P60FPS"
        prev_path = _resolve_edid_file(prev_key) or _resolve_edid_file("E54-1080P60FPS")
        if prev_path:
            restore_key = prev_key if _resolve_edid_file(prev_key) else "E54-1080P60FPS"
            try:
                with open(prev_path, "rb") as f:
                    prev_bytes = f.read()
                async with _edid_hw_lock:
                    await asyncio.to_thread(_flash_edid_sync, prev_bytes, restore_key)
                log.info("Custom EDID disabled; restored previous EDID %s", restore_key)
            except Exception as exc:
                log.error("Failed restoring previous EDID %s: %s", restore_key, exc)
                return web.json_response({"code": -1, "msg": f"failed restoring previous EDID: {exc}"}, status=500)
    else:
        try:
            _save_custom_edid_config(cfg)
        except Exception as exc:
            return web.json_response({"code": -1, "msg": f"failed saving custom EDID config: {exc}"}, status=500)
        log.info("Custom EDID saved (inactive): %dx%d@%dHz (%.2f MHz)", w, h, fps, pclk_mhz)

    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": await _custom_edid_status(),
    })


async def handle_vnc_get(_request: web.Request) -> web.Response:
    return web.json_response({
        "code": 0,
        "msg": "success",
        "data": await _vnc_status(),
    })


async def handle_vnc_post(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"code": -1, "msg": "invalid json"}, status=400)

    if not isinstance(body, dict):
        return web.json_response({"code": -1, "msg": "expected JSON object"}, status=400)

    did_something = False

    # Update persistent VNC paste hotkey settings (takes effect live on active VNC sessions)
    if "pasteHotkeyEnabled" in body or "pasteHotkey" in body:
        vnc_cfg = _load_vnc_config()
        if "pasteHotkeyEnabled" in body:
            if not isinstance(body["pasteHotkeyEnabled"], bool):
                return web.json_response({"code": -1, "msg": "expected boolean 'pasteHotkeyEnabled'"}, status=400)
            vnc_cfg["pasteHotkeyEnabled"] = body["pasteHotkeyEnabled"]
        if "pasteHotkey" in body:
            hk = _normalize_hotkey(body["pasteHotkey"])
            if hk is None:
                return web.json_response(
                    {"code": -1, "msg": "invalid 'pasteHotkey' (need at least one modifier + supported key)"},
                    status=400,
                )
            vnc_cfg["pasteHotkey"] = hk
        try:
            _save_vnc_config(vnc_cfg)
        except Exception as exc:
            log.error("Failed saving %s: %s", VNC_CONFIG_PATH, exc)
            return web.json_response({"code": -1, "msg": f"failed saving vnc config: {exc}"}, status=500)
        log.info(
            "VNC paste hotkey updated: enabled=%s hotkey=%s",
            vnc_cfg["pasteHotkeyEnabled"],
            vnc_cfg["pasteHotkey"],
        )
        did_something = True

    if "enabled" in body:
        if not isinstance(body["enabled"], bool):
            return web.json_response({"code": -1, "msg": "expected boolean 'enabled'"}, status=400)
        want_enabled = body["enabled"]
        action = "enable" if want_enabled else "disable"
        rc, _, err = await _run_systemctl(action, "--now", VNC_SERVICE)
        if rc != 0:
            log.error("systemctl %s --now %s failed (rc=%d): %s", action, VNC_SERVICE, rc, err)
            return web.json_response({"code": -1, "msg": err or f"systemctl {action} failed"}, status=500)
        did_something = True

    if not did_something:
        return web.json_response(
            {"code": -1, "msg": "expected 'enabled', 'pasteHotkeyEnabled', or 'pasteHotkey'"},
            status=400,
        )

    status = await _vnc_status()
    if "enabled" in body:
        log.info("VNC set enabled=%s -> active=%s bootEnabled=%s", body["enabled"], status["active"], status["bootEnabled"])
    return web.json_response({"code": 0, "msg": "success", "data": status})


def build_ssl_context() -> ssl.SSLContext | None:
    if not cfg_cache.is_https_enabled():
        return None
    crt, key = cfg_cache.resolve_cert_paths()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(crt, key)
    return ctx


async def main_async() -> None:
    app = web.Application(middlewares=[cors_and_auth_middleware])
    app["http_client"] = aiohttp.ClientSession()
    app.router.add_get("/api/health", handle_health)
    app.router.add_get("/api/vnc", handle_vnc_get)
    app.router.add_post("/api/vnc", handle_vnc_post)
    app.router.add_get("/api/edid-wake", handle_edid_wake_get)
    app.router.add_post("/api/edid-wake", handle_edid_wake_post)
    app.router.add_get("/api/edid-passthrough", handle_edid_passthrough_get)
    app.router.add_post("/api/edid-passthrough", handle_edid_passthrough_post)
    app.router.add_get("/api/custom-edid", handle_custom_edid_get)
    app.router.add_post("/api/custom-edid", handle_custom_edid_post)
    app.router.add_post("/api/paste", handle_paste_post)
    app.router.add_get("/api/touch", handle_touch_get)
    app.router.add_get("/ws/touch", handle_touch_ws)

    ssl_ctx = build_ssl_context()
    proto = "https" if ssl_ctx else "http"

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, LISTEN_HOST, LISTEN_PORT, ssl_context=ssl_ctx)
    await site.start()
    log.info("Listening on %s://%s:%d (VNC unit: %s)", proto, LISTEN_HOST, LISTEN_PORT, VNC_SERVICE)

    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except NotImplementedError:
            pass
    await stop_ev.wait()
    touch_sink.close()
    await app["http_client"].close()
    await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main_async())
