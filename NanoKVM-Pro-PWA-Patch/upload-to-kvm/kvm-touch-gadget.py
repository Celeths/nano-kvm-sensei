#!/usr/local/bin/python3
"""
USB HID 10-Point Multi-Touch Digitizer Gadget Helper (Linux FunctionFS).

Exposes a Microsoft/USB-HID-1.11-compliant 10-contact Parallel Mode Touch Screen
(Usage Page 0x0D Digitizers, Usage 0x04 Touch Screen) over a single Interrupt IN
endpoint (64-byte reports) via Linux FunctionFS (`functions/ffs.touch`).

Why FunctionFS instead of plain f_hid:
  - Windows 10/11 strictly issues USB GET_REPORT on Feature Report ID 2
    (`Contact Count Maximum`, Usage 0x55) during enumeration; stock Linux 4.19
    f_hid returns an all-zero buffer, causing Windows to reject or downgrade
    multi-touch to single-touch.
  - FunctionFS lets this lightweight helper answer GET_DESCRIPTOR (HID / Report),
    GET_REPORT (Feature: Contact Count Maximum = 10), SET_IDLE, GET_IDLE,
    SET_PROTOCOL, and GET_PROTOCOL directly on ep0, giving native driverless
    10-point multi-touch on Windows 10/11, Linux (hid-multitouch), Android,
    ChromeOS, and SteamOS.

IPC:
  - Listens on a local Unix SOCK_DGRAM socket (default /run/kvm-touch.sock) for
    64-byte HID Input Report ID 1 frames sent by kvm-extras.py.
  - Also writes /run/kvm-touch.state ("1" when USB host is enabled, "0" when
    suspended/disabled) and touches --ready-file once ep0 descriptors are loaded
    so usbdev.sh can bind UDC immediately without arbitrary sleeps.
  - Sleeps at 0% CPU when idle.
"""

from __future__ import annotations

import argparse
import collections
import errno
import logging
import os
import select
import signal
import socket
import struct
import sys
import threading
import time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [kvm-touch-gadget] %(levelname)s: %(message)s",
)
log = logging.getLogger("kvm-touch-gadget")

MAX_CONTACTS = 10
INPUT_REPORT_ID = 1
FEATURE_MAX_CONTACTS_ID = 2
INPUT_REPORT_LEN = 64  # 1 (ID) + 10*6 (contacts) + 2 (scan time) + 1 (count)

# FunctionFS constants (linux/usb/functionfs.h)
FUNCTIONFS_DESCRIPTORS_MAGIC_V2 = 3
FUNCTIONFS_STRINGS_MAGIC = 2
FUNCTIONFS_HAS_FS_DESC = 1
FUNCTIONFS_HAS_HS_DESC = 2
FUNCTIONFS_ALL_CTRL_RECIP = 64

FUNCTIONFS_BIND = 0
FUNCTIONFS_UNBIND = 1
FUNCTIONFS_ENABLE = 2
FUNCTIONFS_DISABLE = 3
FUNCTIONFS_SETUP = 4
FUNCTIONFS_SUSPEND = 5
FUNCTIONFS_RESUME = 6

# USB CH9 & HID constants
USB_DIR_IN = 0x80
USB_TYPE_MASK = 0x60
USB_TYPE_STANDARD = 0x00
USB_TYPE_CLASS = 0x20
USB_RECIP_MASK = 0x1F
USB_RECIP_INTERFACE = 0x01

USB_REQ_GET_DESCRIPTOR = 0x06
USB_DT_INTERFACE = 0x04
USB_DT_ENDPOINT = 0x05
USB_CLASS_HID = 0x03

HID_DT_HID = 0x21
HID_DT_REPORT = 0x22

HID_REQ_GET_REPORT = 0x01
HID_REQ_GET_IDLE = 0x02
HID_REQ_GET_PROTOCOL = 0x03
HID_REQ_SET_REPORT = 0x09
HID_REQ_SET_IDLE = 0x0A
HID_REQ_SET_PROTOCOL = 0x0B

HID_REPORT_TYPE_INPUT = 1
HID_REPORT_TYPE_OUTPUT = 2
HID_REPORT_TYPE_FEATURE = 3


def build_multitouch_report_descriptor(max_contacts: int = MAX_CONTACTS) -> bytes:
    """
    Build a 10-contact Parallel Mode USB HID Multi-Touch Touchscreen descriptor.

    Input Report ID 1 (64 bytes exact):
      - Byte 0:      Report ID (1)
      - Bytes 1..60: 10 x 6-byte Finger logical collections:
                       byte 0: bit0=TipSwitch, bit1=InRange, bit2=Confidence, bits3..7=pad
                       byte 1: Contact Identifier (0..127)
                       bytes 2..3: X (uint16 LE, 0..32767, physical 0..3450 x 0.01 cm)
                       bytes 4..5: Y (uint16 LE, 0..32767, physical 0..1940 x 0.01 cm)
      - Bytes 61..62: Scan Time (uint16 LE, 0..65535 in 100 us ticks)
      - Byte 63:      Contact Count (uint8, 0..10)

    Feature Report ID 2 (2 bytes):
      - Byte 0: Report ID (2)
      - Byte 1: Contact Count Maximum (10)
    """
    if not (1 <= max_contacts <= 10):
        raise ValueError("max_contacts must be in 1..10 to fit in 64-byte USB packet")

    out = bytearray([
        0x05, 0x0D,        # Usage Page (Digitizers)
        0x09, 0x04,        # Usage (Touch Screen)
        0xA1, 0x01,        # Collection (Application)
        0x85, INPUT_REPORT_ID,  # Report ID (1)
    ])

    finger_slot = bytes([
        0x05, 0x0D,        #   Usage Page (Digitizers)
        0x09, 0x22,        #   Usage (Finger)
        0xA1, 0x02,        #   Collection (Logical)
        0x09, 0x42,        #     Usage (Tip Switch)
        0x15, 0x00,        #     Logical Minimum (0)
        0x25, 0x01,        #     Logical Maximum (1)
        0x35, 0x00,        #     Physical Minimum (0)
        0x45, 0x01,        #     Physical Maximum (1)
        0x55, 0x00,        #     Unit Exponent (0)
        0x65, 0x00,        #     Unit (None)
        0x75, 0x01,        #     Report Size (1)
        0x95, 0x01,        #     Report Count (1)
        0x81, 0x02,        #     Input (Data, Var, Abs)  -- Tip Switch
        0x09, 0x32,        #     Usage (In Range)
        0x81, 0x02,        #     Input (Data, Var, Abs)  -- In Range
        0x09, 0x47,        #     Usage (Confidence)
        0x81, 0x02,        #     Input (Data, Var, Abs)  -- Confidence
        0x95, 0x05,        #     Report Count (5)
        0x81, 0x03,        #     Input (Cnst, Var, Abs)  -- 5-bit padding
        0x75, 0x08,        #     Report Size (8)
        0x95, 0x01,        #     Report Count (1)
        0x25, 0x7F,        #     Logical Maximum (127)
        0x45, 0x7F,        #     Physical Maximum (127)
        0x09, 0x51,        #     Usage (Contact Identifier)
        0x81, 0x02,        #     Input (Data, Var, Abs)  -- Contact ID
        0x05, 0x01,        #     Usage Page (Generic Desktop)
        0x26, 0xFF, 0x7F,  #     Logical Maximum (32767)
        0x55, 0x0E,        #     Unit Exponent (-2)      -- 0.01 cm = 0.1 mm
        0x65, 0x11,        #     Unit (SI Linear: cm)
        0x75, 0x10,        #     Report Size (16)
        0x95, 0x01,        #     Report Count (1)
        0x46, 0x7A, 0x0D,  #     Physical Maximum (3450 = 34.5 cm)
        0x09, 0x30,        #     Usage (X)
        0x81, 0x02,        #     Input (Data, Var, Abs)  -- X
        0x46, 0x94, 0x07,  #     Physical Maximum (1940 = 19.4 cm)
        0x09, 0x31,        #     Usage (Y)
        0x81, 0x02,        #     Input (Data, Var, Abs)  -- Y
        0xC0,              #   End Collection (Logical)
    ])

    for _ in range(max_contacts):
        out.extend(finger_slot)

    out.extend([
        0x05, 0x0D,                    # Usage Page (Digitizers)
        0x55, 0x0C,                    # Unit Exponent (-4)        -- 100 us
        0x66, 0x01, 0x10,              # Unit (SI Time: Seconds)
        0x15, 0x00,                    # Logical Minimum (0)
        0x27, 0xFF, 0xFF, 0x00, 0x00,  # Logical Maximum (65535)
        0x35, 0x00,                    # Physical Minimum (0)
        0x47, 0xFF, 0xFF, 0x00, 0x00,  # Physical Maximum (65535)
        0x75, 0x10,                    # Report Size (16)
        0x95, 0x01,                    # Report Count (1)
        0x09, 0x56,                    # Usage (Scan Time)
        0x81, 0x02,                    # Input (Data, Var, Abs)    -- Scan Time
        0x55, 0x00,                    # Unit Exponent (0)
        0x65, 0x00,                    # Unit (None)
        0x25, max_contacts,            # Logical Maximum (10)
        0x45, max_contacts,            # Physical Maximum (10)
        0x75, 0x08,                    # Report Size (8)
        0x95, 0x01,                    # Report Count (1)
        0x09, 0x54,                    # Usage (Contact Count)
        0x81, 0x02,                    # Input (Data, Var, Abs)    -- Contact Count
        0x85, FEATURE_MAX_CONTACTS_ID, # Report ID (2)
        0x09, 0x55,                    # Usage (Contact Count Maximum)
        0xB1, 0x02,                    # Feature (Data, Var, Abs)  -- Max Contacts
        0xC0,                          # End Collection (Application)
    ])
    return bytes(out)


HID_REPORT_DESC = build_multitouch_report_descriptor(MAX_CONTACTS)

# 9-byte struct hid_descriptor (bcdHID=1.11, 1 Report descriptor of len(HID_REPORT_DESC))
HID_CLASS_DESC = struct.pack(
    "<BBHBBBH",
    9,                      # bLength
    HID_DT_HID,             # bDescriptorType (0x21)
    0x0111,                 # bcdHID (1.11)
    0,                      # bCountryCode
    1,                      # bNumDescriptors
    HID_DT_REPORT,          # bReportDescriptorType (0x22)
    len(HID_REPORT_DESC),   # wDescriptorLength
)

INTERFACE_DESC = struct.pack(
    "<BBBBBBBBB",
    9,                      # bLength
    USB_DT_INTERFACE,       # bDescriptorType (0x04)
    0,                      # bInterfaceNumber (remapped by FunctionFS)
    0,                      # bAlternateSetting
    1,                      # bNumEndpoints (1 Interrupt IN)
    USB_CLASS_HID,          # bInterfaceClass (0x03)
    0,                      # bInterfaceSubClass (None)
    0,                      # bInterfaceProtocol (None)
    1,                      # iInterface (string index 1)
)

FS_EP_IN_DESC = struct.pack(
    "<BBBBHB",
    7,                      # bLength
    USB_DT_ENDPOINT,        # bDescriptorType (0x05)
    USB_DIR_IN | 1,         # bEndpointAddress (EP1 IN)
    0x03,                   # bmAttributes (Interrupt)
    INPUT_REPORT_LEN,       # wMaxPacketSize (64)
    2,                      # bInterval (2 ms = 500 Hz)
)

HS_EP_IN_DESC = struct.pack(
    "<BBBBHB",
    7,                      # bLength
    USB_DT_ENDPOINT,        # bDescriptorType (0x05)
    USB_DIR_IN | 1,         # bEndpointAddress (EP1 IN)
    0x03,                   # bmAttributes (Interrupt)
    INPUT_REPORT_LEN,       # wMaxPacketSize (64)
    5,                      # bInterval (2^(5-1)*125us = 2 ms = 500 Hz)
)


def build_ffs_descriptors() -> bytes:
    """Build FunctionFS v2 descriptors blob (FS + HS, ALL_CTRL_RECIP)."""
    fs_block = INTERFACE_DESC + HID_CLASS_DESC + FS_EP_IN_DESC
    hs_block = INTERFACE_DESC + HID_CLASS_DESC + HS_EP_IN_DESC
    flags = FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC | FUNCTIONFS_ALL_CTRL_RECIP
    total_len = 20 + len(fs_block) + len(hs_block)
    header = struct.pack(
        "<IIIII",
        FUNCTIONFS_DESCRIPTORS_MAGIC_V2,
        total_len,
        flags,
        3,  # fs_count
        3,  # hs_count
    )
    return header + fs_block + hs_block


def build_ffs_strings(interface_name: str = "NanoKVM Multi-Touch") -> bytes:
    """Build FunctionFS strings blob (en-US, 1 interface string)."""
    raw_str = interface_name.encode("utf-8") + b"\x00"
    lang_block = struct.pack("<H", 0x0409) + raw_str
    total_len = 16 + len(lang_block)
    header = struct.pack(
        "<IIII",
        FUNCTIONFS_STRINGS_MAGIC,
        total_len,
        1,  # str_count
        1,  # lang_count
    )
    return header + lang_block


def _report_tip_signature(report: bytes) -> tuple[int, int]:
    """Return (contact_count, tip_bitmask) to distinguish touch transitions from moves."""
    if len(report) != INPUT_REPORT_LEN:
        return (0, 0)
    count = report[63]
    mask = 0
    for i in range(min(count, MAX_CONTACTS)):
        flags = report[1 + i * 6]
        cid = report[2 + i * 6]
        if flags & 0x01:
            mask |= 1 << (cid & 0x1F)
    return (count, mask)


class TouchGadgetDaemon:
    """Manages FunctionFS ep0 control requests, ep1 IN writes, and Unix DGRAM IPC."""

    def __init__(self, ffs_dir: str, sock_path: str, ready_file: str, state_file: str) -> None:
        self._ffs_dir = ffs_dir
        self._sock_path = sock_path
        self._ready_file = ready_file
        self._state_file = state_file

        self._ep0_fd: int = -1
        self._ep1_fd: int = -1
        self._sock: socket.socket | None = None

        self._stop = threading.Event()
        self._usb_active = threading.Event()

        self._idle_rate: int = 0
        self._protocol: int = 1  # Report protocol

        self._last_report = bytes([INPUT_REPORT_ID]) + bytes(INPUT_REPORT_LEN - 1)
        self._last_sig: tuple[int, int] = (0, 0)

        self._queue_cond = threading.Condition()
        self._queue: collections.deque[tuple[bytes, bool]] = collections.deque()

    def _write_state(self, active: bool) -> None:
        if not self._state_file:
            return
        try:
            tmp = f"{self._state_file}.tmp"
            with open(tmp, "w", encoding="ascii") as f:
                f.write("1\n" if active else "0\n")
            os.replace(tmp, self._state_file)
        except OSError:
            pass

    def _enqueue_report(self, report: bytes) -> None:
        if len(report) != INPUT_REPORT_LEN or report[0] != INPUT_REPORT_ID:
            return
        self._last_report = report
        if not self._usb_active.is_set():
            return

        sig = _report_tip_signature(report)
        is_transition = sig != self._last_sig
        self._last_sig = sig

        with self._queue_cond:
            if not is_transition and self._queue and not self._queue[-1][1]:
                # Coalesce pure movement frames so latency never builds up
                self._queue[-1] = (report, False)
            else:
                if len(self._queue) >= 32:
                    self._queue.popleft()
                self._queue.append((report, is_transition))
            self._queue_cond.notify()

    def _sock_loop(self) -> None:
        assert self._sock is not None
        self._sock.setblocking(False)
        sock_fd = self._sock.fileno()
        while not self._stop.is_set():
            try:
                rlist, _, _ = select.select([sock_fd], [], [], 0.25)
            except (InterruptedError, OSError, ValueError):
                continue
            if not rlist:
                continue
            while not self._stop.is_set():
                try:
                    data = self._sock.recv(256)
                except BlockingIOError:
                    break
                except OSError:
                    break
                if len(data) == INPUT_REPORT_LEN:
                    self._enqueue_report(data)

    def _ep1_loop(self) -> None:
        while not self._stop.is_set():
            with self._queue_cond:
                while not self._queue and not self._stop.is_set():
                    self._queue_cond.wait(timeout=0.25)
                if self._stop.is_set():
                    break
                report, _ = self._queue.popleft()

            if not self._usb_active.is_set() or self._ep1_fd < 0:
                continue
            try:
                os.write(self._ep1_fd, report)
            except OSError as exc:
                if exc.errno in (errno.EINTR, errno.EAGAIN):
                    continue
                if exc.errno in (errno.ESHUTDOWN, errno.ENODEV, errno.EPIPE, errno.EBADF):
                    with self._queue_cond:
                        self._queue.clear()
                    time.sleep(0.05)
                else:
                    log.debug("ep1 write error: %s", exc)

    def _stall_ep0(self, is_in: bool) -> None:
        # In Linux FunctionFS, performing the opposite I/O direction stalls ep0.
        try:
            if is_in:
                os.read(self._ep0_fd, 0)
            else:
                os.write(self._ep0_fd, b"")
        except OSError:
            pass

    def _handle_setup(self, bm_req_type: int, b_req: int, w_value: int, w_index: int, w_length: int) -> None:
        is_in = bool(bm_req_type & USB_DIR_IN)
        req_type = bm_req_type & USB_TYPE_MASK
        recip = bm_req_type & USB_RECIP_MASK

        # Standard GET_DESCRIPTOR for HID / Report Descriptor (interface recipient)
        if req_type == USB_TYPE_STANDARD and recip == USB_RECIP_INTERFACE and b_req == USB_REQ_GET_DESCRIPTOR and is_in:
            desc_type = (w_value >> 8) & 0xFF
            if desc_type == HID_DT_REPORT:
                payload = HID_REPORT_DESC[:w_length]
                try:
                    os.write(self._ep0_fd, payload)
                except OSError as exc:
                    log.warning("ep0 GET_DESCRIPTOR(REPORT) write failed: %s", exc)
                return
            if desc_type == HID_DT_HID:
                payload = HID_CLASS_DESC[:w_length]
                try:
                    os.write(self._ep0_fd, payload)
                except OSError as exc:
                    log.warning("ep0 GET_DESCRIPTOR(HID) write failed: %s", exc)
                return

        # HID Class Requests
        if req_type == USB_TYPE_CLASS and recip == USB_RECIP_INTERFACE:
            if b_req == HID_REQ_GET_REPORT and is_in:
                rep_type = (w_value >> 8) & 0xFF
                rep_id = w_value & 0xFF
                if rep_type == HID_REPORT_TYPE_FEATURE and rep_id == FEATURE_MAX_CONTACTS_ID:
                    payload = bytes([FEATURE_MAX_CONTACTS_ID, MAX_CONTACTS])[:w_length]
                    log.info("GET_REPORT Feature ContactCountMax -> %d", MAX_CONTACTS)
                    try:
                        os.write(self._ep0_fd, payload)
                    except OSError as exc:
                        log.warning("ep0 GET_REPORT(Feature 2) write failed: %s", exc)
                    return
                if rep_type == HID_REPORT_TYPE_INPUT and rep_id in (0, INPUT_REPORT_ID):
                    payload = self._last_report[:w_length]
                    try:
                        os.write(self._ep0_fd, payload)
                    except OSError:
                        pass
                    return
                self._stall_ep0(is_in)
                return

            if b_req == HID_REQ_SET_REPORT and not is_in:
                try:
                    if w_length > 0:
                        os.read(self._ep0_fd, w_length)
                    else:
                        os.read(self._ep0_fd, 0)
                except OSError:
                    pass
                return

            if b_req == HID_REQ_SET_IDLE and not is_in:
                self._idle_rate = (w_value >> 8) & 0xFF
                try:
                    os.read(self._ep0_fd, 0)
                except OSError:
                    pass
                return

            if b_req == HID_REQ_GET_IDLE and is_in:
                try:
                    os.write(self._ep0_fd, bytes([self._idle_rate])[:w_length])
                except OSError:
                    pass
                return

            if b_req == HID_REQ_SET_PROTOCOL and not is_in:
                self._protocol = w_value & 0xFF
                try:
                    os.read(self._ep0_fd, 0)
                except OSError:
                    pass
                return

            if b_req == HID_REQ_GET_PROTOCOL and is_in:
                try:
                    os.write(self._ep0_fd, bytes([self._protocol])[:w_length])
                except OSError:
                    pass
                return

        log.debug(
            "Unhandled SETUP: bmRequestType=0x%02x bRequest=0x%02x wValue=0x%04x wIndex=0x%04x wLength=%d",
            bm_req_type, b_req, w_value, w_index, w_length,
        )
        self._stall_ep0(is_in)

    def _cleanup(self) -> None:
        self._stop.set()
        self._usb_active.clear()
        with self._queue_cond:
            self._queue.clear()
            self._queue_cond.notify_all()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        for fd_attr in ("_ep1_fd", "_ep0_fd"):
            fd = getattr(self, fd_attr)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, fd_attr, -1)
        for path in (self._sock_path, self._ready_file, self._state_file):
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop.set()
        with self._queue_cond:
            self._queue_cond.notify_all()

    def run(self) -> int:
        ep0_path = os.path.join(self._ffs_dir, "ep0")
        ep1_path = os.path.join(self._ffs_dir, "ep1")

        try:
            self._ep0_fd = os.open(ep0_path, os.O_RDWR)
            os.write(self._ep0_fd, build_ffs_descriptors())
            os.write(self._ep0_fd, build_ffs_strings())
            log.info(
                "FunctionFS descriptors loaded (%d-byte HID Report Descriptor, %d contacts)",
                len(HID_REPORT_DESC),
                MAX_CONTACTS,
            )

            self._ep1_fd = os.open(ep1_path, os.O_WRONLY)

            if os.path.exists(self._sock_path):
                os.unlink(self._sock_path)
            sock_dir = os.path.dirname(self._sock_path)
            if sock_dir:
                os.makedirs(sock_dir, exist_ok=True)
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self._sock.bind(self._sock_path)
            os.chmod(self._sock_path, 0o600)

            self._write_state(False)

            if self._ready_file:
                ready_dir = os.path.dirname(self._ready_file)
                if ready_dir:
                    os.makedirs(ready_dir, exist_ok=True)
                with open(self._ready_file, "w", encoding="ascii") as f:
                    f.write("ready\n")

            t_sock = threading.Thread(target=self._sock_loop, name="touch-sock", daemon=True)
            t_ep1 = threading.Thread(target=self._ep1_loop, name="touch-ep1", daemon=True)
            t_sock.start()
            t_ep1.start()

            while not self._stop.is_set():
                try:
                    rlist, _, _ = select.select([self._ep0_fd], [], [], 0.25)
                except (InterruptedError, OSError):
                    continue
                if not rlist:
                    continue
                try:
                    raw = os.read(self._ep0_fd, 12 * 8)
                except OSError as exc:
                    if exc.errno in (errno.EINTR, errno.EAGAIN):
                        continue
                    log.info("ep0 read ended: %s", exc)
                    break
                if not raw:
                    break
                for off in range(0, len(raw) - (len(raw) % 12), 12):
                    bm_req_type, b_req, w_value, w_index, w_length, ev_type = struct.unpack_from(
                        "<BBHHHB3x", raw, off
                    )
                    if ev_type == FUNCTIONFS_BIND:
                        log.info("USB gadget bound")
                    elif ev_type == FUNCTIONFS_UNBIND:
                        log.info("USB gadget unbound")
                        self._usb_active.clear()
                        self._write_state(False)
                    elif ev_type == FUNCTIONFS_ENABLE:
                        log.info("USB host enabled multi-touch interface")
                        self._usb_active.set()
                        self._write_state(True)
                    elif ev_type == FUNCTIONFS_DISABLE:
                        log.info("USB host disabled multi-touch interface")
                        self._usb_active.clear()
                        self._write_state(False)
                        with self._queue_cond:
                            self._queue.clear()
                    elif ev_type == FUNCTIONFS_SUSPEND:
                        self._usb_active.clear()
                        self._write_state(False)
                    elif ev_type == FUNCTIONFS_RESUME:
                        self._usb_active.set()
                        self._write_state(True)
                    elif ev_type == FUNCTIONFS_SETUP:
                        self._handle_setup(bm_req_type, b_req, w_value, w_index, w_length)
            return 0
        except Exception as exc:
            log.error("FunctionFS multi-touch gadget failed: %s", exc)
            return 1
        finally:
            self._cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description="NanoKVM Pro FunctionFS Multi-Touch HID Gadget Helper")
    parser.add_argument("--ffs", default="/dev/usb-ffs/touch", help="FunctionFS mount directory")
    parser.add_argument("--sock", default="/run/kvm-touch.sock", help="Unix DGRAM socket path")
    parser.add_argument("--ready-file", default="/run/kvm-touch.ready", help="Ready sentinel file path")
    parser.add_argument("--state-file", default="/run/kvm-touch.state", help="USB active state file path")
    parser.add_argument("--dump-report-desc", action="store_true", help="Write raw HID report descriptor to stdout and exit")
    args = parser.parse_args()

    if args.dump_report_desc:
        sys.stdout.buffer.write(HID_REPORT_DESC)
        return 0

    daemon = TouchGadgetDaemon(args.ffs, args.sock, args.ready_file, args.state_file)

    def _on_sig(_signum, _frame):
        daemon.stop()

    signal.signal(signal.SIGTERM, _on_sig)
    signal.signal(signal.SIGINT, _on_sig)
    return daemon.run()


if __name__ == "__main__":
    sys.exit(main())
