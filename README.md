# NanoKVM Sensei

An update-safe enhancement suite for the **Sipeed NanoKVM Pro** that unlocks hardware features, lowers streaming latency, overhauls display & EDID control, adds native 10-point USB multi-touch and on-demand VNC, and turns the WebUI into a polished iOS/iPadOS Home Screen PWA — all configured from a single `config.yaml` and fully reversible with one command.

---

## Highlights & Features

### Display, Video & EDID Suite
- **Auto-Unlocked H.265 Modes:** Automatically enables and ungreys **H.265 WebRTC** and **H.265 Direct** in both **Screen → Video Mode** and **Settings → Screen → Video Mode** on every load — no DevTools workaround needed.
- **Live EDID Passthrough Toggle (`Screen → EDID` top sticky bar):** Switch live between your HDMI OUT monitor's pure EDID and the KVM's EDID without leaving your session. Turning **EDID Passthrough** off overrides **Refresh EDID on Wake = OFF** so the KVM's EDID stays active on wake.
- **On-the-Fly Custom EDID Generator (`Screen → EDID` bottom sticky bar):** Click the `Custom W×H @ Hz` row to type any resolution and refresh rate (`1–4095`, `1–240 Hz`) with live CVT-RB pixel-clock validation against the NanoKVM Pro's `340 MHz` capture ceiling (allowing modes up to `4K @ 39 Hz`, `1440p @ 90/120 Hz`, `1080p @ 120 Hz`, or arbitrary custom dimensions). Toggle it on to generate and flash a clean 256-byte 8-bit EDID live, hit **↻ Refresh** to apply new numbers while staying toggled on (auto-incrementing the EDID serial so Windows/macOS recognize changes immediately), and toggle off to restore your previous EDID.
- **Refresh EDID on Wake (`Settings → Screen`):** Wired via an update-safe systemd drop-in (`kvm-sleep-shim.py`) for `kvm-sleep.service`. Turn it **off** when running **HDMI Passthrough + Low Power Mode** to wake HDMI capture without power-cycling the LT86102UXC splitter, keeping your passthrough monitor's EDID uninterrupted when connecting and disconnecting.
- **16 Curated Built-In EDID Profiles (`config.yaml` toggleable):** Keeps the 6 stock profiles and adds 10 KVM-tailored 256-byte profiles (`16:9`, `16:10`, `4:3`, `2:1`, `21:9` — strictly 8-bit color, 2ch 48 kHz LPCM audio only, CVT-RB timings ≤ 308 MHz). Enable or hide any profile in `config.yaml`.
- **Clean Uploaded EDID Manager (`Settings → Screen`):** Moves custom `.bin` EDID upload and delete controls out of the toolbar popover into a dedicated list directly under the **EDID** selector.
- **Stretch to Window & 9-Point Video Alignment:** Adds **Stretch to window** to **Screen → Scale** (with accurate absolute mouse/touch coordinate mapping) and a **9-point Video Alignment** selector in **Settings → Screen**.

### Low-Latency Streaming & Audio
- **H.265 WebRTC & Audio Buffer Tuning:** Sets `jitterBufferTarget = 0` and `playoutDelayHint = 0` on H.265 WebRTC video receivers (leaving H.264 untouched) and caps WebRTC audio receivers at `40 ms`.
- **ALSA Audio Latency Fix (`kvm-audio-fix.c`):** Auto-compiled on the NanoKVM Pro and attached via a systemd drop-in for `nanokvm.service`. Clamps ALSA capture from its stock 1.36 s ring buffer (`65280` frames) down to 160 ms (`7680` frames), boosts the capture thread to real-time `SCHED_RR`, and drains stale backlog above 60 ms for ~20 ms steady-state delay without XRUN cutouts.

### Input & Productivity
- **True 10-Point USB HID Multi-Touch (`Mouse → Mouse Mode → Multi-Touch`):** Exposes a native composite USB HID touchscreen (`Usage Page 0x0D / Usage 0x04`, 10 simultaneous contacts via Linux FunctionFS with automatic `f_hid` fallback) that works driverless on **Windows 10/11**, **Linux (`hid-multitouch`)**, **Android**, **ChromeOS**, and **SteamOS**. Physical trackpads/mice continue working normally in Absolute Mode while touches stream over a binary WebSocket (`/ws/touch`), automatically releasing all contacts on disconnect.
- **Direct Paste & Configurable Paste Speed (`Keyboard → Direct Paste`, `Keyboard → Paste Speed`, & `Settings → Device`):** Silently pastes local clipboard text straight into `#screen` via direct `/dev/hidg0` typing with a logarithmic **Paste Speed** slider (`1 ms` – `1000 ms`, default `10 ms`) governing both Direct Paste and NanoKVM's paste modal. Bound to your OS's native paste shortcut (`Cmd+V` / `Ctrl+V`) with smart host-copy pause and modifier deferral, or rebindable to any custom hotkey.
- **Live Screen Copying (`Mouse → Screen Copying`):** Persistent toggle (off by default) that unlocks native **Apple Live Text** directly on the live `#screen` video/MJPEG stream while keeping mouse, touch, and keyboard input flowing to the host.
- **Login Form Polish:** Custom login logo, autofill attributes, `Enter` from Username → Password, and `Tab` / `Shift+Tab` navigation.

### Remote Access & Networking
- **On-Demand VNC Server (`Settings → Device → VNC`):** Toggleable RFB 3.8 server on port `5900` running natively in NanoKVM mode (0% idle CPU when disabled or disconnected). Authenticates with your NanoKVM WebUI credentials via **VeNCrypt TLS** and **Apple DH** (Jump Desktop, macOS Screen Sharing, TigerVNC, Remmina, Screens), streams hardware **Open H.264** or **TightJPEG**, supports dynamic resize, and includes a customizable **VNC Paste Hotkey** (default `Ctrl+Alt/Option+P`).
- **Active-Standby Ethernet → Wi-Fi Failover (`config.yaml`):** Keeps `eth0` primary and parks `wlan0` (avoiding dual-interface routing bottlenecks), automatically failing over to `wlan0` on the same IP if Ethernet drops and failing back when Ethernet returns. Works with both `/boot/eth.nodhcp` static IPs and DHCP.

### iOS / iPadOS PWA & Toolbar UX
- **Dual PWA View Modes (`Settings → Screen → View Mode`):**
  - **`/` (Fullscreen):** Edge-to-edge `black-translucent` + `viewport-fit=cover` with iOS/iPadOS 26+ Liquid Glass top progressive blur suppression.
  - **`/mobile/` (Status Bar):** Clean `standalone` mode below the status bar with zero blur and zero bottom chin bar.
- **Custom App Icon & Branding:** Auto-hashed `1024×1024` `icon.png` busts Safari's WebClip cache, replaces the browser favicon, and swaps the login logo.
- **Floating Toolbar Enhancements:** Adds **Refresh** and **Manual Hide** (tucks to top edge with a tap/hover reveal zone), **4-finger tap** or **shake** to completely hide/show the toolbar, and auto-hides redundant Fullscreen buttons in `/mobile/` touch PWAs.
- **Screen Wake Lock:** Keeps iPhone/iPad awake while controlling the KVM (over trusted HTTPS).

### Update-Safe & Reversible
- **Single Config File:** Everything customizable (app name, Wi-Fi failover, enabled EDIDs) lives in `upload-to-kvm/config.yaml`.
- **Survives Firmware Updates:** `kvm-pwa.service` re-applies patches on every boot before `kvmcomm.service` and `nanokvm.service` start, without modifying stock `/kvmcomm` firmware scripts.
- **One-Command Revert:** Run `/root/kvm/patch-kvm-pwa.sh --uninstall` anytime to cleanly restore every `.orig` backup and remove all added services/drop-ins.

---

## Repository & Package Layout

```text
NanoKVM-Sensei/
├── README.md
├── generate-https-cert.sh          # Run on Mac/Linux to create a trusted local HTTPS cert
└── upload-to-kvm/                  # Edit config.yaml, upload to /root/kvm/, and run patch-kvm-pwa.sh
    ├── config.yaml                 # Single config file: branding, Wi-Fi failover, & enabled EDIDs
    ├── patch-kvm-pwa.sh            # Main installer, boot-time patcher, & --uninstall reverter
    ├── icon.png                    # Square 1024x1024 app icon (replace with your own if desired)
    ├── kvm-pwa.service             # Boot-time persistence systemd unit
    ├── kvm-audio-fix.c             # Low-latency ALSA capture shim (auto-compiled on KVM)
    ├── kvm-extras.py               # Authenticated HTTPS control & /ws/touch bridge (port 8443)
    ├── kvm-sleep-shim.py           # Update-safe kvm-sleep.service hook for Refresh EDID on Wake
    ├── kvm-touch-gadget.py         # FunctionFS 10-point USB HID multi-touch digitizer helper
    ├── nanokvm-vnc.py              # On-demand RFB 3.8 VNC server (port 5900)
    ├── kvm-net-failover.sh         # Active-standby Ethernet -> Wi-Fi failover daemon
    ├── kvm-net-failover.service    # Systemd unit for Wi-Fi failover (toggled in config.yaml)
    └── edids/                      # 10 extra built-in 256-byte KVM EDID profiles (.edid)
```

---

## Quick Start

### 1. Configure `upload-to-kvm/config.yaml` *(optional)*
Edit `upload-to-kvm/config.yaml` before uploading — it's the only file you need to touch:
- **`name` / `short_name` / `description`:** Customize the browser tab title and iOS Home Screen icon label.
- **`wifi_failover`:** Set to `true` to enable active-standby Ethernet → Wi-Fi failover (`false` by default).
- **`edids`:** Toggle any of the 16 built-in EDID profiles `true` / `false`.
- *(Optional)* Replace `upload-to-kvm/icon.png` with any full-bleed square `1024×1024` PNG (don't pre-round the corners).

### 2. Generate a Trusted Local HTTPS Certificate *(recommended; required for iOS PWA icons & Wake Lock)*
iOS's background Home Screen icon loader strictly rejects untrusted/self-signed certs. Generate a **100-year** local Root CA + **824-day** leaf cert (the maximum safely accepted by Apple iOS/iPadOS/macOS — Apple enforces a hard 825-day ceiling on TLS server leaf certs even for private CAs):

```bash
./generate-https-cert.sh <NANOKVM_IP> <HOSTNAME.local>
# Example:
./generate-https-cert.sh 192.168.1.50 nanokvm.local

# Non-Apple clients only (optional 100-year leaf cert):
# LEAF_DAYS=36500 ./generate-https-cert.sh 192.168.1.50 nanokvm.local
```

This creates:
- `upload-to-kvm/server.crt` & `upload-to-kvm/server.key` — uploaded to the NanoKVM Pro in Step 3.
- `ca-keep-private/NanoKVM-RootCA.crt` — install once on your iPhone/iPad/Mac.
- `ca-keep-private/NanoKVM-RootCA.key` — **keep private on your computer; never upload or commit.**

**Trust the Root CA on iPhone / iPad (both steps required):**
1. AirDrop or email `ca-keep-private/NanoKVM-RootCA.crt` to your iPhone/iPad → **Settings → Profile Downloaded → Install**.
2. Go to **Settings → General → About → Certificate Trust Settings** → toggle **NanoKVM Local CA** to **ON (green)**.

When renewing `server.crt` in ~2 years, just re-run `./generate-https-cert.sh` and upload the new `server.crt` — your 100-year Root CA is reused with zero device re-install needed.

### 3. Upload to `/root/kvm/` & Run
Replace `<NANOKVM_IP>` with your NanoKVM Pro's IP address:

```bash
ssh root@<NANOKVM_IP> 'mkdir -p /root/kvm'
scp -r upload-to-kvm/* root@<NANOKVM_IP>:/root/kvm/
ssh root@<NANOKVM_IP> 'chmod +x /root/kvm/patch-kvm-pwa.sh && /root/kvm/patch-kvm-pwa.sh'
```

Restart NanoKVM (or reboot) once after the first install so `NanoKVM-Server` loads the new HTTPS cert, low-latency audio shim, and USB multi-touch gadget:

```bash
ssh root@<NANOKVM_IP> 'systemctl restart nanokvm.service'
```

### 4. Add to Home Screen on iPad / iPhone *(optional)*
1. Open `https://<NANOKVM_IP>` (or `https://<HOSTNAME.local>`) in Safari and confirm there is **no "Not Secure"** warning.
   - Use `/` for **Fullscreen** mode, or `/mobile/` for **Status Bar** mode.
2. Tap **Share → Add to Home Screen** (with **Open as Web App** enabled).

---

## Quick Controls Cheat Sheet

| Action | Where / How |
| --- | --- |
| Switch live between monitor EDID & KVM EDID | **Screen → EDID** → **EDID Passthrough** (top sticky toggle) |
| Type a custom resolution & refresh rate | **Screen → EDID** → **Custom** (bottom sticky row & toggle) |
| Upload or delete custom `.bin` EDIDs | **Settings → Screen** → **Custom Uploaded EDIDs** (under EDID) |
| Keep passthrough EDID on wake (Low Power Mode) | **Settings → Screen → Refresh EDID on Wake** → **OFF** |
| Stretch video to fill screen | **Screen → Scale → Stretch to window** |
| Reposition letterboxed video | **Settings → Screen → Video Alignment** |
| Switch Fullscreen / Status Bar PWA mode | **Settings → Screen → View Mode** |
| Enable 10-point USB Multi-Touch | **Mouse → Mouse Mode → Multi-Touch** |
| Copy text live from video stream (Apple Live Text) | **Mouse → Screen Copying** |
| Adjust paste typing speed | **Keyboard → Paste Speed** (`1–1000 ms`) |
| Enable on-demand VNC server (port 5900) | **Settings → Device → VNC** |
| Hide / reveal floating toolbar completely | **4-finger tap** on video, or **shake** iPad/iPhone |
| Tuck toolbar to top edge | Tap **↑ Hide** on right end of toolbar (tap top edge to reveal) |
| Reload KVM UI | Tap **↻ Refresh** next to Settings |

---

## Uninstall / Revert to Stock

Revert every change cleanly back to stock (restores `.orig` web files, `usbdev.sh`, and HTTPS certs, removes all added systemd units/drop-ins, extra `.edid` profiles, and Sensei configs, while keeping user-uploaded custom `.bin` EDIDs untouched):

```bash
ssh root@<NANOKVM_IP> '/root/kvm/patch-kvm-pwa.sh --uninstall'

# Or revert everything while keeping your trusted HTTPS certificate:
ssh root@<NANOKVM_IP> '/root/kvm/patch-kvm-pwa.sh --uninstall --keep-cert'
```

*(Aliases `--revert` and `--undo` also work. Afterward, optionally run `rm -rf /root/kvm` to delete the files from the KVM.)*

---

## Troubleshooting

- **Home Screen icon shows a white box and turns into a single letter:**
  1. Confirm the URL in Safari matches the IP or `.local` hostname passed to `generate-https-cert.sh`.
  2. Confirm **Settings → General → About → Certificate Trust Settings → NanoKVM Local CA** is **ON (green)**.
  3. Confirm you restarted `nanokvm.service` (or rebooted) after uploading `server.crt` / `server.key`.
- **Verify low-latency audio fix:** While streaming audio, run `cat /proc/asound/card*/pcm*c/sub*/hw_params /proc/asound/card*/pcm*c/sub*/status` — `buffer_size` should show `7680` (down from `65280`) and `avail_max` around `960–1920`. *(Disable anytime with `rm -f /etc/systemd/system/nanokvm.service.d/kvm-audio-fix.conf && systemctl daemon-reload && systemctl restart nanokvm.service`.)*
- **Check Wi-Fi failover status (if enabled):** `/root/kvm/kvm-net-failover.sh --status`
- **Check control bridge logs:** `journalctl -u kvm-extras.service -n 50 --no-pager`
