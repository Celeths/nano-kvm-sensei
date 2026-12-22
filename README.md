# NanoKVM Pro — iOS / iPadOS PWA Patch

An update-safe customization bundle that turns the Sipeed NanoKVM Pro web UI into a native-feeling iOS / iPadOS Home Screen Web App (PWA) with zero firmware modifications outside a boot-time systemd hook at `/root/kvm/`.

## Features

- **Dual PWA View Modes** (switchable in **Settings → Screen → View Mode**):
  - **`/` (Fullscreen):** Edge-to-edge `black-translucent` + `viewport-fit=cover` with iOS/iPadOS 26+ Liquid Glass top progressive blur suppression.
  - **`/mobile/` (Status Bar):** Clean `standalone` mode below the status bar with zero blur and zero bottom chin bar (auto-selected on first touch-PWA launch if status-bar padding is detected).
- **Custom App Icon (`1024×1024` `icon.png`):** Auto-hashed into physical static URLs (busts Safari's WebClip cache whenever you update the icon), replaces `/sipeed.ico` as the browser favicon, and swaps the login screen logo.
- **Display & Scaling Controls:**
  - **Stretch to window** option added to NanoKVM's Scale menu.
  - **9-point Video Alignment** selector in **Settings → Screen**.
  - **16 Built-In EDID Profiles (Renamed & Reordered):** Keeps the 6 stock profiles and adds 10 KVM-tailored 256-byte profiles (`16:9`, `16:10`, `4:3`, `2:1`, `21:9` — strictly 8-bit color, 2ch 48 kHz LPCM audio only, all CVT-RB timings ≤ 308 MHz) across both **Screen → EDID** and **Settings → Screen → EDID**.
  - **EDID Passthrough Toggle (Sticky Top of `Screen → EDID`):** Switches live between your HDMI OUT monitor's pure EDID and the KVM's EDID without leaving the stream. Turning **EDID Passthrough** off overrides **Refresh EDID on Wake = OFF** so the KVM's EDID stays active on wake.
  - **On-the-Fly Custom EDID Generator (Sticky Bottom of `Screen → EDID`):** Toggleable custom resolution & refresh rate (`W × H @ Hz`) with a pop-out editor and **↻ Refresh** button. Generates a valid 256-byte 8-bit CVT-RB EDID (live-validated against the NanoKVM Pro's 330 MHz capture limit, incrementing serial on each refresh so hosts immediately pick up edits) and restores your previous EDID when toggled off.
  - **Custom Uploaded EDIDs Manager (`Settings → Screen`, under EDID):** Moves `.bin` EDID upload and delete (trash icon) controls out of the toolbar popover into a clean list directly under the EDID selector in **Settings → Screen**.
  - **Refresh EDID on Wake (`Settings → Screen`, under EDID):** Toggleable switch (on by default, matching stock firmware) wired via an update-safe systemd drop-in (`kvm-sleep-shim.py`) for `kvm-sleep.service`. Turn it **off** when using **HDMI Passthrough + Low Power Mode** to wake HDMI capture without power-cycling the LT86102UXC HDMI splitter, so the host keeps your passthrough monitor's EDID without blinking or overriding it when you connect and disconnect.
- **Floating Toolbar Enhancements:**
  - **Refresh** button and **Manual Hide** button (slides cleanly to the top edge from any dragged position, with a top tap/hover zone to pull it back down).
  - **4-finger tap** or **Shake device** to completely hide/reveal the floating toolbar.
  - Auto-hides the redundant Fullscreen button inside `/mobile/` touch PWAs.
- **Screen Wake Lock:** Keeps the iPad/iPhone awake while controlling the KVM (requires trusted HTTPS).
- **Auto-Unlocked H.265 Modes & Low-Latency WebRTC / Audio Fix:**
  - Automatically enables and ungreys **H.265 WebRTC** and **H.265 Direct** in both **Screen → Video Mode** and **Settings → Screen → Video Mode** (sets a persistent `h265=Enable` cookie before the UI mounts and removes the `#disable-H.265` sentinel — no DevTools workaround needed).
  - Sets `jitterBufferTarget = 0` and `playoutDelayHint = 0` on H.265 WebRTC video receivers (leaving H.264 untouched) and caps WebRTC audio receivers to `40 ms`.
  - Includes `kvm-audio-fix.c` (auto-compiled on the NanoKVM Pro and wired via a systemd drop-in for `nanokvm.service`), which clamps ALSA capture from its stock 1.36 s ring buffer (`65280` frames) down to 160 ms (`7680` frames), boosts the audio capture thread to real-time `SCHED_RR` priority, and drains stale backlog above 60 ms so steady-state ALSA delay stays at ~20 ms without XRUN cutouts.
- **Login Form Improvements:** Custom login logo, autofill attributes, `Enter` from Username → Password, and `Tab`/`Shift+Tab` support.
- **Direct Paste & Configurable Paste Speed (`Keyboard → Direct Paste`, `Keyboard → Paste Speed`, & `Settings → Device → Direct Paste`):** Silently pastes your local clipboard directly into `#screen` without modifying characters, sending `Shift+Enter` for line breaks. Includes a Volume-style **`Paste Speed`** logarithmic slider (`1 ms` – `1000 ms`, default `10 ms`) via `kvm-extras` `/api/paste` (direct `/dev/hidg0` typing) that controls **both** Direct Paste and NanoKVM's **Keyboard → Paste → Submit** modal. Enabled by default on your OS's native paste shortcut (`Cmd+V` on iPad/Mac, `Ctrl+V` on Windows/Linux/Android) with smart host-copy pause and local `Cmd`/`Ctrl` defer (so `Cmd+V` never opens the host Start menu / launcher), or rebind to any custom hotkey in Settings → Device to free the default shortcut for the host.
- **True 10-Point USB HID Multi-Touch (`Mouse → Mouse Mode → Multi-Touch`):** Adds a native composite USB HID Touch Screen (`Usage Page 0x0D / Usage 0x04`, 10 simultaneous contacts via Linux FunctionFS with automatic `f_hid` fallback) that works driverless on **Windows 10/11**, **Linux (`hid-multitouch`)**, **Android**, **ChromeOS**, and **SteamOS**. Keeps physical trackpad/mouse working normally in Absolute Mode while routing screen touches over a low-latency binary WebSocket (`/ws/touch`), disables NanoKVM's built-in 2-finger scroll and the 4-finger tap toolbar toggle while active, and automatically releases all contacts on disconnect.
- **Live Screen Copying (`Mouse → Screen Copying`):** Persistent toggle (off by default, directly above **HID-Only Mode**) that unlocks Safari/iPadOS/macOS native **Apple Live Text** directly on the live `#screen` video/MJPEG stream (zero frozen image overlay). Keeps cursor, multi-touch, and keyboard events passing through to the host while keeping the client's native copy shortcut (`Cmd+C` / `Ctrl+C`) local for copying recognized text.
- **On-Demand VNC Server (Settings → Device → VNC):** Toggleable RFB 3.8 server on port `5900` running natively in NanoKVM mode (zero idle overhead when disabled or when no client is connected). Uses your NanoKVM WebUI username & password via **VeNCrypt TLS** and **Apple DH** (Jump Desktop, macOS Screen Sharing, TigerVNC, Remmina, Screens), streams hardware **Open H.264** or **TightJPEG** (honoring client quality controls & NanoKVM Screen settings), supports dynamic resize, and includes a toggleable, customizable **VNC Paste Hotkey** (default `Ctrl+Option/Alt+P`) right under VNC in Settings → Device.
- **Update-Safe Persistence:** `kvm-pwa.service` re-applies the patch on every boot before `nanokvm.service` starts, surviving NanoKVM firmware updates.
- **Optional Active-Standby Ethernet → Wi-Fi Failover:** Keeps `eth0` primary and parks `wlan0` (avoiding dual-interface routing/bottlenecks), automatically failing over to `wlan0` on the same IP if Ethernet drops and failing back when Ethernet returns.

---

## Folder Structure

```text
KVM PWA/
├── README.md
├── generate-https-cert.sh          # Run on Mac/Linux to create your trusted local HTTPS cert
└── upload-to-kvm/                  # Edit config.yaml, upload to /root/kvm/, and run patch-kvm-pwa.sh
    ├── config.yaml                 # Single config file: app name, Wi-Fi failover, & included EDIDs
    ├── patch-kvm-pwa.sh            # Main patcher, auto-installer, and --uninstall reverter
    ├── icon.png                    # Square 1024x1024 app icon (replace with your own if desired)
    ├── kvm-pwa.service             # Boot-time systemd unit (auto-installed by patch script)
    ├── kvm-audio-fix.c             # Low-latency ALSA capture shim (auto-compiled on KVM)
    ├── kvm-extras.py               # Lightweight HTTPS control + /ws/touch bridge (port 8443, idle at 0% CPU)
    ├── kvm-sleep-shim.py           # Update-safe kvm-sleep.service hook for "Refresh EDID on Wake"
    ├── kvm-touch-gadget.py         # FunctionFS 10-point USB HID multi-touch digitizer helper
    ├── nanokvm-vnc.py              # On-demand RFB 3.8 VNC server (port 5900, toggled in Settings -> Device)
    ├── kvm-net-failover.sh         # Active-standby Ethernet -> Wi-Fi failover (enable in config.yaml)
    ├── kvm-net-failover.service    # Systemd unit for Wi-Fi failover (auto-installed when enabled)
    └── edids/                      # 10 extra built-in 256-byte KVM EDID profiles (.edid)
```

---

## Setup Guide

### 1. Edit `upload-to-kvm/config.yaml` *(and optionally replace `icon.png`)*
Open `upload-to-kvm/config.yaml` — it's the only file you need to edit:
- **`name` / `short_name` / `description`:** Customize the browser tab title and iOS Home Screen app label.
- **`wifi_failover`:** Set to `true` if you connect both Ethernet and Wi-Fi and want active-standby Ethernet → Wi-Fi failover (`false` by default; works with both `/boot/eth.nodhcp` static IPs and DHCP).
- **`edids`:** Set any of the 16 built-in EDID profiles to `false` to hide it from the menus (disabled extra `.edid` files are also not installed).
- *(Optional)* Drop your own square **`1024×1024` PNG** into `upload-to-kvm/icon.png` (don't pre-round the corners — iOS applies its own squircle mask).

### 2. Generate a trusted local HTTPS certificate (Required for iOS PWA icons & Wake Lock)
iOS's background Home Screen icon loader strictly rejects untrusted/self-signed certs (causing a white preview box and a fallback letter monogram icon). Generate your own **100-year** local Root CA + **824-day** leaf cert (the maximum safely accepted by Apple iOS/iPadOS/macOS — Apple enforces a hard 825-day ceiling on TLS server leaf certs even for private CAs) on your Mac or Linux machine:

```bash
./generate-https-cert.sh <NANOKVM_IP> <HOSTNAME.local>
# Example:
./generate-https-cert.sh 192.168.1.50 nanokvm.local
# (Optional, non-Apple clients only — 100-year leaf cert:)
# LEAF_DAYS=36500 ./generate-https-cert.sh 192.168.1.50 nanokvm.local
```

When renewing `server.crt` in ~2 years, just re-run `./generate-https-cert.sh` and upload the new `server.crt` — your 100-year Root CA is reused so no re-install is needed on your devices.

This creates:
- `upload-to-kvm/server.crt` & `upload-to-kvm/server.key` — ready to upload to the NanoKVM Pro.
- `ca-keep-private/NanoKVM-RootCA.crt` — install this on your iPad/iPhone/Mac.
- `ca-keep-private/NanoKVM-RootCA.key` — **keep private on your computer; never upload to the KVM.**

**Trust the Root CA on iPhone / iPad (both steps are required!):**
1. AirDrop or email `ca-keep-private/NanoKVM-RootCA.crt` to your iPhone/iPad, then go to **Settings → Profile Downloaded → Install**.
2. Go to **Settings → General → About → Certificate Trust Settings** and toggle **NanoKVM Local CA** to **ON (green)**.

### 3. Upload to `/root/kvm/` on your NanoKVM Pro & run
Replace `<NANOKVM_IP>` with your NanoKVM Pro's IP address:

```bash
ssh root@<NANOKVM_IP> 'mkdir -p /root/kvm'
scp -r upload-to-kvm/* root@<NANOKVM_IP>:/root/kvm/
ssh root@<NANOKVM_IP> 'chmod +x /root/kvm/patch-kvm-pwa.sh && /root/kvm/patch-kvm-pwa.sh'
```

The script automatically:
- Applies your `config.yaml` branding, enabled EDIDs, and Wi-Fi failover toggle.
- Patches both `/kvmapp/server/web` and the live `/dev/shm/kvmapp/server/web` RAMFS mirror.
- Copies your `icon.png`, generates cache-busted manifests, and installs `server.crt`/`server.key`.
- Installs the enabled extra `.edid` profiles into `/etc/kvm/edid/` (cleanly separated from custom `.bin` uploads).
- Installs `kvm-extras.service` (port `8443`) and `nanokvm-vnc.service` (port `5900`, stays off until toggled on in **Settings → Device → VNC**).
- Patches `/kvmapp/scripts/usbdev.sh` (and `/dev/shm/kvmapp/scripts/usbdev.sh`) idempotently to expose the 10-point USB HID multi-touch touchscreen (`ffs.touch` with automatic `hid.GS3` fallback).
- Compiles `kvm-audio-fix.c` → `libkvm_audio_fix.so` and installs `/etc/systemd/system/nanokvm.service.d/kvm-audio-fix.conf`.
- Installs `/etc/systemd/system/kvm-sleep.service.d/kvm-edid-wake.conf` (`kvm-sleep-shim.py`) so **Settings → Screen → Refresh EDID on Wake** takes effect immediately without modifying `/kvmcomm/scripts/kvm_sleep.py`.
- Installs & enables `/etc/systemd/system/kvm-pwa.service` (and `kvm-net-failover.service` if `wifi_failover: true` in `config.yaml`).

Restart NanoKVM (or reboot) once after the first install so `NanoKVM-Server` loads the new HTTPS cert and low-latency audio shim:
```bash
ssh root@<NANOKVM_IP> 'systemctl restart nanokvm.service'
```

### 4. Add to Home Screen on iPad / iPhone
1. Open `https://<NANOKVM_IP>` (or `https://<HOSTNAME.local>`) in Safari — confirm there is **no "Not Secure"** warning.
   - Use `/` for **Fullscreen** mode, or `/mobile/` for **Status Bar** mode (you can switch later in **Settings → Screen → View Mode**).
2. Tap **Share → Add to Home Screen** (with **Open as Web App** enabled). Your custom icon will appear in the creation preview right away.

---

## Quick Controls Cheat Sheet

| Action | How |
| --- | --- |
| Completely hide / show floating toolbar | **4-finger tap** anywhere on the video stream, or **shake** the iPad/iPhone |
| Tuck toolbar to top edge | Tap the **↑ Hide** button on the right end of the toolbar (tap top edge to reveal) |
| Reload KVM UI | Tap the **↻ Refresh** button next to Settings |
| Stretch video to fill screen | Scale menu → **Stretch to window** |
| Switch Fullscreen / Status Bar mode | **Settings → Screen → View Mode** |
| Reposition letterboxed video | **Settings → Screen → Video Alignment** |
| Switch live between monitor EDID & KVM EDID | **Screen → EDID** → **EDID Passthrough** (top sticky toggle) |
| Type a custom resolution & refresh rate | **Screen → EDID** → **Custom** (bottom sticky row & toggle) |
| Upload or delete custom `.bin` EDIDs | **Settings → Screen** → **Custom Uploaded EDIDs** (under EDID) |
| Keep passthrough EDID on wake (Low Power Mode) | **Settings → Screen → Refresh EDID on Wake** → **OFF** |
| Update icon later | Replace `/root/kvm/icon.png` → run `/root/kvm/patch-kvm-pwa.sh` → delete & re-add Home Screen icon |

## Uninstall / Revert to Stock

To cleanly undo every change and return your NanoKVM Pro to stock (restoring `.orig` web files, `usbdev.sh`, and HTTPS certs, removing all added systemd units/drop-ins, extra `.edid` profiles, and PWA configs, while keeping user-uploaded custom `.bin` EDIDs untouched):

```bash
ssh root@<NANOKVM_IP> '/root/kvm/patch-kvm-pwa.sh --uninstall'
# Or keep your installed trusted HTTPS certificate while reverting the rest:
ssh root@<NANOKVM_IP> '/root/kvm/patch-kvm-pwa.sh --uninstall --keep-cert'
```

*(Aliases `--revert` and `--undo` also work. Afterward, optionally run `rm -rf /root/kvm` to remove the patch files from the KVM.)*

## Troubleshooting

- **Home Screen icon shows a white box during creation and turns into a single letter (e.g. "N"):**
  1. Confirm the URL in Safari matches the IP or `.local` hostname you passed to `generate-https-cert.sh`.
  2. Confirm **Settings → General → About → Certificate Trust Settings → NanoKVM Local CA** is toggled **ON (green)**.
  3. Confirm you rebooted the NanoKVM Pro after uploading `server.crt` / `server.key`.
- **Verify low-latency audio fix:** Run `cat /proc/asound/card*/pcm*c/sub*/hw_params /proc/asound/card*/pcm*c/sub*/status` while playing audio — `buffer_size` should show `7680` (down from `65280`) and `avail_max` around `960–1920`. *(To disable it anytime: `rm -f /etc/systemd/system/nanokvm.service.d/kvm-audio-fix.conf && systemctl daemon-reload && systemctl restart nanokvm.service`.)*
- **Check failover status (if installed):** `/root/kvm/kvm-net-failover.sh --status`
