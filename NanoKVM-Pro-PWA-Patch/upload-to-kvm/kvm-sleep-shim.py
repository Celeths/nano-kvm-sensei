#!/usr/bin/python3
"""
Update-safe runtime shim for NanoKVM Pro's kvm-sleep.service (/kvmcomm/scripts/kvm_sleep.py).

Adds support for the "Refresh EDID on Wake" setting stored in /etc/kvm/edid-wake.json
without modifying the stock /kvmcomm/scripts/kvm_sleep.py firmware file.

Stock kvm_sleep.py always power-cycles the LT86102UXC HDMI splitter (/proc/lt6911_info/hdmi_power)
whenever LT6911UXC wakes or sleeps, which forces the host to renegotiate EDID (overriding
a passthrough monitor's EDID with the KVM's EDID on connect, then restoring passthrough on
disconnect).

When {"refreshEdidOnWake": false} is configured:
  - Wake (on=True): powers on LT6911UXC (/proc/lt6911_info/power) WITHOUT resetting
    LT86102UXC (/proc/lt6911_info/hdmi_power), so the host keeps the passthrough monitor
    EDID uninterrupted.
  - Sleep (on=False): powers off LT6911UXC quietly without resetting LT86102UXC if the
    previous wake did not override EDID. If EDID was overridden prior to toggling the
    setting off (or on the initial post-boot sleep), performs one stock splitter cycle to
    cleanly restore pure passthrough EDID.

The config file is read dynamically on every wake/sleep transition so toggling the setting
in Settings -> Screen takes effect immediately without restarting kvm-sleep.service.
"""

import asyncio
import importlib.util
import json
import os
import sys

KVM_SLEEP_SCRIPT = os.environ.get("KVM_SLEEP_SCRIPT", "/kvmcomm/scripts/kvm_sleep.py")
EDID_WAKE_CONFIG_PATH = os.environ.get("KVM_EDID_WAKE_CONFIG", "/etc/kvm/edid-wake.json")
LT86102_POWER_PATH = os.environ.get("KVM_LT86102_POWER_PATH", "/proc/lt6911_info/hdmi_power")


def should_refresh_edid_on_wake() -> bool:
    """
    Return True (stock behavior) unless /etc/kvm/edid-wake.json sets refreshEdidOnWake=false.
    If edidPassthrough is explicitly set to false, it overrides refreshEdidOnWake=false so
    the KVM's own EDID is refreshed on wake.
    """
    try:
        with open(EDID_WAKE_CONFIG_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            if data.get("edidPassthrough") is False:
                return True
            if isinstance(data.get("refreshEdidOnWake"), bool):
                return data["refreshEdidOnWake"]
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return True


def _is_lt86102_powered() -> bool:
    """Read /proc/lt6911_info/hdmi_power; returns True if 'on' or unavailable."""
    try:
        with open(LT86102_POWER_PATH, "r", encoding="utf-8") as f:
            return f.read().strip() == "on"
    except FileNotFoundError:
        return True
    except Exception:
        return True


def load_and_patch_kvm_sleep():
    spec = importlib.util.spec_from_file_location("kvm_sleep", KVM_SLEEP_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load spec for {KVM_SLEEP_SCRIPT}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["kvm_sleep"] = mod
    spec.loader.exec_module(mod)

    pc_cls = getattr(mod, "PowerController", None)
    if pc_cls is None or not hasattr(pc_cls, "_do_set") or not hasattr(pc_cls, "start"):
        mod.logger.warning(
            "kvm-sleep-shim: PowerController API changed in %s; falling back to stock behavior",
            KVM_SLEEP_SCRIPT,
        )
        return mod

    orig_start = pc_cls.start
    orig_do_set = pc_cls._do_set

    async def _patched_start(self, initial_state=None):
        # If LT6911 starts powered on (e.g. fresh boot or restart while connected),
        # allow the next sleep to run one stock splitter cycle so pure passthrough EDID is restored.
        self._need_sleep_edid_restore = bool(initial_state)
        return await orig_start(self, initial_state=initial_state)

    async def _patched_do_set(self, on: bool):
        if (await mod.get_lt6911_power()) == on:
            return

        refresh = should_refresh_edid_on_wake()

        if on:
            if refresh:
                await orig_do_set(self, True)
                self._need_sleep_edid_restore = True
            else:
                mod.logger.info(
                    "Waking LT6911 without HDMI EDID refresh (refreshEdidOnWake=false)"
                )
                await mod.set_lt6911_power(True)
                # Safety guard: only turn LT86102 on if it was somehow left powered off;
                # never power-cycle it when already on.
                if not _is_lt86102_powered():
                    await mod.set_lt86102_power(True)
                self._need_sleep_edid_restore = False
        else:
            if refresh or getattr(self, "_need_sleep_edid_restore", True):
                await orig_do_set(self, False)
                self._need_sleep_edid_restore = False
            else:
                mod.logger.info(
                    "Sleeping LT6911 without HDMI EDID refresh (refreshEdidOnWake=false)"
                )
                await mod.set_lt6911_power(False)

    pc_cls.start = _patched_start
    pc_cls._do_set = _patched_do_set
    return mod


def main() -> None:
    mod = load_and_patch_kvm_sleep()
    try:
        asyncio.run(mod.main())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
