#!/usr/bin/env python3
"""
Setup tool for synaptics-0081-fprintd.
Usage:
  sudo synaptics-0081-setup            # pair + calibrate (complete first-time setup)
  sudo synaptics-0081-setup pair       # factory reset + TLS 1.2 pairing only
  sudo synaptics-0081-setup calibrate  # analog calibration only (no finger on the sensor)
  sudo synaptics-0081-setup info       # test a TLS 1.2 session with the sensor
"""

import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, "/usr/lib/synaptics-0081-fprintd")
from synaptics_0081_core import Synaptics0081Engine  # noqa: E402


def _service_is_active() -> bool:
    res = subprocess.run(
        ["systemctl", "is-active", "--quiet", "synaptics-0081-fprintd.service"],
        check=False,
    )
    return res.returncode == 0


def main() -> None:
    if os.geteuid() != 0:
        print("This command must be run as root: sudo synaptics-0081-setup", file=sys.stderr)
        sys.exit(1)

    parser = argparse.ArgumentParser(description="Set up the Synaptics 06cb:0081 fingerprint reader")
    parser.add_argument(
        "action",
        nargs="?",
        default="init",
        choices=["init", "pair", "calibrate", "info"],
        help="action to run (default: init = pair + calibrate)",
    )
    args = parser.parse_args()

    was_active = _service_is_active()
    if was_active:
        print("[*] Stopping synaptics-0081-fprintd.service for now...")
        subprocess.run(["systemctl", "stop", "synaptics-0081-fprintd.service"], check=True)

    engine = Synaptics0081Engine()
    try:
        if args.action in ("init", "pair"):
            print("[1/2] Factory reset and TLS 1.2 pairing with the 06cb:0081 sensor...")
            engine.pair()
            print("      Paired. Waiting for the sensor to restart...")
            time.sleep(2.0)

        if args.action in ("init", "calibrate"):
            print("[2/2] Analog calibration (do NOT touch the sensor)...")
            stats = engine.calibrate()
            for idx, (mean, std) in enumerate(stats[:3], start=1):
                print(f"      Pass {idx}/3: mean={mean:.1f}, std={std:.1f}")
            print(f"      Clean-slate : mean={stats[-1][0]:.1f}, std={stats[-1][1]:.1f}")
            print(f"[OK] Calibration saved to {engine.calib_file}")

        if args.action == "info":
            info = engine.check_connection()
            print(f"[OK] TLS 1.2 session works. ROM={info['rom']} product={info['product']} state={info['state']}")
    finally:
        if was_active:
            print("[*] Starting synaptics-0081-fprintd.service again...")
            subprocess.run(["systemctl", "start", "synaptics-0081-fprintd.service"], check=True)


if __name__ == "__main__":
    main()
