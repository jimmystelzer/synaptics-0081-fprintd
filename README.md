# synaptics-0081-fprintd

`fprintd`-compatible D-Bus daemon for the **Synaptics `06cb:0081`** USB fingerprint reader (commonly found in Lenovo Yoga 520-14IKB, Yoga 720, Flex 5, and similar laptops).

Works natively with `pam_fprintd.so`, `fprintd-enroll`, `fprintd-verify`, `fprintd-list`, `fprintd-delete`, KDE Plasma / GNOME Settings, lock screens, `polkit`, and `sudo`.

## Supported Hardware

- **USB ID:** `06cb:0081` (`Synaptics, Inc.`)
- **ROM:** v6.7 build 164, product `0x30` (Metallica / VFS75xx family)
- **Sensor:** `0x00b5` (`57K0 FM-3297-004`, 112×112 capacitive array)
- **Flash IC:** `W25Q80B` (1 MB)

Check your hardware with:
```bash
lsusb -d 06cb:0081
```

## How It Works

1. **Firmware/Init Blobs:** Extracted locally at install/build time from the official Lenovo Windows driver (`f9y103af.exe`) via `extract_blobs.py` — no proprietary firmware is committed to this repository.
2. **TLS 1.2 Transport (`0xc005`):** Pairs the sensor to your Linux host with a locally generated ECDSA P-256 key pair stored in `/var/lib/synaptics-0081/` (`0700 root:root`).
3. **Hardware Calibration & Matching:** Runs the sensor's 3-pass analog calibration, captures calibrated 112×112 fingerprint images, and performs SIFT + rigid RANSAC geometric verification per user.
4. **Standard D-Bus API:** Exposes `net.reactivated.Fprint.Manager` and `net.reactivated.Fprint.Device` on the system bus.

## Installation (Arch Linux / CachyOS / Manjaro)

```bash
git clone https://github.com/jimmystelzer/synaptics-0081-fprintd.git
cd synaptics-0081-fprintd/arch
makepkg -si
```

The `PKGBUILD` automatically downloads the official Lenovo driver (`f9y103af.exe`), verifies its SHA-256 checksum, extracts the required blobs, and installs the systemd service, D-Bus activation override, udev rule, and `synaptics-0081-setup` tool as a native `pacman` package.

## First-Time Setup

1. Stop and mask the stock `fprintd.service` (this daemon provides the same `net.reactivated.Fprint` D-Bus service):
   ```bash
   sudo systemctl stop fprintd.service
   sudo systemctl mask fprintd.service
   ```
2. Pair the sensor and run analog calibration (**do not touch the sensor** during calibration):
   ```bash
   sudo synaptics-0081-setup
   ```
   *(Note: pairing performs a factory reset of the sensor's TLS pairing key in SPI flash; if you dual-boot Windows, Windows will simply re-pair on next boot.)*
3. Enable and start the daemon:
   ```bash
   sudo systemctl enable --now synaptics-0081-fprintd.service
   ```
4. Enroll and verify your fingerprint using the standard `fprintd` commands (or KDE/GNOME Settings):
   ```bash
   fprintd-enroll -f right-index-finger
   fprintd-verify
   ```

## PAM Configuration

> Keep a root shell (`sudo -i`) open in another terminal while testing PAM changes.

### `sudo` (`/etc/pam.d/sudo`)
Add at the top (before `include system-auth`):
```text
auth        sufficient  pam_fprintd.so timeout=15
```

### KDE Plasma Lockscreen (`kscreenlocker`)
Works automatically on KDE Plasma 6 once fingerprints are enrolled (via `/usr/lib/pam.d/kde-fingerprint`).

### Polkit (`/etc/pam.d/polkit-1`)
Copy `/usr/lib/pam.d/polkit-1` to `/etc/pam.d/polkit-1` (if not present) and add `auth sufficient pam_fprintd.so` at the top.

### Display Manager (`sddm` / `plasmalogin` / `gdm`)
Add `auth sufficient pam_fprintd.so` as the first `auth` line in `/etc/pam.d/<your-dm>`.

## Troubleshooting

Check daemon logs and matching scores in real time:
```bash
journalctl -u synaptics-0081-fprintd.service -f
```

Re-run calibration if ambient conditions or image quality change (without touching the sensor):
```bash
sudo synaptics-0081-setup calibrate
```

## License

Code in this repository is licensed under the [MIT License](LICENSE).
Firmware initialization blobs extracted during installation remain the property of Synaptics / Lenovo.
