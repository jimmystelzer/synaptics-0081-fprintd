# synaptics-0081-fprintd

`fprintd`-compatible D-Bus daemon for the **Synaptics `06cb:0081`** USB fingerprint reader (commonly found in Lenovo Yoga 520-14IKB, Yoga 720, Flex 5, and similar laptops).

Works natively with `pam_fprintd.so`, `fprintd-enroll`, `fprintd-verify`, `fprintd-list`, `fprintd-delete`, KDE Plasma / GNOME Settings, lock screens, `polkit`, and `sudo`.

## Supported Hardware

- **USB ID:** `06cb:0081` (`Synaptics, Inc.`)
- **ROM:** v6.7 build 164, product `0x30` (Metallica / VFS75xx family)
- **Sensor:** `0x0c6d` (`57K0 FM-3297-005`, Lenovo Yoga 530-14IKB, default) or `0x00b5` (`57K0 FM-3297-004`, Yoga 520-14IKB); both 112×112 capacitive arrays
- **Flash IC:** `W25Q80B` (1 MB)

Pick the variant with `SYNAPTICS_0081_VARIANT=0c6d` (default) or `00b5`.

### Sensor type 0x0c6d (Yoga 530 and other units with Lenovo's SGX driver package)

This variant ships with Lenovo's SGX driver (`iry509af40.exe`, `synaWudfBioLenovoLBGSGX.inf`)
and does not pair with the Yoga 520 data. Its firmware creates partitions from an unsigned
table, but marks them untrusted, so every read and write fails with `0x04af`. Pairing works with:

- the newer `INIT_1`/`INIT_2` blobs from its own driver (`synaWudfBioUsb.dll` 5.5.2818.1050,
  blob table group 7) in `blobs_0c6d.py`; with the older `INIT_2` the firmware never checks
  the table signature;
- the root key (`0x4f` tag 3, 420 bytes) and the second partition-table signature from the
  driver's enclave `synaTEE.signed.dll`, in `enclave_0c6d.py`, appended to sha256-hashed entries;
- a sensor reboot between provisioning (`0x4f`) and the first flash write;
- the capture program from the same driver, which differs in two bytes from the `0x00b5` one.

`blobs_0c6d.py` and `enclave_0c6d.py` hold data extracted from Lenovo's driver and are not committed.

### Fedora Silverblue / Atomic (read-only /usr)

Recommended: build an RPM and layer it, so rpm-ostree keeps its Python dependencies in step
with Fedora upgrades. The RPM contains Lenovo's driver data; do not redistribute it.

```bash
./packaging/build-rpm.sh
sudo rpm-ostree install "$PWD"/packaging/dist/synaptics-0081-fprintd-VERSION.noarch.rpm
# update: sudo rpm-ostree uninstall synaptics-0081-fprintd --install "$PWD"/packaging/dist/NEW.rpm
```

Alternative without layering (uses a venv):

```bash
sudo ./install-silverblue.sh            # install or update
sudo ./install-silverblue.sh uninstall  # back to stock fprintd
```

It installs the code and a venv to `/usr/local/lib/synaptics-0081-fprintd`, keeps state in
`/var/lib/synaptics-0081`, and installs the daemon as `/etc/systemd/system/fprintd.service`,
which overrides the stock unit so the stock D-Bus activation starts it. With authselect's
`with-fingerprint` feature, `sudo`, GDM and the lock screen use it without PAM changes.
Rerun the installer after a Fedora upgrade that changes the Python version.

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
