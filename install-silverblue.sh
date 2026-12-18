#!/usr/bin/env bash
# Install the 06cb:0081 fprintd replacement on Fedora Silverblue (read-only /usr).
#
#   sudo ./install-silverblue.sh            install / update
#   sudo ./install-silverblue.sh uninstall  remove the override (stock fprintd comes back;
#                                           /var/lib/synaptics-0081 is kept)
#
# Layout:
#   /usr/local/lib/synaptics-0081-fprintd/   code + venv (system python + system gi)
#   /var/lib/synaptics-0081/                 pairing key, calibration, enrolled fingers (0700)
#   /etc/systemd/system/fprintd.service      overrides the stock unit, so the stock D-Bus
#                                            activation (SystemdService=fprintd.service)
#                                            starts this daemon instead
#   /usr/local/bin/synaptics-0081-setup      pair / calibrate / info tool
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST=/usr/local/lib/synaptics-0081-fprintd
STATE=/var/lib/synaptics-0081
UNIT=/etc/systemd/system/fprintd.service
SETUP=/usr/local/bin/synaptics-0081-setup

[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }

if [[ "${1:-}" == "uninstall" ]]; then
    systemctl stop fprintd.service 2>/dev/null || true
    rm -f "$UNIT" "$SETUP"
    systemctl daemon-reload
    echo "Removed $UNIT and $SETUP; stock fprintd is active again."
    echo "Kept $DEST and $STATE (delete them by hand if you want)."
    exit 0
fi

echo "== code -> $DEST"
install -d -m 755 "$DEST"
for f in synaptics_0081_core.py synaptics_0081_fprintd.py synaptics_0081_setup.py \
         blobs_81.py blobs_0c6d.py enclave_0c6d.py; do
    install -m 644 "$SRC/$f" "$DEST/$f"
done
rm -f "$DEST/blobs_ours.py" "$DEST/our_enclave_0081.py"   # names used by earlier installs
# the setup tool: import from $DEST and pause/restart the right unit
sed -i -e "s#/usr/lib/synaptics-0081-fprintd#$DEST#" \
       -e 's#synaptics-0081-fprintd\.service#fprintd.service#g' "$DEST/synaptics_0081_setup.py"

echo "== venv (system python + system gi; downloads numpy, opencv, pyusb, cryptography from PyPI)"
if [[ ! -x "$DEST/venv/bin/python" ]]; then
    /usr/bin/python3 -m venv --system-site-packages "$DEST/venv"
fi
"$DEST/venv/bin/pip" install --quiet --disable-pip-version-check --no-cache-dir \
    numpy==2.5.5 opencv-python-headless==5.1.0.95 pyusb==1.3.1 cryptography==51.0.1
"$DEST/venv/bin/python" -c "import gi, numpy, cv2, usb, cryptography; print('   modules ok')"

echo "== state -> $STATE"
install -d -m 700 "$STATE"
if [[ -e "$STATE/host_key.json" ]]; then
    echo "   $STATE/host_key.json exists; not overwriting existing state"
else
    cp -a "$SRC/data/host_key.json" "$SRC/data/calib_0081.bin" "$STATE/"
    [[ -d "$SRC/data/users" ]] && cp -a "$SRC/data/users" "$STATE/"
    echo "   copied pairing key, calibration and enrolled fingers"
fi
chown -R root:root "$STATE"
chmod 700 "$STATE"

echo "== systemd unit -> $UNIT"
cat > "$UNIT" <<EOF
# Replaces the stock fprintd for the Synaptics 06cb:0081 sensor.
# Remove this file (or run install-silverblue.sh uninstall) to get stock fprintd back.
[Unit]
Description=Fingerprint Authentication Daemon (Synaptics 06cb:0081)
Documentation=file://$DEST

[Service]
Type=dbus
BusName=net.reactivated.Fprint
Environment=SYNAPTICS_0081_DATA_DIR=$STATE
Environment=PYTHONUNBUFFERED=1
ExecStart=$DEST/venv/bin/python $DEST/synaptics_0081_fprintd.py
Restart=on-failure
RestartSec=2
ProtectSystem=strict
ReadWritePaths=$STATE
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
EOF

cat > "$SETUP" <<EOF
#!/bin/sh
export SYNAPTICS_0081_DATA_DIR=$STATE
exec $DEST/venv/bin/python $DEST/synaptics_0081_setup.py "\$@"
EOF
chmod 755 "$SETUP"

command -v restorecon >/dev/null && restorecon -R "$DEST" "$STATE" "$UNIT" "$SETUP" || true

echo "== activating"
systemctl daemon-reload
systemctl restart fprintd.service
sleep 2
systemctl --no-pager --lines=15 status fprintd.service || true
echo
echo "Done. Test with:  fprintd-list $SUDO_USER   and   fprintd-verify"
