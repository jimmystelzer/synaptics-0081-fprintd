#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Execute como root: sudo $0"
    exit 1
fi

echo "[*] Parando e removendo synaptics-0081-fprintd..."
systemctl disable --now synaptics-0081-fprintd.service 2>/dev/null || true
rm -f /etc/systemd/system/synaptics-0081-fprintd.service
rm -f /etc/dbus-1/system.d/net.reactivated.Fprint.conf
rm -f /etc/dbus-1/system-services/net.reactivated.Fprint.service
rm -rf /opt/synaptics-0081-fprintd

systemctl unmask fprintd.service 2>/dev/null || true
systemctl daemon-reload
systemctl reload dbus.service 2>/dev/null || true

echo "[+] Serviço removido. (Dados em /var/lib/synaptics-0081 foram preservados; apague manualmente se desejar.)"
echo "[!] Lembre-se de remover linhas 'pam_fprintd.so' que você tenha adicionado em /etc/pam.d/ se não for usar."
