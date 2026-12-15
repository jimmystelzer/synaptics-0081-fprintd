#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Execute como root: sudo $0"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
POC_DIR="${PROJ_DIR}/poc"

INSTALL_DIR="/opt/synaptics-0081-fprintd"
DATA_DIR="/var/lib/synaptics-0081"

echo "[1/6] Verificando arquivos obrigatórios do protótipo..."
for req in "${POC_DIR}/blobs_81.py" "${POC_DIR}/host_key.json" "${POC_DIR}/calib_0081.bin"; do
    if [[ ! -f "${req}" ]]; then
        echo "Erro: arquivo obrigatório não encontrado: ${req}"
        echo "Rode primeiro no poc/: extract_blobs.py, pair e calibrate."
        exit 1
    fi
done

echo "[2/6] Instalando arquivos em ${INSTALL_DIR}..."
mkdir -p "${INSTALL_DIR}"
install -m 0644 "${POC_DIR}/blobs_81.py" "${INSTALL_DIR}/blobs_81.py"
install -m 0644 "${SCRIPT_DIR}/synaptics_0081_core.py" "${INSTALL_DIR}/synaptics_0081_core.py"
install -m 0755 "${SCRIPT_DIR}/synaptics_0081_fprintd.py" "${INSTALL_DIR}/synaptics_0081_fprintd.py"

echo "[3/6] Migrando credenciais TLS e calibração para ${DATA_DIR} (0700 root:root)..."
mkdir -p "${DATA_DIR}/users"
chmod 0700 "${DATA_DIR}" "${DATA_DIR}/users"
install -m 0600 "${POC_DIR}/host_key.json" "${DATA_DIR}/host_key.json"
install -m 0600 "${POC_DIR}/calib_0081.bin" "${DATA_DIR}/calib_0081.bin"

echo "[4/6] Criando virtualenv em ${INSTALL_DIR}/venv (--system-site-packages para PyGObject/GDBus)..."
if [[ ! -d "${INSTALL_DIR}/venv" ]]; then
    python3 -m venv --system-site-packages "${INSTALL_DIR}/venv"
fi
"${INSTALL_DIR}/venv/bin/pip" install --quiet --upgrade pyusb cryptography opencv-python-headless

echo "[5/6] Configurando D-Bus e systemd (substituindo fprintd padrão)..."
systemctl stop fprintd.service 2>/dev/null || true
systemctl mask fprintd.service

install -m 0644 "${SCRIPT_DIR}/synaptics-0081-fprintd.service" /etc/systemd/system/synaptics-0081-fprintd.service
install -m 0644 "${SCRIPT_DIR}/net.reactivated.Fprint.conf" /etc/dbus-1/system.d/net.reactivated.Fprint.conf
mkdir -p /etc/dbus-1/system-services
install -m 0644 "${SCRIPT_DIR}/net.reactivated.Fprint.service" /etc/dbus-1/system-services/net.reactivated.Fprint.service

echo "[6/6] Recarregando systemd/D-Bus e iniciando synaptics-0081-fprintd.service..."
systemctl daemon-reload
systemctl reload dbus.service 2>/dev/null || true
systemctl enable --now synaptics-0081-fprintd.service

echo ""
echo "[SUCESSO] Serviço synaptics-0081-fprintd instalado e rodando!"
systemctl --no-pager --lines=10 status synaptics-0081-fprintd.service
echo ""
echo "Próximos passos:"
echo "  1. Instale os clientes oficiais e pam_fprintd.so (se ainda não tiver): sudo pacman -S fprintd"
echo "  2. Cadastre sua digital: fprintd-enroll"
echo "  3. Teste a verificação: fprintd-verify"
