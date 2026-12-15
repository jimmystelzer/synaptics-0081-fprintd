#!/usr/bin/env bash
set -euo pipefail

# Captura pacotes USB do Synaptics 06cb:0081 diretamente no host Linux usando usbmon + tshark.
# Uso:
#   sudo ./capture_usb.sh 01_init
#   sudo ./capture_usb.sh 02_enroll
#   sudo ./capture_usb.sh 03_verify
#   sudo ./capture_usb.sh 04_delete

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LABEL="${1:-session}"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="${SCRIPT_DIR}/${LABEL}_${TIMESTAMP}.pcapng"

if [[ $EUID -ne 0 ]]; then
    echo "Este script precisa rodar como root para carregar usbmon e capturar em usbmonX."
    echo "Exemplo: sudo $0 ${LABEL}"
    exit 1
fi

if ! command -v tshark >/dev/null 2>&1; then
    echo "Erro: tshark não encontrado. Instale com:"
    echo "  sudo pacman -S wireshark-cli"
    exit 1
fi

# Descobre o Bus e Device atual do 06cb:0081
LINE="$(lsusb -d 06cb:0081 || true)"
if [[ -z "${LINE}" ]]; then
    echo "Erro: dispositivo 06cb:0081 não encontrado em lsusb."
    exit 1
fi

BUS_NUM="$(echo "${LINE}" | awk '{print $2}' | sed 's/^0*//')"
DEV_NUM="$(echo "${LINE}" | awk '{print $4}' | tr -d ':' | sed 's/^0*//')"
IFACE="usbmon${BUS_NUM}"

TMP_FILE="/tmp/synaptics_${LABEL}_${TIMESTAMP}.pcapng"

echo "[+] Dispositivo encontrado: ${LINE}"
echo "[+] Carregando módulo usbmon..."
modprobe usbmon

echo "[+] Capturando na interface ${IFACE} (filtro lógico de exibição sugerido no Wireshark: usb.device_address == ${DEV_NUM})"
echo "[+] Arquivo final: ${OUT_FILE}"
echo "[!] Nota: capturamos o barramento ${IFACE} inteiro porque o endereço USB pode mudar durante reset/passthrough."
echo "[!] Pressione Ctrl+C para encerrar a captura."

# Grava em /tmp primeiro porque dumpcap/tshark faz drop de privilégios e $HOME costuma ter permissão 700
tshark -i "${IFACE}" -w "${TMP_FILE}" || true

if [[ -f "${TMP_FILE}" ]]; then
    mv -f "${TMP_FILE}" "${OUT_FILE}"
    if [[ -n "${SUDO_USER:-}" ]]; then
        chown "${SUDO_USER}:${SUDO_USER}" "${OUT_FILE}"
    fi
    echo "[+] Captura salva em: ${OUT_FILE} ($(du -h "${OUT_FILE}" | awk '{print $1}'))"
else
    echo "[!] Nenhum arquivo de captura foi gerado."
    exit 1
fi
