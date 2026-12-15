#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DISK_IMG="${SCRIPT_DIR}/win10-min.qcow2"
DISK_SIZE="${1:-25G}"

if ! command -v qemu-img >/dev/null 2>&1; then
    echo "Erro: qemu-img não encontrado. Instale com:"
    echo "  sudo pacman -S qemu-desktop edk2-ovmf"
    exit 1
fi

if [[ -f "${DISK_IMG}" ]]; then
    echo "Disco já existe: ${DISK_IMG}"
    exit 0
fi

echo "Criando disco qcow2 esparso (${DISK_SIZE}): ${DISK_IMG}"
qemu-img create -f qcow2 "${DISK_IMG}" "${DISK_SIZE}"
echo "Pronto! Coloque sua ISO do Windows em: ${SCRIPT_DIR}/win10.iso"
echo "Opcional (drivers VirtIO): ${SCRIPT_DIR}/virtio-win.iso"
