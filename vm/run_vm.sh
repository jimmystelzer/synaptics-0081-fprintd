#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DISK_IMG="${SCRIPT_DIR}/win10-min.qcow2"
WIN_ISO="${WIN_ISO:-${SCRIPT_DIR}/win10.iso}"
VIRTIO_ISO="${VIRTIO_ISO:-${SCRIPT_DIR}/virtio-win.iso}"
SHARED_DIR="${SCRIPT_DIR}/../driver_extract"

# Configurações enxutas para host com 7.5 GiB RAM / 4 vCPUs
RAM_MB="${RAM_MB:-3072}"
CORES="${CORES:-2}"

# Passar USB do leitor biométrico apenas quando PASSTHROUGH=1 (padrão: 1)
# Dica: use PASSTHROUGH=0 durante a instalação inicial do Windows se quiser.
PASSTHROUGH="${PASSTHROUGH:-1}"

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "Erro: qemu-system-x86_64 não encontrado. Instale com:"
    echo "  sudo pacman -S qemu-desktop edk2-ovmf"
    exit 1
fi

if [[ ! -f "${DISK_IMG}" ]]; then
    echo "Erro: Disco ${DISK_IMG} não existe. Rode primeiro: ./create_disk.sh"
    exit 1
fi

NETDEV_OPT="user,id=net0"
if [[ -x /usr/bin/smbd ]]; then
    NETDEV_OPT="${NETDEV_OPT},smb=${SHARED_DIR}"
fi

ARGS=(
    -name "win10-synaptics-re"
    -machine type=q35,accel=kvm
    -cpu host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time
    -smp "${CORES}",sockets=1,cores="${CORES}",threads=1
    -m "${RAM_MB}"
    -enable-kvm
    -rtc base=localtime,clock=host
    -vga virtio
    -display gtk,gl=off
    -device qemu-xhci,id=xhci
    -device usb-tablet,bus=xhci.0
    -drive file="${DISK_IMG}",format=qcow2,if=ide,cache=writeback
    -netdev "${NETDEV_OPT}"
    -device e1000,netdev=net0
)

# Anexa ISO do Windows se existir (para instalação)
if [[ -f "${WIN_ISO}" ]]; then
    echo "[+] Anexando ISO do Windows: ${WIN_ISO}"
    ARGS+=(-drive file="${WIN_ISO}",media=cdrom,index=1)
fi

# Anexa ISO do VirtIO se existir
if [[ -f "${VIRTIO_ISO}" ]]; then
    echo "[+] Anexando ISO VirtIO: ${VIRTIO_ISO}"
    ARGS+=(-drive file="${VIRTIO_ISO}",media=cdrom,index=2)
fi

# Passthrough USB do Synaptics 06cb:0081
if [[ "${PASSTHROUGH}" == "1" ]]; then
    if lsusb -d 06cb:0081 >/dev/null 2>&1; then
        echo "[+] Habilitando USB passthrough para 06cb:0081 (Synaptics)"
        ARGS+=(-device usb-host,bus=xhci.0,vendorid=0x06cb,productid=0x0081)
    else
        echo "[!] Aviso: dispositivo USB 06cb:0081 não detectado via lsusb."
    fi
fi

echo "[*] Iniciando VM (${RAM_MB} MB RAM, ${CORES} vCPUs)..."
echo "[*] Se der erro de permissão no USB, instale a regra udev:"
echo "    sudo cp ${SCRIPT_DIR}/99-synaptics-06cb-0081.rules /etc/udev/rules.d/"
echo "    sudo udevadm control --reload-rules && sudo udevadm trigger"
exec qemu-system-x86_64 "${ARGS[@]}"
