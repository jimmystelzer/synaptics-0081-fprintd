#!/usr/bin/env python3
"""
Probe somente-leitura para o sensor biométrico Synaptics 06cb:0081 (Lenovo Yoga 520-14IKB).

Envia apenas o comando padrão ROM_INFO (0x01) usado pela família Validity/Synaptics VFS75xx
para verificar comunicação USB, firmware carregado e estado atual do chip sem alterar flash.
"""

import struct
import sys
from datetime import datetime, timezone

try:
    import usb.core
    import usb.util
except ImportError:
    print("Erro: pyusb não instalado.")
    print("Crie um venv e instale as dependências:")
    print("  python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt")
    sys.exit(1)

VENDOR_ID = 0x06CB
PRODUCT_ID = 0x0081

EP_CMD_OUT = 0x01
EP_CMD_IN = 0x81
EP_DATA_IN = 0x82
EP_INT_1 = 0x83
EP_INT_2 = 0x84


def parse_rom_info(data: bytes) -> None:
    print(f"\n[+] Resposta ROM_INFO ({len(data)} bytes):")
    print("    HEX:", data.hex(" "))

    if len(data) < 2:
        print("    [!] Resposta curta demais.")
        return

    status = struct.unpack_from("<H", data, 0)[0]
    print(f"    Status: 0x{status:04x} ({'OK' if status == 0 else 'NON-ZERO'})")

    # Layout Validity/Synaptics Metallica VFS75xx (38 bytes para ROM_INFO):
    # <H I I B B B B B B B B 6s ... B
    if len(data) >= 24:
        build_ts, build_num = struct.unpack_from("<II", data, 2)
        ver_major, ver_minor = data[10], data[11]
        target = data[12]
        product = data[13]
        silicon_rev = data[14]
        formal_rel = data[15]
        platform = data[16]
        patch = data[17]
        serial_raw = data[18:24]
        # Cada byte do serial no ROM_INFO vem com os nibbles invertidos em relação ao iSerial USB
        serial_decoded = "".join(f"{((b & 0x0F) << 4) | (b >> 4):02x}" for b in serial_raw)
        flags = data[24:37]
        device_state = data[37] if len(data) >= 38 else None

        ts_str = "inválido"
        if 1200000000 < build_ts < 2000000000:
            ts_str = datetime.fromtimestamp(build_ts, tz=timezone.utc).isoformat()

        print(f"    Build timestamp : {build_ts} ({ts_str})")
        print(f"    Build number    : {build_num}")
        print(f"    Firmware version: {ver_major}.{ver_minor}")
        print(f"    Target          : 0x{target:02x}")
        print(f"    Product ID byte : 0x{product:02x} ({'Metallica/VFS75xx' if product == 0x30 else 'desconhecido'})")
        print(f"    Silicon rev     : 0x{silicon_rev:02x}")
        print(f"    Formal release  : {formal_rel}")
        print(f"    Platform / Patch: 0x{platform:02x} / 0x{patch:02x}")
        print(f"    Serial (chip)   : {serial_decoded}")
        print(f"    Extra/Flags     : {flags.hex(' ')}")
        if device_state is not None:
            print(f"    Device state    : 0x{device_state:02x}")


def main() -> None:
    dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_ID)
    if dev is None:
        print(f"Erro: dispositivo {VENDOR_ID:04x}:{PRODUCT_ID:04x} não encontrado.")
        sys.exit(1)

    print(f"[+] Dispositivo encontrado: {VENDOR_ID:04x}:{PRODUCT_ID:04x} (Bus {dev.bus}, Addr {dev.address})")

    try:
        if dev.is_kernel_driver_active(0):
            print("[*] Desanexando kernel driver da interface 0...")
            dev.detach_kernel_driver(0)
    except (NotImplementedError, usb.core.USBError) as exc:
        print(f"[!] Aviso ao checar kernel driver: {exc}")

    try:
        dev.set_configuration()
    except usb.core.USBError as exc:
        print(f"Erro ao configurar dispositivo (verifique permissão udev / sudo): {exc}")
        sys.exit(1)

    try:
        serial = usb.util.get_string(dev, dev.iSerialNumber)
        print(f"[+] Serial USB: {serial}")
    except usb.core.USBError as exc:
        print(f"[!] Não foi possível ler iSerialNumber: {exc}")

    try:
        usb.util.claim_interface(dev, 0)
        # Comando 0x01 = GET_VERSION / ROM_INFO (somente leitura)
        print("[*] Enviando comando 0x01 (ROM_INFO) em EP 0x01...")
        written = dev.write(EP_CMD_OUT, b"\x01", timeout=2000)
        print(f"[+] Enviados {written} byte(s). Aguardando resposta em EP 0x81...")
        resp = bytes(dev.read(EP_CMD_IN, 64, timeout=2000))
        parse_rom_info(resp)
    except usb.core.USBError as exc:
        print(f"[!] Erro USB durante probe: {exc}")
    finally:
        usb.util.release_interface(dev, 0)
        usb.util.dispose_resources(dev)


if __name__ == "__main__":
    main()
