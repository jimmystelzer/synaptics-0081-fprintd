#!/usr/bin/env python3
"""
Analisador rápido de capturas usbmon (.pcapng) para o Synaptics 06cb:0081.

Usa tshark para extrair transferências Bulk/Interrupt, identifica comandos em texto claro
vs tráfego TLS (16 03 03 / 17 03 03 / 14 03 03) e resume a sequência do protocolo.

Uso:
  python3 analyze_pcap.py 01_init_20261215.pcapng [device_address]
"""

import shutil
import subprocess
import sys


def classify_payload(raw: bytes) -> str:
    if not raw:
        return "EMPTY"

    # Detecção básica de registros TLS 1.x (ContentType 0x14-0x17, Version 0x03 0x01..0x03)
    # Em sensores Validity/Synaptics, às vezes há 1-2 bytes de prefixo antes do registro TLS.
    for offset in (0, 1, 2):
        if len(raw) >= offset + 5:
            ct, maj, min_ = raw[offset], raw[offset + 1], raw[offset + 2]
            if ct in (0x14, 0x15, 0x16, 0x17) and maj == 0x03 and min_ in (0x01, 0x02, 0x03):
                names = {
                    0x14: "TLS ChangeCipherSpec",
                    0x15: "TLS Alert",
                    0x16: "TLS Handshake",
                    0x17: "TLS ApplicationData (CRIPTOGRAFADO)",
                }
                extra = ""
                if ct == 0x16 and len(raw) >= offset + 6:
                    hs_types = {
                        0x01: "ClientHello",
                        0x02: "ServerHello",
                        0x0B: "Certificate",
                        0x0C: "ServerKeyExchange",
                        0x0D: "CertificateRequest",
                        0x0E: "ServerHelloDone",
                        0x0F: "CertificateVerify",
                        0x10: "ClientKeyExchange",
                    }
                    hs = hs_types.get(raw[offset + 5], f"0x{raw[offset + 5]:02x}")
                    extra = f" [{hs}]"
                prefix_note = f" (offset +{offset})" if offset else ""
                return f"{names[ct]}{extra}{prefix_note}"

    cmd = raw[0]
    known_cmds = {
        0x01: "CMD_ROM_INFO / GET_VERSION",
        0x07: "CMD_FLASH_READ / INFO",
        0x19: "CMD_BOOTLOADER / FW_EXT?",
        0x3E: "CMD_INIT_STEP?",
        0x40: "CMD_TLS_DATA?",
        0x43: "CMD_READ_INFO?",
        0x44: "CMD_TLS_HANDSHAKE?",
        0x4E: "CMD_PARTITION_INFO?",
        0x50: "CMD_LED / STATE?",
    }
    return known_cmds.get(cmd, f"RAW cmd=0x{cmd:02x}")


def main() -> None:
    if len(sys.argv) < 2:
        print(f"Uso: {sys.argv[0]} <arquivo.pcapng> [usb_device_address]")
        sys.exit(1)

    pcap_path = sys.argv[1]
    dev_addr = sys.argv[2] if len(sys.argv) >= 3 else None

    if not shutil.which("tshark"):
        print("Erro: tshark não encontrado. Instale com: sudo pacman -S wireshark-cli")
        sys.exit(1)

    display_filter = "usb.capdata"
    if dev_addr:
        display_filter = f"usb.device_address == {dev_addr} && usb.capdata"

    cmd = [
        "tshark",
        "-r",
        pcap_path,
        "-Y",
        display_filter,
        "-T",
        "fields",
        "-e",
        "frame.number",
        "-e",
        "frame.time_relative",
        "-e",
        "usb.device_address",
        "-e",
        "usb.endpoint_address",
        "-e",
        "usb.transfer_type",
        "-e",
        "usb.capdata",
    ]

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        print("Erro ao executar tshark:", proc.stderr)
        sys.exit(proc.returncode)

    lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        print("Nenhum pacote com usb.capdata encontrado (verifique o usb_device_address).")
        return

    print(f"{'FRAME':>6} {'TIME(s)':>9} {'ADDR':>4} {'EP':>6} {'LEN':>5}  {'TAG / PREVIEW'}")
    print("-" * 95)

    tls_encrypted_count = 0
    for line in lines:
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        frame, t_rel, addr, ep, _ttype, cap_hex = parts[:6]
        hex_clean = cap_hex.replace(":", "").strip()
        if not hex_clean:
            continue
        raw = bytes.fromhex(hex_clean)
        tag = classify_payload(raw)
        if "CRIPTOGRAFADO" in tag:
            tls_encrypted_count += 1
        direction = "HOST->DEV" if ep in ("0x01", "0x02", "0x00") else "DEV->HOST"
        preview = raw[:24].hex(" ")
        if len(raw) > 24:
            preview += " ..."
        print(f"{frame:>6} {float(t_rel):>9.4f} {addr:>4} {ep:>6} {len(raw):>5}  [{direction}] {tag} | {preview}")

    print("-" * 95)
    print(f"Total de pacotes com payload: {len(lines)}")
    print(f"Pacotes TLS ApplicationData (criptografados): {tls_encrypted_count}")


if __name__ == "__main__":
    main()
