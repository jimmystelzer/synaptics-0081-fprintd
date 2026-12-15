#!/usr/bin/env python3
"""
Extrai os 4 blobs de inicialização/flash/captura para o Synaptics 06cb:0081
a partir de synaWudfBioUsb.dll (driver oficial Lenovo f9y103af.exe v5.5.2613.1050).

Uso:
  python3 extract_blobs.py <caminho/synaWudfBioUsb.dll> <caminho/blobs_81.py>
"""

import hashlib
import sys
from pathlib import Path

BLOBS = [
    ("BLOB_INIT_1", 0x1898A0, 484, "7071967a90f5a5ad"),
    ("BLOB_INIT_2", 0x189A90, 11492, "86f331d912cb02d4"),
    ("BLOB_DB_WRITE_ENABLE", 0x18C780, 2692, "9b65203b41fa355c"),
    ("BLOB_CAPTURE_PATCH", 0x185410, 6676, "dc756a70a518e83c"),
]


def main() -> None:
    if len(sys.argv) != 3:
        print(f"Uso: {sys.argv[0]} <synaWudfBioUsb.dll> <blobs_81.py>", file=sys.stderr)
        sys.exit(1)

    dll_path = Path(sys.argv[1])
    out_path = Path(sys.argv[2])
    data = dll_path.read_bytes()

    lines = ['"""Firmware/init blobs extracted from official Lenovo f9y103af.exe for 06cb:0081."""\n']
    for name, offset, length, expected_prefix in BLOBS:
        chunk = data[offset : offset + length]
        digest = hashlib.sha256(chunk).hexdigest()
        if not digest.startswith(expected_prefix):
            raise RuntimeError(f"Checksum inválido para {name}: {digest} (esperado prefixo {expected_prefix})")
        lines.append(f"# offset=0x{offset:x} len={length} sha256={digest}\n")
        lines.append(f"{name} = bytes.fromhex({chunk.hex()!r})\n\n")

    out_path.write_text("".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
