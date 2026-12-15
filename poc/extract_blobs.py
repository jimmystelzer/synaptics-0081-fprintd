#!/usr/bin/env python3
"""
Extrai os dois blobs de inicialização do Synaptics 06cb:0081 diretamente da
synaWudfBioUsb.dll (driver Lenovo f9y103af.exe v5.5.2613.1050) e gera blobs_81.py.
"""

import hashlib
from pathlib import Path

DLL_PATH = Path(__file__).resolve().parent.parent / "driver_extract/extracted/app/Source/synaWudfBioUsb.dll"
OUT_PATH = Path(__file__).resolve().parent / "blobs_81.py"

BLOB_1_OFFSET = 0x1898A0
BLOB_1_LEN = 484
BLOB_1_SHA256_PREFIX = "7071967a90f5a5ad"

BLOB_2_OFFSET = 0x189A90
BLOB_2_LEN = 11492
BLOB_2_SHA256_PREFIX = "86f331d912cb02d4"

BLOB_DB_WRITE_OFFSET = 0x18C780
BLOB_DB_WRITE_LEN = 2692

BLOB_CAPTURE_OFFSET = 0x185410
BLOB_CAPTURE_LEN = 6676


def main() -> None:
    if not DLL_PATH.exists():
        raise FileNotFoundError(f"DLL não encontrada em {DLL_PATH}")

    data = DLL_PATH.read_bytes()
    blob1 = data[BLOB_1_OFFSET : BLOB_1_OFFSET + BLOB_1_LEN]
    blob2 = data[BLOB_2_OFFSET : BLOB_2_OFFSET + BLOB_2_LEN]
    blob_db = data[BLOB_DB_WRITE_OFFSET : BLOB_DB_WRITE_OFFSET + BLOB_DB_WRITE_LEN]
    blob_cap = data[BLOB_CAPTURE_OFFSET : BLOB_CAPTURE_OFFSET + BLOB_CAPTURE_LEN]

    h1 = hashlib.sha256(blob1).hexdigest()
    h2 = hashlib.sha256(blob2).hexdigest()
    h3 = hashlib.sha256(blob_db).hexdigest()
    h4 = hashlib.sha256(blob_cap).hexdigest()

    assert h1.startswith(BLOB_1_SHA256_PREFIX), f"SHA-256 inesperado para BLOB_1: {h1}"
    assert h2.startswith(BLOB_2_SHA256_PREFIX), f"SHA-256 inesperado para BLOB_2: {h2}"
    assert blob_db[:4] == b"\x02\x00\x00\x01", f"Header inesperado em BLOB_DB_WRITE: {blob_db[:4].hex()}"
    assert blob_cap[:4] == b"\x02\x00\x00\x01", f"Header inesperado em BLOB_CAPTURE: {blob_cap[:4].hex()}"

    content = (
        '"""Blobs de inicialização, flash e captura extraídos de synaWudfBioUsb.dll para 06cb:0081."""\n\n'
        f"# Offset 0x{BLOB_1_OFFSET:x}, {BLOB_1_LEN} bytes, sha256={h1}\n"
        f"BLOB_INIT_1 = bytes.fromhex({blob1.hex()!r})\n\n"
        f"# Offset 0x{BLOB_2_OFFSET:x}, {BLOB_2_LEN} bytes, sha256={h2}\n"
        f"BLOB_INIT_2 = bytes.fromhex({blob2.hex()!r})\n\n"
        f"# Offset 0x{BLOB_DB_WRITE_OFFSET:x}, {BLOB_DB_WRITE_LEN} bytes, sha256={h3}\n"
        f"BLOB_DB_WRITE_ENABLE = bytes.fromhex({blob_db.hex()!r})\n\n"
        f"# Offset 0x{BLOB_CAPTURE_OFFSET:x}, {BLOB_CAPTURE_LEN} bytes, sha256={h4}\n"
        f"BLOB_CAPTURE_PATCH = bytes.fromhex({blob_cap.hex()!r})\n"
    )
    OUT_PATH.write_text(content, encoding="utf-8")
    print(f"[+] Gerado {OUT_PATH}")
    print(f"    BLOB_INIT_1         : {len(blob1)} bytes (sha256={h1[:16]}...)")
    print(f"    BLOB_INIT_2         : {len(blob2)} bytes (sha256={h2[:16]}...)")
    print(f"    BLOB_DB_WRITE_ENABLE: {len(blob_db)} bytes (sha256={h3[:16]}...)")
    print(f"    BLOB_CAPTURE_PATCH  : {len(blob_cap)} bytes (sha256={h4[:16]}...)")


if __name__ == "__main__":
    main()
