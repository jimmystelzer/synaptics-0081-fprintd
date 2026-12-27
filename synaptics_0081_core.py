#!/usr/bin/env python3
"""
Standalone engine of the Synaptics 06cb:0081 driver (sensor types 0x0c6d and 0x00b5).
Contém transporte USB, TLS 1.2 (0xc005), calibração analógica 0x00b5 (112x112),
detecção de toque com cancelamento imediato e matching geométrico SIFT + RANSAC.
"""

import hashlib
import hmac
import json
import logging
import os
import shutil
import struct
import threading
import time
from pathlib import Path
from typing import Callable, Optional

import cv2
import numpy as np
import usb.core
import usb.util
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import blobs_81
import blobs_0c6d
import enclave_0c6d

# Sensor variant. Both report USB 06cb:0081 and ROM 6.7 build 164.
#   "0c6d" (default): 57K0 FM-3297-005, shipped with Lenovo's SGX driver package.
#          Needs the newer init blobs and capture program from its own Windows driver,
#          the enclave's root key and a signed partition table in 0x4f, and a sensor
#          reboot between provisioning and the first flash write.
#   "00b5": 57K0 FM-3297-004 (Yoga 520-14IKB), the variant this driver was written for.
VARIANT = os.environ.get("SYNAPTICS_0081_VARIANT", "0c6d").lower()
if VARIANT not in ("0c6d", "00b5"):
    raise RuntimeError(f"SYNAPTICS_0081_VARIANT must be 0c6d or 00b5, not {VARIANT!r}")
if VARIANT == "0c6d":
    BLOB_INIT_1, BLOB_INIT_2 = blobs_0c6d.BLOB_INIT_1, blobs_0c6d.BLOB_INIT_2
else:
    BLOB_INIT_1, BLOB_INIT_2 = blobs_81.BLOB_INIT_1, blobs_81.BLOB_INIT_2

LOG = logging.getLogger("synaptics_0081")

VENDOR_ID = 0x06CB
PRODUCT_ID = 0x0081
BACKEND = default_backend()

# Constantes criptográficas Validity/Synaptics (ROM 6.7 build 164 product 0x30)
PASSWORD_HARDCODED = bytes.fromhex("717cd72d0962bc4a2846138dbb2c24192512a76407065f383846139d4bec2033")
GWK_SIGN_HARDCODED = bytes.fromhex("3a4c76b76a97981d1274247e166610e77f4d9c9d07d3c728e532916bdd28b454")
CRT_HARDCODED = bytes.fromhex(
    "170000000001000001000000fcffffffffffffffffffffff00000000000000000000000001000000fffff"
    "fff0000000000000000000000000000000000000000000000000000000000000000000000004b60d2273e"
    "3cce3bf6b053ccb0061d65bc86987655bdebb3e7933aaad835c65a0000000000000000000000000000000"
    "0000000000000000000000000000000000000000096c298d84539a1f4a033eb2d817d0377f240a463e5e6"
    "bcf847422ce1f2d1176b00000000000000000000000000000000000000000000000000000000000000000"
    "0000000f551bf376840b6cbce5e316b5733ce2b169e0f7c4aebe78e9b7f1afee242e34f00000000000000"
    "000000000000000000000000000000000000000000512563fcc2cab9f3849e17a7adfae6bcfffffffffff"
    "fffff00000000ffffffff0000000000000000000000000000000000000000000000000000000000000000"
    "00000000ffffffffffffffffffffffff00000000000000000000000001000000ffffffff0000000000000"
    "00000000000000000000000000000000000000000000000000000000000"
)
FWPUB = ec.EllipticCurvePublicNumbers(
    0xF727653B4E16CE0665A6894D7F3A30D7D0A0BE310D1292A743671FDF69F6A8D3,
    0xA85538F8B6BEC50D6EEF8BD5F4D07A886243C58B2393948DF761A84721A6CA94,
    ec.SECP256R1(),
).public_key(BACKEND)

# Parâmetros do sensor 0x00b5 (57K0 FM-3297-004, 112x112)
SENSOR_WIDTH = 112
SENSOR_HEIGHT = 112
BYTES_PER_LINE = 120
REPEAT_MULTIPLIER = 2
KEY_CALIB_LINE = 0x38
CALIB_BLOB_00B5 = bytes.fromhex(
    "9b9a999796959392918f8e8d8b8a898786858382817f7e7d7b7a797776757372716f6e6d6b6a69676665"
    "6362615f5e5d5b5a595756555251504e4d4c4a49484645444241403e3d3c3a39383635343231302e2d2c"
    "2a29282625242221201e1d1c1a19181615141211100e0d0c0a090806"
)
CAPTURE_PROG_00B5 = bytes.fromhex(
    "230000002000080000200080000001003200740000000080202004002420000050207736282001003020"
    "01003c208000082138000c210000482106004c210000582000005c20000060200000682005006c200149"
    "70200141742001887820018084202000942001809c200902a0200b19b4200300b8203b04bc201400c020"
    "0200c4200100c82002003300100000000080cc200000f503d0200000a1013200440000000080dc20e803"
    "e0206401e420d002e8200001f0200500f8200500fc200000b8203a000008040014080000080800000808"
    "00001408300008080000140831001c081a0032000c0000000080501101004c111e003400780100000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "00000000000000000000000000000000000000000000000010231710231710231610231610231601"
    "06635205001025010100000007c8078c06ff00004f80006d0300280307030990098db00b90880991858e"
    "08c1810b9190910ac1b8928a0993878a890b9388898908c88191890ac8889289099a818a890b9a888989"
    "08d08191890ad08892890802818a095a810a0288890b5a8808d98189890ad9908989095e8289890b5e88"
    "898908e18189890ae190898909648289890b648889096e8108e981890b6e880ae99091b9096f828a8f0b"
    "6f88918908f0818a890af090898909768289910b76b8918a08f88792910af8888a92097c81898a0b7c09"
    "018089890b01888991097f8189920b7f09088089920b088889920c07030307200402000000002f000400"
    "7000000029000400700000003500040080000000"
)

# Capture program for this laptop's sensor type 0x0c6d (57K0 FM-3297-005),
# from its own Windows driver (synaWudfBioUsb.dll 5.5.2818.1050). Differs from
# the 0x00b5 one in two operands of one instruction in chunk 0x34.
CAPTURE_PROG_0C6D = bytes.fromhex(
    "230000002000080000200080000001003200740000000080202004002420000050207736282001003020"
    "01003c208000082138000c210000482106004c210000582000005c20000060200000682005006c200149"
    "70200141742001887820018084202000942001809c200902a0200b19b4200300b8203b04bc201400c020"
    "0200c4200100c82002003300100000000080cc200000f503d0200000a1013200440000000080dc20e803"
    "e0206401e420d002e8200001f0200500f8200500fc200000b8203a000008040014080000080800000808"
    "00001408300008080000140831001c081a0032000c0000000080501101004c111e003400780100000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "000000000000000000000000000000000000000000000000102317102317102316102316102316010650"
    "5206001025010100000007c8078c06ff00004f80006d0300280307030990098db00b90880991858e08c1"
    "810b9190910ac1b8928a0993878a890b9388898908c88191890ac8889289099a818a890b9a88898908d0"
    "8191890ad08892890802818a095a810a0288890b5a8808d98189890ad9908989095e8289890b5e888989"
    "08e18189890ae190898909648289890b648889096e8108e981890b6e880ae99091b9096f828a8f0b6f88"
    "918908f0818a890af090898909768289910b76b8918a08f88792910af8888a92097c81898a0b7c090180"
    "89890b01888991097f8189920b7f09088089920b088889920c07030307200402000000002f0004007000"
    "000029000400700000003500040080000000"
)
CAPTURE_PROG = CAPTURE_PROG_0C6D if VARIANT == "0c6d" else CAPTURE_PROG_00B5

FLASH_LAYOUT_0081 = [
    (1, 4, 7, 0x00001000, 0x00001000),
    (2, 1, 2, 0x00002000, 0x0003E000),
    (5, 5, 3, 0x00040000, 0x00008000),
    (6, 6, 3, 0x00048000, 0x00008000),
    (4, 3, 5, 0x00050000, 0x000B0000),
]

VALID_FINGERS = {
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
}


class OperationCancelled(Exception):
    pass


def prf(secret: bytes, seed: bytes, length: int) -> bytes:
    n = (length + 0x1F) // 0x20
    res = b""
    a = hmac.new(secret, seed, hashlib.sha256).digest()
    for _ in range(n):
        res += hmac.new(secret, a + seed, hashlib.sha256).digest()
        a = hmac.new(secret, a, hashlib.sha256).digest()
    return res[:length]


def hs_key() -> int:
    key = PASSWORD_HARDCODED[:0x10]
    seed = PASSWORD_HARDCODED[0x10:] + b"\xaa\xaa"
    raw = prf(key, b"HS_KEY_PAIR_GEN" + seed, 0x20)
    return int.from_bytes(raw, "little")


def assert_status(rsp: bytes, ctx: str = "") -> bytes:
    if len(rsp) < 2:
        raise RuntimeError(f"Short USB reply ({ctx}): {rsp.hex()}")
    err = struct.unpack_from("<H", rsp, 0)[0]
    if err != 0:
        raise RuntimeError(f"Sensor error ({ctx}): 0x{err:04x}")
    return rsp


# --- Decodificador mínimo de timeslot/chunks para cmd 0x02 ---

def _split_chunks(b: bytes) -> list[list]:
    out = []
    pos = 0
    while pos < len(b):
        typ, sz = struct.unpack_from("<HH", b, pos)
        pos += 4
        out.append([typ, b[pos : pos + sz]])
        pos += sz
    return out


def _merge_chunks(cs: list[list]) -> bytes:
    return b"".join(struct.pack("<HH", k, len(v)) + v for k, v in cs)


def _decode_insn(b: bytes):
    op0 = b[0]
    if op0 in (0, 1, 2, 3, 4):
        return op0, 1
    if op0 in (5, 6, 7):
        return op0, 2, b[1]
    if (op0 & 0xFE) == 8:
        return 8, 2, ((op0 & 1) << 8) | b[1]
    if (op0 & 0xFE) == 0xA:
        return 9, 2, ((op0 & 1) << 8) | b[1]
    if (op0 & 0xFC) == 0xC:
        return 10, 1, op0 & 3
    if (op0 & 0xF8) == 0x10:
        return 11, 3, op0 & 7, b[1] << 2, 0x100 if b[2] == 0 else b[2]
    if (op0 & 0xE0) == 0x20:
        return 12, 1, op0 & 0x1F
    if (op0 & 0xC0) == 0x40:
        return 13, 3, (op0 & 0x3F) * 4 + 0x80002000, b[1] | (b[2] << 8)
    if (op0 & 0xC0) == 0x80:
        return 14, 1, (op0 & 0x38) >> 3, op0 & 7
    if (op0 & 0xC0) == 0xC0:
        return 15, 2, (op0 & 0x38) >> 3, op0 & 7, 0x100 if b[1] == 0 else b[1]
    raise RuntimeError(f"Unknown timeslot instruction: 0x{op0:02x}")


def _find_nth_insn(b: bytes, opcode: int, n: int) -> int:
    pc = 0
    while pc < len(b):
        op, sz, *_ = _decode_insn(b[pc:])
        if op == opcode:
            n -= 1
            if n == 0:
                return pc
        pc += sz
    raise RuntimeError(f"Opcode {opcode} not found in the timeslot table")


def _find_nth_regwrite(b: bytes, reg_addr: int, n: int) -> int:
    pc = 0
    while pc < len(b):
        op, sz, *args = _decode_insn(b[pc:])
        if op == 13 and args[0] == reg_addr:
            n -= 1
            if n == 0:
                return pc
        pc += sz
    raise RuntimeError(f"Register write 0x{reg_addr:08x} not found in the timeslot table")


def _bitpack(b: bytes) -> tuple[int, int, bytes]:
    m = min(b)
    x = max(b) - m
    u = 0
    while x > 0:
        x >>= 1
        u += 1
    if u == 0:
        u = 1
    bits = [bin(i - m + 0x100)[-u:] for i in b]
    val = int("".join(bits[::-1]), 2)
    packed = val.to_bytes((u * len(b) + 7) // 8, "little")
    return u, m, packed


def _clip_s8(x: int) -> int:
    return max(-128, min(127, x)) & 0xFF


def _scale_cal(x: int) -> int:
    return _clip_s8(int((x - 0x80) * 10 / 0x22))


def _add_s8(a: int, b: int) -> int:
    sa = a - 256 if a >= 128 else a
    sb = b - 256 if b >= 128 else b
    return _clip_s8(sa + sb)


class UsbTransport:
    def __init__(self) -> None:
        self.dev = None
        self._stale = None  # (bus, address, deadline) of a device that is rebooting

    @staticmethod
    def is_present() -> bool:
        return usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_ID) is not None

    def mark_rebooting(self) -> None:
        """Call after a reboot command: open() then waits for the sensor to re-enumerate.

        The old USB device stays visible for a few ms after the command. The deadline
        covers the case where the sensor did not actually reboot.
        """
        if self.dev is not None:
            self._stale = (self.dev.bus, self.dev.address, time.monotonic() + 3.0)

    def _is_stale(self, dev) -> bool:
        if self._stale is None:
            return False
        bus, address, deadline = self._stale
        return (dev.bus, dev.address) == (bus, address) and time.monotonic() < deadline

    def open(self, retries: int = 50, delay: float = 0.1) -> None:
        last_error = None
        for _ in range(retries):
            dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_ID)
            if dev is not None and not self._is_stale(dev):
                self.dev = dev
                self.dev.default_timeout = 10000
                try:
                    if self.dev.is_kernel_driver_active(0):
                        self.dev.detach_kernel_driver(0)
                except (NotImplementedError, usb.core.USBError):
                    pass
                try:
                    self.dev.set_configuration()
                    self._stale = None
                    return
                except usb.core.USBError as exc:  # vanished while opening; look again
                    last_error = exc
                    self.close()
            time.sleep(delay)
        if last_error is not None:
            raise last_error
        raise RuntimeError("Synaptics 06cb:0081 fingerprint reader not found.")

    def close(self) -> None:
        if self.dev is not None:
            try:
                usb.util.dispose_resources(self.dev)
            except Exception:
                pass
            self.dev = None

    def cmd(self, payload: bytes) -> bytes:
        assert self.dev is not None
        self.dev.write(0x01, payload)
        return bytes(self.dev.read(0x81, 128 * 1024))

    def read_82(self, timeout: int = 8000) -> bytes:
        assert self.dev is not None
        return bytes(self.dev.read(0x82, 1024 * 1024, timeout=timeout))


class TlsChannel:
    def __init__(self, usb_dev: UsbTransport, host_key_file: Path) -> None:
        self.usb = usb_dev
        self.host_key_file = host_key_file
        self.secure_rx = False
        self.secure_tx = False
        self.tls_cert = b""
        self.ecdh_blob = b""
        self.priv_blob = b""
        self.ecdh_q = None
        self.priv_key = None

        prod, ser = self._load_or_create_host_id()
        hw_key = prod.encode("ascii") + b"\x00" + ser.encode("ascii") + b"\x00"
        self.psk_encryption_key = prf(PASSWORD_HARDCODED, b"GWK" + hw_key, 0x20)
        self.psk_validation_key = prf(self.psk_encryption_key, b"GWK_SIGN" + GWK_SIGN_HARDCODED, 0x20)

    def _load_or_create_host_id(self) -> tuple[str, str]:
        if self.host_key_file.exists():
            data = json.loads(self.host_key_file.read_text(encoding="utf-8"))
            return data["product_name"], data["serial_number"]
        self.host_key_file.parent.mkdir(parents=True, exist_ok=True)
        data = {"product_name": "Yoga520-Linux-PoC", "serial_number": os.urandom(16).hex()}
        self.host_key_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.chmod(self.host_key_file, 0o600)
        return data["product_name"], data["serial_number"]

    def reset_state(self) -> None:
        self.secure_rx = False
        self.secure_tx = False

    def cmd(self, payload: bytes) -> bytes:
        if self.secure_rx and self.secure_tx:
            return self.app(payload)
        return self.usb.cmd(payload)

    def app(self, payload: bytes) -> bytes:
        return self._parse_tls_response(self.usb.cmd(self._make_app_data(payload)))

    def encrypt_priv_blob(self, client_private: int, client_public) -> bytes:
        m = (
            client_public.x.to_bytes(32, "little")
            + client_public.y.to_bytes(32, "little")
            + client_private.to_bytes(32, "little")
        )
        pad_len = 16 - (len(m) % 16)
        m += bytes([pad_len]) * pad_len
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(self.psk_encryption_key), modes.CBC(iv), backend=BACKEND).encryptor()
        c = iv + enc.update(m) + enc.finalize()
        sig = hmac.new(self.psk_validation_key, c, hashlib.sha256).digest()
        return b"\x02" + c + sig

    def handle_priv(self, body: bytes) -> None:
        self.priv_blob = body
        if body[0] != 2:
            raise RuntimeError("Sensor is not paired with this host (unexpected key prefix); run synaptics-0081-setup pair.")
        c, mac = body[1:-32], body[-32:]
        if mac != hmac.new(self.psk_validation_key, c, hashlib.sha256).digest():
            raise RuntimeError("HMAC check of the stored private key failed; run synaptics-0081-setup pair.")
        iv, ct = c[:16], c[16:]
        dec = Cipher(algorithms.AES(self.psk_encryption_key), modes.CBC(iv), backend=BACKEND).decryptor()
        m = dec.update(ct) + dec.finalize()
        m = m[:-m[-1]]
        d = int.from_bytes(m[64:96], "little")
        self.priv_key = ec.derive_private_key(d, ec.SECP256R1(), backend=BACKEND)

    def handle_ecdh(self, body: bytes) -> None:
        self.ecdh_blob = body
        key, sig_part = body[:0x90], body[0x90:]
        x = int.from_bytes(key[0x08:0x28], "little")
        y = int.from_bytes(key[0x4C:0x6C], "little")
        self.ecdh_q = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key(BACKEND)
        sig_len = struct.unpack_from("<L", sig_part, 0)[0]
        FWPUB.verify(sig_part[4 : 4 + sig_len], key, ec.ECDSA(hashes.SHA256()))

    def parse_tls_flash(self, reply: bytes) -> None:
        pos = 0
        while pos + 36 <= len(reply):
            blk_id, sz = struct.unpack_from("<HH", reply, pos)
            if blk_id == 0xFFFF:
                break
            expected_hash = reply[pos + 4 : pos + 36]
            body = reply[pos + 36 : pos + 36 + sz]
            pos += 36 + sz
            if hashlib.sha256(body).digest() != expected_hash:
                raise RuntimeError(f"Invalid hash in TLS block 0x{blk_id:04x}")
            if blk_id == 3:
                self.tls_cert = body
            elif blk_id == 4:
                self.handle_priv(body)
            elif blk_id == 6:
                self.handle_ecdh(body)
        if not self.tls_cert or self.priv_key is None or self.ecdh_q is None:
            raise RuntimeError("Partition 1 holds no valid TLS credentials; run synaptics-0081-setup pair.")

    def make_tls_flash(self) -> bytes:
        def blk(bid: int, body: bytes) -> bytes:
            return struct.pack("<HH", bid, len(body)) + hashlib.sha256(body).digest() + body

        b = (
            blk(0, b"\x00")
            + blk(4, self.priv_blob)
            + blk(3, self.tls_cert)
            + blk(5, CRT_HARDCODED)
            + blk(1, b"\x00" * 0x100)
            + blk(2, b"\x00" * 0x100)
            + blk(6, self.ecdh_blob)
        )
        return b + b"\xff" * (0x1000 - len(b))

    @staticmethod
    def _w2(b: bytes) -> bytes:
        return struct.pack(">H", len(b)) + b

    @staticmethod
    def _w3(b: bytes) -> bytes:
        return struct.pack(">BH", len(b) >> 16, len(b) & 0xFFFF) + b

    @staticmethod
    def _pad_tls(b: bytes) -> bytes:
        l = 16 - (len(b) % 16)
        return b + bytes([l - 1]) * l

    @staticmethod
    def _unpad_tls(b: bytes) -> bytes:
        return b[: -1 - b[-1]]

    def _neg_hdr(self, t: int, b: bytes) -> bytes:
        pkt = bytes([t]) + self._w3(b)
        self.handshake_hash.update(pkt)
        return pkt

    def _encrypt(self, b: bytes) -> bytes:
        iv = os.urandom(16)
        enc = Cipher(algorithms.AES(self.encryption_key), modes.CBC(iv), backend=BACKEND).encryptor()
        return iv + enc.update(self._pad_tls(b)) + enc.finalize()

    def _decrypt(self, c: bytes) -> bytes:
        iv, ct = c[:16], c[16:]
        dec = Cipher(algorithms.AES(self.decryption_key), modes.CBC(iv), backend=BACKEND).decryptor()
        return self._unpad_tls(dec.update(ct) + dec.finalize())

    def _sign(self, t: int, b: bytes) -> bytes:
        hdr = struct.pack(">BBBH", t, 3, 3, len(b))
        return b + hmac.new(self.sign_key, hdr + b, hashlib.sha256).digest()

    def _validate(self, t: int, b: bytes) -> bytes:
        body, mac = b[:-32], b[-32:]
        hdr = struct.pack(">BBBH", t, 3, 3, len(body))
        if hmac.new(self.validation_key, hdr + body, hashlib.sha256).digest() != mac:
            raise RuntimeError("Invalid TLS HMAC")
        return body

    def _make_handshake_rec(self, b: bytes) -> bytes:
        if self.secure_tx:
            b = self._encrypt(self._sign(0x16, b))
        return b"\x16\x03\x03" + self._w2(b)

    def _make_app_data(self, b: bytes) -> bytes:
        return b"\x17\x03\x03" + self._w2(self._encrypt(self._sign(0x17, b)))

    def open(self) -> None:
        self.reset_state()
        self.handshake_hash = hashlib.sha256()

        self.client_random = os.urandom(32)
        suites = struct.pack(">HHH", 0xC005, 0x003D, 0x008D)
        exts = struct.pack(">HHH", 0x0004, 2, 0x0017) + struct.pack(">HH", 0x000B, 2) + b"\x01\x00"
        ch = (
            b"\x03\x03"
            + self.client_random
            + b"\x07"
            + b"\x00" * 7
            + self._w2(suites)
            + b"\x00"
            + struct.pack(">H", len(exts) - 2)
            + exts
        )
        rsp = self.usb.cmd(b"\x44\x00\x00\x00" + self._make_handshake_rec(self._neg_hdr(0x01, ch)))
        self._parse_tls_response(rsp)

        ephem = ec.generate_private_key(ec.SECP256R1(), BACKEND)
        ephem_pub = ephem.private_numbers().public_numbers
        pre_master = ephem.exchange(ec.ECDH(), self.ecdh_q)
        seed = self.client_random + self.server_random
        self.master_secret = prf(pre_master, b"master secret" + seed, 0x30)
        kb = prf(self.master_secret, b"key expansion" + seed, 0x120)
        self.sign_key = kb[0x00:0x20]
        self.validation_key = kb[0x20:0x40]
        self.encryption_key = kb[0x40:0x60]
        self.decryption_key = kb[0x60:0x80]

        cert_body = (
            struct.pack(">BH", 0, len(self.tls_cert))
            + struct.pack(">BH", 0, len(self.tls_cert))
            + b"\xac\x16"
            + self.tls_cert
        )
        pkt_certs = self._neg_hdr(0x0B, cert_body)
        pkt_kex = self._neg_hdr(0x10, b"\x04" + ephem_pub.x.to_bytes(32, "big") + ephem_pub.y.to_bytes(32, "big"))
        sig = self.priv_key.sign(self.handshake_hash.copy().digest(), ec.ECDSA(Prehashed(hashes.SHA256())))
        pkt_verify = self._neg_hdr(0x0F, sig)

        self.secure_tx = True
        fin_vd = prf(self.master_secret, b"client finished" + self.handshake_hash.copy().digest(), 0x0C)
        pkt_fin = b"\x14" + self._w3(fin_vd)

        msg = (
            b"\x44\x00\x00\x00"
            + b"\x16\x03\x03"
            + self._w2(pkt_certs + pkt_kex + pkt_verify)
            + b"\x14\x03\x03\x00\x01\x01"
            + self._make_handshake_rec(pkt_fin)
        )
        self._parse_tls_response(self.usb.cmd(msg))

    def _parse_tls_response(self, rsp: bytes) -> bytes:
        app_data = b""
        while rsp:
            t, mj, mn, sz = struct.unpack_from(">BBBH", rsp, 0)
            pkt, rsp = rsp[5 : 5 + sz], rsp[5 + sz :]
            if mj != 3 or mn != 3:
                raise RuntimeError(f"Unexpected TLS version: {mj}.{mn}")
            if t == 0x16:
                self._handle_handshake(pkt)
            elif t == 0x14:
                self.secure_rx = True
            elif t == 0x17:
                app_data += self._validate(0x17, self._decrypt(pkt))
            else:
                raise RuntimeError(f"Unknown TLS record: 0x{t:02x}")
        return app_data

    def _handle_handshake(self, hs: bytes) -> None:
        if self.secure_rx:
            hs = self._validate(0x16, self._decrypt(hs))
        while hs:
            t = hs[0]
            l = (hs[1] << 16) | (hs[2] << 8) | hs[3]
            body = hs[4 : 4 + l]
            hdr = hs[:4]
            hs = hs[4 + l :]
            if t == 0x02:
                self.server_random = body[2:34]
                sid_len = body[34]
                suite = struct.unpack_from(">H", body, 35 + sid_len)[0]
                if suite != 0xC005:
                    raise RuntimeError(f"Unexpected cipher suite: 0x{suite:04x}")
            elif t in (0x0D, 0x0E):
                pass
            elif t == 0x14:
                expected = prf(self.master_secret, b"server finished" + self.handshake_hash.copy().digest(), 0x0C)
                if body != expected:
                    raise RuntimeError("Invalid Server Finished")
            self.handshake_hash.update(hdr + body)


class Synaptics0081Engine:
    """Per-user fingerprint engine used by the fprintd-compatible daemon."""

    ENROLL_STAGES = 8
    MATCH_MIN_INLIERS = 13  # Dedo errado ~0-5, dedo certo ~20-60+

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        self.data_dir = Path(data_dir or os.environ.get("SYNAPTICS_0081_DATA_DIR", "/var/lib/synaptics-0081"))
        self.host_key_file = self.data_dir / "host_key.json"
        self.calib_file = self.data_dir / "calib_0081.bin"
        self.users_dir = self.data_dir / "users"
        self._hw_lock = threading.Lock()
        self.usb = UsbTransport()
        self.tls = TlsChannel(self.usb, self.host_key_file)

    def is_device_present(self) -> bool:
        if self._hw_lock.locked():
            return True
        return UsbTransport.is_present()

    # --- Gerenciamento de banco por usuário ---

    def _user_dir(self, username: str) -> Path:
        safe = "".join(c for c in username if c.isalnum() or c in ("-", "_", "."))
        if not safe or safe in (".", ".."):
            raise ValueError(f"Invalid user name: {username!r}")
        return self.users_dir / safe

    def list_enrolled(self, username: str) -> list[str]:
        udir = self._user_dir(username)
        if not udir.exists():
            return []
        fingers = []
        for f in sorted(udir.glob("*.npz")):
            if f.stem in VALID_FINGERS:
                fingers.append(f.stem)
        return fingers

    def delete_finger(self, username: str, finger: str) -> bool:
        p = self._user_dir(username) / f"{finger}.npz"
        if p.exists():
            p.unlink()
            return True
        return False

    def delete_all_fingers(self, username: str) -> None:
        udir = self._user_dir(username)
        if udir.exists():
            shutil.rmtree(udir)

    # --- Sessão TLS + Captura ---

    def _open_tls_session(self) -> tuple[bytes, int, bytes]:
        """Abre USB + TLS 1.2 + carrega BLOB_CAPTURE_PATCH e retorna (cmd02, lpf, bg_px)."""
        calib_data, bg_px = self._load_calibration()
        if not calib_data or not bg_px:
            raise RuntimeError(f"No calibration at {self.calib_file}; run synaptics-0081-setup calibrate")

        self.usb.open()
        try:
            assert_status(self.usb.cmd(b"\x01"), "ROM_INFO")
            assert_status(self.usb.cmd(b"\x19"), "CMD_19")
            self.usb.cmd(b"\x43\x02")
            assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_1), "BLOB_INIT_1")

            # Lê Partição 1 (certificados + chave privada protegida)
            rsp_p1 = assert_status(self.usb.cmd(struct.pack("<BBBHLL", 0x40, 1, 1, 0, 0, 0x1000)), "READ_P1")
            sz = struct.unpack_from("<L", rsp_p1, 2)[0]
            self.tls.parse_tls_flash(rsp_p1[8 : 8 + sz])
            self.tls.open()

            # Lê factory calibration bits (tag 0x0e00, subtag 3)
            rsp_6f = assert_status(self.tls.cmd(struct.pack("<BHHL", 0x6F, 0x0E00, 0, 0)), "FACTORY_BITS")
            body = rsp_6f[2:]
            _, entries = struct.unpack_from("<LL", body, 0)
            pos = 8
            factory_cal = b""
            for _ in range(entries):
                _, l, _, subtag, _ = struct.unpack_from("<LHHHH", body, pos)
                pos += 12
                if subtag == 3:
                    factory_cal = body[pos + 4 : pos + l]
                    break
                pos += l
            if not factory_cal:
                raise RuntimeError("Factory calibration bits (subtag 3) not found")

            assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_CAPTURE_PATCH), "BLOB_CAPTURE_PATCH")
            cmd02, lpf = self._build_cmd_02(factory_cal, calib_data=calib_data, num_frames=3)
            return cmd02, lpf, bg_px
        except Exception:
            self._close_tls_session()
            raise

    def _close_tls_session(self) -> None:
        if self.usb.dev is not None:
            try:
                self.tls.cmd(b"\x05\x02\x00")
            except Exception:
                pass
            self.tls.reset_state()
            self.usb.mark_rebooting()
            self.usb.close()

    def _load_calibration(self) -> tuple[bytes, bytes]:
        if not self.calib_file.exists():
            return b"", b""
        data = self.calib_file.read_bytes()
        cal_len, bg_len = struct.unpack_from("<II", data, 0)
        return data[8 : 8 + cal_len], data[8 + cal_len : 8 + cal_len + bg_len]

    @staticmethod
    def _average_frame(raw: bytes, lpf: int) -> bytes:
        frame_size = lpf * BYTES_PER_LINE
        if len(raw) < frame_size * 2:
            raise RuntimeError(f"Truncated USB frame: {len(raw)} bytes")
        frame = raw[frame_size : frame_size * 2]
        interleave = lpf // SENSOR_HEIGHT
        out = []
        for y in range(SENSOR_HEIGHT):
            acc = [0] * BYTES_PER_LINE
            for k in range(interleave):
                off = (y * interleave + k) * BYTES_PER_LINE
                for x in range(BYTES_PER_LINE):
                    acc[x] += frame[off + x]
            out.append(bytes(v // interleave for v in acc))
        return b"".join(out)

    @staticmethod
    def _extract_pixels(averaged: bytes) -> bytes:
        return b"".join(averaged[y * BYTES_PER_LINE + 8 : y * BYTES_PER_LINE + 8 + SENSOR_WIDTH] for y in range(SENSOR_HEIGHT))

    @staticmethod
    def _build_cmd_02(factory_cal: bytes, calib_data: bytes = b"", num_frames: int = 3) -> tuple[bytes, int]:
        chunks = _split_chunks(CAPTURE_PROG)
        lines_2d = [struct.unpack("<L", v)[0] for k, v in chunks if k == 0x2F][0]
        lpf = lines_2d * REPEAT_MULTIPLIER

        if calib_data:
            bpl_cal = len(calib_data) // SENSOR_HEIGHT
            kl_off = 8 + bpl_cal * KEY_CALIB_LINE
            key_line = bytes(i - 1 if i == 5 else i for i in calib_data[kl_off : kl_off + SENSOR_WIDTH])
        else:
            key_line = b"\x00" * SENSOR_WIDTH

        tst = b""
        for c in chunks:
            if c[0] == 0x34:
                b = bytearray(c[1])
                i = 0
                while i + 3 < len(b):
                    if (b[i] & 0xF8) == 0x10:
                        if b[i + 2] > 1:
                            b[i + 2] *= REPEAT_MULTIPLIER
                            b[i + 1] += 1
                        i += 3
                        continue
                    if b[i] == 0:
                        i += 1
                        continue
                    if b[i] == 7:
                        i += 2
                        continue
                    break
                tst = bytes(b)
                c[1] = key_line + tst[SENSOR_WIDTH:]

        chunks.append([0x17, b""])
        chunks.append([0x44, struct.pack("<L", 1)])

        lines_hdr = []
        inline_data = []
        transform_parts = []

        pc1 = _find_nth_insn(tst, 6, 2)
        f1 = (pc1 + 1) | (2 << 0x14) | 0x07000000
        d1 = CALIB_BLOB_00B5
        if len(d1) % 4:
            d1 += b"\x00" * (4 - len(d1) % 4)
        lines_hdr.append((0xFF, f1))
        transform_parts.append(struct.pack("<BBH", 0x0F, 0, 0) + d1)

        pc2 = _find_nth_regwrite(tst, 0x8000203C, 1)
        f2 = (pc2 + 1) | (3 << 0x14) | 0x07000000
        u, m, d2 = _bitpack(factory_cal)
        v0_2 = (u - 1) | 8
        if len(d2) % 4:
            d2 += b"\x00" * (4 - len(d2) % 4)
        lines_hdr.append((0xFF, f2))
        transform_parts.append(struct.pack("<BBH", v0_2, m, 0) + d2)

        if calib_data:
            bpl_cal = len(calib_data) // SENSOR_HEIGHT
            for col in range(0, SENSOR_WIDTH, 4):
                col_bytes = bytearray()
                for row in range(SENSOR_HEIGHT):
                    p = 8 + row * bpl_cal + col
                    col_bytes.extend(calib_data[p : p + 4])
                lines_hdr.append((0xFFFFFFFF, col | (0x85 << 24)))
                inline_data.append(bytes(col_bytes))

        line_update = struct.pack("<L", len(lines_hdr))
        line_update += b"".join(struct.pack("<LL", mask, flg) for mask, flg in lines_hdr)
        line_update += b"".join(inline_data)
        chunks.append([0x30, line_update])
        chunks.append([0x43, b"".join(transform_parts)])

        req_lines = num_frames * lpf + 1
        return struct.pack("<BHH", 0x02, BYTES_PER_LINE, req_lines) + _merge_chunks(chunks), lpf

    @staticmethod
    def _postprocess(px: bytes, bg_px: bytes) -> tuple[bytes, float]:
        arr = np.frombuffer(px, dtype=np.uint8).astype(np.float32)
        bg = np.frombuffer(bg_px, dtype=np.uint8).astype(np.float32)
        diffs = arr - bg
        score = float(np.mean(np.abs(diffs)))
        lo, hi = np.percentile(diffs, [2, 98])
        span = max(1.0, float(hi - lo))
        norm = np.clip((diffs - lo) * 255.0 / span, 0, 255).astype(np.uint8)
        return norm.tobytes(), score

    @staticmethod
    def _enhance(pixels: bytes) -> np.ndarray:
        img = np.frombuffer(pixels, dtype=np.uint8).reshape((SENSOR_HEIGHT, SENSOR_WIDTH)).astype(np.float32)
        even_r, odd_r = img[0::2, :].mean(), img[1::2, :].mean()
        img[0::2, :] -= (even_r - odd_r) * 0.5
        img[1::2, :] += (even_r - odd_r) * 0.5
        even_c, odd_c = img[:, 0::2].mean(), img[:, 1::2].mean()
        img[:, 0::2] -= (even_c - odd_c) * 0.5
        img[:, 1::2] += (even_c - odd_c) * 0.5
        img_u8 = np.clip(img, 0, 255).astype(np.uint8)
        up = cv2.resize(img_u8, (SENSOR_WIDTH * 2, SENSOR_HEIGHT * 2), interpolation=cv2.INTER_CUBIC)
        blur = cv2.GaussianBlur(up, (3, 3), 0.9)
        return cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8)).apply(blur)

    @staticmethod
    def _extract_features(enhanced: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        sift = cv2.SIFT_create(nfeatures=400, contrastThreshold=0.02, edgeThreshold=15)
        kps, desc = sift.detectAndCompute(enhanced, None)
        if not kps or desc is None or len(kps) < 8:
            return np.zeros((0, 2), dtype=np.float32), np.zeros((0, 128), dtype=np.float32)
        pts = np.array([kp.pt for kp in kps], dtype=np.float32)
        return pts, desc.astype(np.float32)

    @staticmethod
    def _match_features(pts1: np.ndarray, desc1: np.ndarray, pts2: np.ndarray, desc2: np.ndarray) -> int:
        if len(desc1) < 8 or len(desc2) < 8:
            return 0
        bf = cv2.BFMatcher(cv2.NORM_L2)
        matches = bf.knnMatch(desc1, desc2, k=2)
        good = [p[0] for p in matches if len(p) == 2 and p[0].distance < 0.78 * p[1].distance]
        if len(good) < 4:
            return 0
        src = np.float32([pts1[m.queryIdx] for m in good]).reshape(-1, 1, 2)
        dst = np.float32([pts2[m.trainIdx] for m in good]).reshape(-1, 1, 2)
        mat, mask = cv2.estimateAffinePartial2D(
            src, dst, method=cv2.RANSAC, ransacReprojThreshold=5.0, maxIters=2000, confidence=0.99
        )
        if mat is None or mask is None:
            return 0
        scale = float((mat[0, 0] ** 2 + mat[0, 1] ** 2) ** 0.5)
        if not (0.85 <= scale <= 1.15):
            return 0
        return int(mask.ravel().sum())

    def _grab_frame(self, cmd02: bytes, lpf: int, bg_px: bytes) -> tuple[bytes, float]:
        assert_status(self.tls.cmd(cmd02), "CMD_02")
        raw = self.usb.read_82(timeout=8000)
        avg = self._average_frame(raw, lpf)
        px = self._extract_pixels(avg)
        return self._postprocess(px, bg_px)

    def _wait_touch(
        self,
        cmd02: bytes,
        lpf: int,
        bg_px: bytes,
        stop_event: threading.Event,
        on_finger_present: Optional[Callable[[bool], None]] = None,
        touch_threshold: float = 10.0,
    ) -> tuple[bytes, float]:
        while not stop_event.is_set():
            _, score = self._grab_frame(cmd02, lpf, bg_px)
            if score >= touch_threshold:
                if on_finger_present:
                    on_finger_present(True)
                if stop_event.wait(0.14):
                    raise OperationCancelled()
                img, score2 = self._grab_frame(cmd02, lpf, bg_px)
                if score2 >= touch_threshold * 0.8:
                    return img, score2
                if on_finger_present:
                    on_finger_present(False)
            if stop_event.wait(0.08):
                raise OperationCancelled()
        raise OperationCancelled()

    def _wait_lift(
        self,
        cmd02: bytes,
        lpf: int,
        bg_px: bytes,
        stop_event: threading.Event,
        on_finger_present: Optional[Callable[[bool], None]] = None,
        lift_threshold: float = 5.5,
    ) -> None:
        while not stop_event.is_set():
            _, score = self._grab_frame(cmd02, lpf, bg_px)
            if score <= lift_threshold:
                if on_finger_present:
                    on_finger_present(False)
                return
            if stop_event.wait(0.08):
                raise OperationCancelled()
        raise OperationCancelled()

    # --- Provisionamento inicial (pair), calibração e diagnóstico ---

    def _call_cleanups(self) -> None:
        rsp = self.tls.cmd(b"\x1a")
        err = struct.unpack_from("<H", rsp, 0)[0]
        if err not in (0, 0x0491):
            raise RuntimeError(f"0x1a cleanup failed: 0x{err:04x}")

    def _erase_flash(self, part: int) -> None:
        assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_DB_WRITE_ENABLE), "DB_WRITE_ENABLE")
        try:
            assert_status(self.tls.cmd(struct.pack("<BB", 0x3F, part)), f"ERASE_FLASH p={part}")
        finally:
            self._call_cleanups()

    def _write_flash(self, part: int, addr: int, buf: bytes) -> None:
        assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_DB_WRITE_ENABLE), "DB_WRITE_ENABLE")
        try:
            cmd = struct.pack("<BBBHLL", 0x41, part, 1, 0, addr, len(buf)) + buf
            assert_status(self.tls.cmd(cmd), f"WRITE_FLASH p={part}")
        finally:
            self._call_cleanups()

    def pair(self) -> None:
        """Factory-reset the sensor (0x10) and pair it over TLS 1.2 (0x4f + 0x50); keys go to data_dir."""
        with self._hw_lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.data_dir, 0o700)

            self.usb.open()
            try:
                assert_status(self.usb.cmd(b"\x01"), "ROM_INFO")
                assert_status(self.usb.cmd(b"\x19"), "CMD_19")
                self.usb.cmd(b"\x43\x02")
                assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_1), "BLOB_INIT_1")
                assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_2), "BLOB_INIT_2")
                _rst = self.usb.cmd(b"\x10" + b"\x00" * 97)
                _rst_st = struct.unpack_from("<H", _rst, 0)[0]
                if _rst_st not in (0x0000, 0x0404):  # 0x0404 = already reset / nothing to do
                    assert_status(_rst, "FACTORY_RESET_0x10")
                elif _rst_st == 0x0404:
                    LOG.info("FACTORY_RESET_0x10: 0x0404 (already reset), continuing")
                self._call_cleanups()
                assert_status(self.usb.cmd(b"\x05\x02\x00"), "REBOOT_AFTER_RESET")
            finally:
                self.usb.close()

            time.sleep(2.0)
            self.usb.open()
            self.tls.reset_state()
            try:
                assert_status(self.usb.cmd(b"\x01"), "ROM_INFO")
                assert_status(self.usb.cmd(b"\x19"), "CMD_19")
                assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_1), "BLOB_INIT_1")
                assert_status(self.usb.cmd(b"\x3e"), "GET_FLASH_INFO")
                assert_status(self.usb.cmd(struct.pack("<BLLB", 0x08, 0x8000205C, 7, 4)), "WRITE_REG")
                assert_status(self.usb.cmd(struct.pack("<BLB", 0x07, 0x80002080, 4)), "READ_REG")
                assert_status(self.usb.cmd(b"\x75"), "IDENTIFY_SENSOR")
                assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_2), "BLOB_INIT_2")

                skey = ec.generate_private_key(ec.SECP256R1(), BACKEND)
                snums = skey.private_numbers()
                c_priv, c_pub = snums.private_value, snums.public_numbers

                def whdr(tag: int, body: bytes) -> bytes:
                    return struct.pack("<HH", tag, len(body)) + body

                # W25Q80B (1 MB, sector 4096, erase cmd 0x20)
                flash_params = struct.pack("<LLxxBx", 1048576, 4096, 0x20)

                # Partition table (tag 1): per entry the 12-byte core, 4 zero bytes and
                # sha256(core). 0x0c6d firmware only trusts a table that carries the
                # enclave's signature; an unsigned one is created, but every partition
                # access then fails with 0x04af.
                table = b"".join(
                    hdr + b"\x00" * 4 + hashlib.sha256(hdr).digest()
                    for hdr in (struct.pack("<BBHLL", *p) for p in FLASH_LAYOUT_0081)
                )
                if VARIANT == "0c6d":
                    table += enclave_0c6d.TABLE_SIGNATURE
                    root_key = enclave_0c6d.ROOT_KEY
                else:
                    root_key = CRT_HARDCODED

                cert_msg = (
                    struct.pack("<LL", 0x17, 0x20)
                    + c_pub.x.to_bytes(32, "little")
                    + b"\x00" * 0x24
                    + c_pub.y.to_bytes(32, "little")
                    + b"\x00" * 0x4C
                )
                hs_pk = ec.derive_private_key(hs_key(), ec.SECP256R1(), backend=BACKEND)
                sig = hs_pk.sign(cert_msg, ec.ECDSA(hashes.SHA256()))
                cert_req = cert_msg + struct.pack("<L", len(sig)) + sig
                cert_req += b"\x00" * (444 - len(cert_req))

                cmd_4f = (
                    b"\x4f\x00\x00\x00\x00"
                    + whdr(0, flash_params)
                    + whdr(1, table)
                    + whdr(5, cert_req)
                    + whdr(3, root_key)
                )
                rsp_4f = assert_status(self.usb.cmd(cmd_4f), "PROVISION_0x4f")
                crt_len = struct.unpack_from("<L", rsp_4f, 2)[0]
                self.tls.tls_cert = rsp_4f[6 : 6 + crt_len]

                assert_status(self.usb.cmd(b"\x01"), "ROM_INFO")
                rsp_50 = assert_status(self.usb.cmd(b"\x50"), "GET_CERT_0x50")
                self._call_cleanups()
                self.tls.handle_ecdh(rsp_50[2:][-400:])
                self.tls.handle_priv(self.tls.encrypt_priv_blob(c_priv, c_pub))

                if VARIANT == "0c6d":
                    # The new table only becomes usable after a reboot. The pairing
                    # (host key, sensor-signed cert, ECDH key) is held host-side and
                    # still valid afterwards.
                    assert_status(self.usb.cmd(b"\x05\x02\x00"), "REBOOT_AFTER_PROVISION")
                    self.usb.close()
                    time.sleep(2.0)
                    self.usb.open()
                    self.tls.reset_state()
                    assert_status(self.usb.cmd(b"\x01"), "ROM_INFO")
                    assert_status(self.usb.cmd(b"\x19"), "CMD_19")
                    self.usb.cmd(b"\x43\x02")
                    assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_1), "BLOB_INIT_1")
                    assert_status(self.usb.cmd(b"\x3e"), "GET_FLASH_INFO")
                    assert_status(self.usb.cmd(b"\x75"), "IDENTIFY_SENSOR")
                    assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_2), "BLOB_INIT_2")

                self.tls.open()
                for pid in (1, 2, 5, 6, 4):
                    self._erase_flash(pid)
                self._write_flash(1, 0, self.tls.make_tls_flash())
            finally:
                self._close_tls_session()

    def calibrate(self) -> list[tuple[float, float]]:
        """Run the 3-pass analog calibration (no finger on the sensor!) and save calib_0081.bin."""
        with self._hw_lock:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(self.data_dir, 0o700)
            stats = []

            self.usb.open()
            try:
                assert_status(self.usb.cmd(b"\x01"), "ROM_INFO")
                assert_status(self.usb.cmd(b"\x19"), "CMD_19")
                self.usb.cmd(b"\x43\x02")
                assert_status(self.usb.cmd(b"\x06" + BLOB_INIT_1), "BLOB_INIT_1")

                rsp_p1 = assert_status(self.usb.cmd(struct.pack("<BBBHLL", 0x40, 1, 1, 0, 0, 0x1000)), "READ_P1")
                sz = struct.unpack_from("<L", rsp_p1, 2)[0]
                self.tls.parse_tls_flash(rsp_p1[8 : 8 + sz])
                self.tls.open()

                rsp_6f = assert_status(self.tls.cmd(struct.pack("<BHHL", 0x6F, 0x0E00, 0, 0)), "FACTORY_BITS")
                body = rsp_6f[2:]
                _, entries = struct.unpack_from("<LL", body, 0)
                pos = 8
                factory_cal = b""
                for _ in range(entries):
                    _, l, _, subtag, _ = struct.unpack_from("<LHHHH", body, pos)
                    pos += 12
                    if subtag == 3:
                        factory_cal = body[pos + 4 : pos + l]
                        break
                    pos += l

                assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_CAPTURE_PATCH), "BLOB_CAPTURE_PATCH")

                calib_data = b""
                for it in range(3):
                    cmd02, lpf = self._build_cmd_02(factory_cal, calib_data=calib_data, num_frames=3)
                    assert_status(self.tls.cmd(cmd02), f"CALIB_ITER_{it}")
                    avg = self._average_frame(self.usb.read_82(timeout=10000), lpf)
                    scaled = b"".join(
                        avg[y * BYTES_PER_LINE : y * BYTES_PER_LINE + 8]
                        + bytes(_scale_cal(v) for v in avg[y * BYTES_PER_LINE + 8 : (y + 1) * BYTES_PER_LINE])
                        for y in range(SENSOR_HEIGHT)
                    )
                    if calib_data:
                        calib_data = b"".join(
                            calib_data[y * BYTES_PER_LINE : y * BYTES_PER_LINE + 8]
                            + bytes(
                                _add_s8(a, b)
                                for a, b in zip(
                                    calib_data[y * BYTES_PER_LINE + 8 : (y + 1) * BYTES_PER_LINE],
                                    scaled[y * BYTES_PER_LINE + 8 : (y + 1) * BYTES_PER_LINE],
                                )
                            )
                            for y in range(SENSOR_HEIGHT)
                        )
                    else:
                        calib_data = scaled
                    px = np.frombuffer(self._extract_pixels(avg), dtype=np.uint8)
                    stats.append((float(px.mean()), float(px.std())))

                cmd02, lpf = self._build_cmd_02(factory_cal, calib_data=calib_data, num_frames=3)
                assert_status(self.tls.cmd(cmd02), "CALIB_CLEAN_SLATE")
                avg_bg = self._average_frame(self.usb.read_82(timeout=10000), lpf)
                bg_px = self._extract_pixels(avg_bg)
                px_bg = np.frombuffer(bg_px, dtype=np.uint8)
                stats.append((float(px_bg.mean()), float(px_bg.std())))

                self.calib_file.write_bytes(struct.pack("<II", len(calib_data), len(bg_px)) + calib_data + bg_px)
                os.chmod(self.calib_file, 0o600)
                return stats
            finally:
                self._close_tls_session()

    def check_connection(self) -> dict:
        """Open a full TLS 1.2 session and return sensor information."""
        with self._hw_lock:
            cmd02, _, _ = self._open_tls_session()
            try:
                rsp_01 = assert_status(self.tls.cmd(b"\x01"), "ROM_INFO")
                ts, build, maj, min_, tgt, prod = struct.unpack_from("<IIBBBB", rsp_01, 2)
                return {
                    "rom": f"{maj}.{min_} build {build}",
                    "product": f"0x{prod:02x}",
                    "state": f"0x{rsp_01[-1]:02x}",
                    "cmd02_bytes": len(cmd02),
                }
            finally:
                self._close_tls_session()

    # --- Operações de alto nível chamadas pelo daemon D-Bus ---

    def run_enroll(
        self,
        username: str,
        finger: str,
        stop_event: threading.Event,
        on_status: Callable[[str, bool], None],
        on_finger_state: Callable[[bool, bool], None],
    ) -> None:
        with self._hw_lock:
            saved_pts = []
            saved_desc = []
            try:
                cmd02, lpf, bg_px = self._open_tls_session()
            except Exception as exc:
                LOG.exception("Could not open TLS session for enroll: %s", exc)
                on_finger_state(False, False)
                on_status("enroll-unknown-error", True)
                return

            try:
                stages = self.ENROLL_STAGES
                stage = 0
                while stage < stages:
                    if stop_event.is_set():
                        raise OperationCancelled()

                    on_finger_state(True, False)
                    img, score = self._wait_touch(
                        cmd02,
                        lpf,
                        bg_px,
                        stop_event,
                        on_finger_present=lambda p: on_finger_state(True, p),
                    )
                    enhanced = self._enhance(img)
                    pts, desc = self._extract_features(enhanced)
                    LOG.info("Enroll %s/%s stage %d/%d: score=%.1f keypoints=%d", username, finger, stage + 1, stages, score, len(pts))

                    if len(pts) < 15:
                        on_status("enroll-retry-scan", False)
                        self._wait_lift(cmd02, lpf, bg_px, stop_event, on_finger_present=lambda p: on_finger_state(True, p))
                        continue

                    saved_pts.append(pts)
                    saved_desc.append(desc)
                    stage += 1

                    if stage < stages:
                        on_status("enroll-stage-passed", False)
                        self._wait_lift(cmd02, lpf, bg_px, stop_event, on_finger_present=lambda p: on_finger_state(True, p))
                    else:
                        udir = self._user_dir(username)
                        udir.mkdir(parents=True, exist_ok=True)
                        arrays = {}
                        for i, (p, d) in enumerate(zip(saved_pts, saved_desc)):
                            arrays[f"pts_{i}"] = p
                            arrays[f"desc_{i}"] = d
                        out_path = udir / f"{finger}.npz"
                        np.savez_compressed(out_path, **arrays)
                        os.chmod(out_path, 0o600)
                        on_finger_state(False, False)
                        on_status("enroll-completed", True)
            except OperationCancelled:
                LOG.info("Enroll cancelado (%s/%s)", username, finger)
                on_finger_state(False, False)
            except Exception as exc:
                LOG.exception("Error during enroll: %s", exc)
                on_finger_state(False, False)
                on_status("enroll-unknown-error", True)
            finally:
                self._close_tls_session()

    def run_verify(
        self,
        username: str,
        finger: str,
        stop_event: threading.Event,
        on_status: Callable[[str, bool], None],
        on_finger_matched: Callable[[str], None],
        on_finger_state: Callable[[bool, bool], None],
        on_ready: Optional[Callable[[str], None]] = None,
    ) -> None:
        with self._hw_lock:
            udir = self._user_dir(username)
            if finger == "any":
                targets = self.list_enrolled(username)
            else:
                targets = [finger] if (udir / f"{finger}.npz").exists() else []

            if not targets:
                on_finger_state(False, False)
                on_status("verify-no-match", True)
                return

            templates = []
            for fname in targets:
                data = np.load(udir / f"{fname}.npz")
                n = len(data.files) // 2
                samples = [(data[f"pts_{i}"], data[f"desc_{i}"]) for i in range(n)]
                templates.append((fname, samples))

            try:
                cmd02, lpf, bg_px = self._open_tls_session()
            except Exception as exc:
                LOG.exception("Could not open TLS session for verify: %s", exc)
                on_finger_state(False, False)
                on_status("verify-unknown-error", True)
                return

            try:
                if on_ready:
                    selected = targets[0] if len(targets) == 1 else "any"
                    on_ready(selected)
                on_finger_state(True, False)
                img, score = self._wait_touch(
                    cmd02,
                    lpf,
                    bg_px,
                    stop_event,
                    on_finger_present=lambda p: on_finger_state(True, p),
                )
                enhanced = self._enhance(img)
                pts_live, desc_live = self._extract_features(enhanced)

                best_finger = None
                best_inliers = 0
                best_top2 = 0
                for fname, samples in templates:
                    inliers_list = [self._match_features(pts_live, desc_live, pt, dc) for pt, dc in samples]
                    top = max(inliers_list) if inliers_list else 0
                    top2 = sum(sorted(inliers_list, reverse=True)[:2])
                    LOG.info("Verify %s vs %s: score=%.1f max_inliers=%d top2=%d", username, fname, score, top, top2)
                    if top > best_inliers:
                        best_inliers = top
                        best_top2 = top2
                        best_finger = fname

                on_finger_state(False, False)
                if best_finger and best_inliers >= self.MATCH_MIN_INLIERS:
                    LOG.info("Verify MATCH: user=%s finger=%s inliers=%d top2=%d", username, best_finger, best_inliers, best_top2)
                    on_finger_matched(best_finger)
                    on_status("verify-match", True)
                else:
                    LOG.info("Verify NO-MATCH: user=%s best=%s inliers=%d", username, best_finger, best_inliers)
                    on_status("verify-no-match", True)
            except OperationCancelled:
                LOG.info("Verify cancelado (%s/%s)", username, finger)
                on_finger_state(False, False)
            except Exception as exc:
                LOG.exception("Error during verify: %s", exc)
                on_finger_state(False, False)
                on_status("verify-unknown-error", True)
            finally:
                self._close_tls_session()
