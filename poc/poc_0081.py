#!/usr/bin/env python3
"""
Protótipo de driver Linux em Python para o leitor biométrico Synaptics 06cb:0081
(Lenovo Yoga 520-14IKB — ROM 6.7 build 164 product 0x30, sensor 0x00b5 112x112).

Subcomandos:
  python3 poc_0081.py pair                 # Factory reset + pareamento TLS 1.2 no Linux
  python3 poc_0081.py info                 # Abre sessão TLS 1.2 e exibe info/partições/calibração
  python3 poc_0081.py capture [out.pgm]    # Captura imagem bruta 112x112 da digital em PGM
"""

import argparse
import errno
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from pathlib import Path

import usb.core
import usb.util
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

POC_DIR = Path(__file__).resolve().parent
REF_DIR = POC_DIR.parent / "ref/python-validity"
STATE_FILE = POC_DIR / "host_key.json"
CALIB_FILE = POC_DIR / "calib_0081.bin"
DB_DIR = POC_DIR / "biometric_db"

sys.path.insert(0, str(POC_DIR))
sys.path.insert(0, str(REF_DIR))

import blobs_81  # noqa: E402
from validitysensor import timeslot as prg  # noqa: E402
from validitysensor.hw_tables import dev_info_lookup, flash_ic_table_lookup  # noqa: E402
from validitysensor.table_types import SensorCaptureProg, SensorTypeInfo  # noqa: E402
from validitysensor.tls import crt_hardcoded, gwk_sign_hardcoded, hs_key, password_hardcoded, prf  # noqa: E402

VENDOR_ID = 0x06CB
PRODUCT_ID = 0x0081
BACKEND = default_backend()

# Chave pública de firmware Synaptics para verificar resposta 0x50 (validada contra pcap 01b_reinit)
FWPUB = ec.EllipticCurvePublicNumbers(
    0xF727653B4E16CE0665A6894D7F3A30D7D0A0BE310D1292A743671FDF69F6A8D3,
    0xA85538F8B6BEC50D6EEF8BD5F4D07A886243C58B2393948DF761A84721A6CA94,
    ec.SECP256R1(),
).public_key(BACKEND)

# Layout exato de partições da flash W25Q80B (1 MB) capturado no 01b_reinit (Frame 276)
FLASH_LAYOUT_0081 = [
    (1, 4, 7, 0x00001000, 0x00001000),  # cert store (4 KB)
    (2, 1, 2, 0x00002000, 0x0003E000),  # fwext (248 KB)
    (5, 5, 3, 0x00040000, 0x00008000),  # storage/meta (32 KB)
    (6, 6, 3, 0x00048000, 0x00008000),  # calibration data (32 KB)
    (4, 3, 5, 0x00050000, 0x000B0000),  # template database (704 KB)
]


def assert_status(rsp: bytes, ctx: str = "") -> bytes:
    if len(rsp) < 2:
        raise RuntimeError(f"Resposta USB curta demais ({ctx}): {rsp.hex()}")
    err = struct.unpack_from("<H", rsp, 0)[0]
    if err != 0:
        raise RuntimeError(f"Erro do sensor ({ctx}): status=0x{err:04x} raw={rsp[:32].hex()}")
    return rsp


def load_or_create_host_id() -> tuple[str, str]:
    """Gera e persiste um par (product_name, serial) local estável independente de root/DMI."""
    if STATE_FILE.exists():
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        return data["product_name"], data["serial_number"]
    data = {
        "product_name": "Yoga520-Linux-PoC",
        "serial_number": os.urandom(16).hex(),
    }
    STATE_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(STATE_FILE, 0o600)
    return data["product_name"], data["serial_number"]


class Usb0081:
    def __init__(self) -> None:
        self.dev = None

    def open(self, retries: int = 10, delay: float = 0.5) -> None:
        for _ in range(retries):
            dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_ID)
            if dev is not None:
                self.dev = dev
                self.dev.default_timeout = 15000
                try:
                    if self.dev.is_kernel_driver_active(0):
                        self.dev.detach_kernel_driver(0)
                except (NotImplementedError, usb.core.USBError):
                    pass
                self.dev.set_configuration()
                return
            time.sleep(delay)
        raise RuntimeError("Dispositivo 06cb:0081 não encontrado via USB.")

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

    def read_82(self, timeout: int = 10000) -> bytes:
        assert self.dev is not None
        return bytes(self.dev.read(0x82, 1024 * 1024, timeout=timeout))

    def wait_int(self, timeout_s: float = 30.0) -> bytes:
        assert self.dev is not None
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                return bytes(self.dev.read(0x83, 64, timeout=200))
            except usb.core.USBError as exc:
                if exc.errno == errno.ETIMEDOUT:
                    continue
                raise
        raise TimeoutError("Timeout aguardando interrupção em EP 0x83.")


class Tls0081:
    """Implementação do túnel TLS 1.2 (0xc005, P-256, AES-256-CBC + HMAC-SHA256) do 06cb:0081."""

    def __init__(self, usb_dev: Usb0081) -> None:
        self.usb = usb_dev
        self.secure_rx = False
        self.secure_tx = False
        self.tls_cert = b""
        self.ecdh_blob = b""
        self.priv_blob = b""
        self.ecdh_q = None
        self.priv_key = None

        prod, ser = load_or_create_host_id()
        hw_key = prod.encode("ascii") + b"\x00" + ser.encode("ascii") + b"\x00"
        self.psk_encryption_key = prf(password_hardcoded, b"GWK" + hw_key, 0x20)
        self.psk_validation_key = prf(self.psk_encryption_key, b"GWK_SIGN" + gwk_sign_hardcoded, 0x20)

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
        x = client_public.x.to_bytes(32, "little")
        y = client_public.y.to_bytes(32, "little")
        d = client_private.to_bytes(32, "little")
        m = x + y + d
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
            raise RuntimeError(f"Prefixo de chave privada inesperado: 0x{body[0]:02x} (pareado com Windows?)")
        c, mac = body[1:-32], body[-32:]
        expected = hmac.new(self.psk_validation_key, c, hashlib.sha256).digest()
        if mac != expected:
            raise RuntimeError("HMAC da chave privada falhou — rode `pair` para parear com este Linux.")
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
        sig = sig_part[4 : 4 + sig_len]
        FWPUB.verify(sig, key, ec.ECDSA(hashes.SHA256()))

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
                raise RuntimeError(f"SHA-256 inválido no bloco TLS 0x{blk_id:04x}")
            if blk_id == 3:
                self.tls_cert = body
            elif blk_id == 4:
                self.handle_priv(body)
            elif blk_id == 6:
                self.handle_ecdh(body)
        if not self.tls_cert or self.priv_key is None or self.ecdh_q is None:
            raise RuntimeError(
                f"Partição 1 incompleta (len={len(reply)}, cert={len(self.tls_cert)}, "
                f"priv={self.priv_key is not None}, ecdh={self.ecdh_q is not None})"
            )

    def make_tls_flash(self) -> bytes:
        def blk(bid: int, body: bytes) -> bytes:
            return struct.pack("<HH", bid, len(body)) + hashlib.sha256(body).digest() + body

        b = blk(0, b"\x00")
        b += blk(4, self.priv_blob)
        b += blk(3, self.tls_cert)
        b += blk(5, crt_hardcoded)
        b += blk(1, b"\x00" * 0x100)
        b += blk(2, b"\x00" * 0x100)
        b += blk(6, self.ecdh_blob)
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
            raise RuntimeError("Falha na validação HMAC do pacote TLS!")
        return body

    def _make_handshake_rec(self, b: bytes) -> bytes:
        if self.secure_tx:
            b = self._encrypt(self._sign(0x16, b))
        return b"\x16\x03\x03" + self._w2(b)

    def _make_app_data(self, b: bytes) -> bytes:
        if not self.secure_tx:
            raise RuntimeError("Tentativa de envio AppData antes do handshake TLS.")
        return b"\x17\x03\x03" + self._w2(self._encrypt(self._sign(0x17, b)))

    def open(self) -> None:
        self.reset_state()
        self.handshake_hash = hashlib.sha256()

        # ClientHello (byte-a-byte idêntico ao Frame 296/558)
        self.client_random = os.urandom(32)
        suites = struct.pack(">HHH", 0xC005, 0x003D, 0x008D)
        exts = (
            struct.pack(">HHH", 0x0004, 2, 0x0017)
            + struct.pack(">HH", 0x000B, 2)
            + b"\x01\x00"
        )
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

        # Deriva chaves de sessão ECDH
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

        # Certificate + ClientKeyExchange + CertificateVerify + ChangeCipherSpec + Finished
        cert_body = (
            struct.pack(">BH", 0, len(self.tls_cert))
            + struct.pack(">BH", 0, len(self.tls_cert))
            + b"\xac\x16"
            + self.tls_cert
        )
        pkt_certs = self._neg_hdr(0x0B, cert_body)

        kex_body = b"\x04" + ephem_pub.x.to_bytes(32, "big") + ephem_pub.y.to_bytes(32, "big")
        pkt_kex = self._neg_hdr(0x10, kex_body)

        hs_digest = self.handshake_hash.copy().digest()
        sig = self.priv_key.sign(hs_digest, ec.ECDSA(Prehashed(hashes.SHA256())))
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
        rsp = self.usb.cmd(msg)
        self._parse_tls_response(rsp)

    def _parse_tls_response(self, rsp: bytes) -> bytes:
        app_data = b""
        while rsp:
            t, mj, mn, sz = struct.unpack_from(">BBBH", rsp, 0)
            pkt, rsp = rsp[5 : 5 + sz], rsp[5 + sz :]
            if mj != 3 or mn != 3:
                raise RuntimeError(f"Versão TLS inesperada: {mj}.{mn} (raw={pkt[:16].hex()})")
            if t == 0x16:
                self._handle_handshake(pkt)
            elif t == 0x14:
                if pkt != b"\x01":
                    raise RuntimeError("ChangeCipherSpec inválido")
                self.secure_rx = True
            elif t == 0x17:
                app_data += self._validate(0x17, self._decrypt(pkt))
            else:
                raise RuntimeError(f"Tipo de registro TLS desconhecido: 0x{t:02x}")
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
            if t == 0x02:  # ServerHello
                self.server_random = body[2:34]
                sid_len = body[34]
                suite = struct.unpack_from(">H", body, 35 + sid_len)[0]
                if suite != 0xC005:
                    raise RuntimeError(f"Cipher suite inesperada: 0x{suite:04x}")
            elif t in (0x0D, 0x0E):
                pass
            elif t == 0x14:  # Server Finished
                expected = prf(self.master_secret, b"server finished" + self.handshake_hash.copy().digest(), 0x0C)
                if body != expected:
                    raise RuntimeError("Server Finished inválido!")
            else:
                raise RuntimeError(f"Handshake desconhecido: 0x{t:02x}")
            self.handshake_hash.update(hdr + body)


class Driver0081:
    def __init__(self) -> None:
        self.usb = Usb0081()
        self.tls = Tls0081(self.usb)

    def open_usb(self) -> None:
        self.usb.open()

    def close(self, do_reboot: bool = True) -> None:
        if do_reboot and self.usb.dev is not None:
            try:
                self.tls.cmd(b"\x05\x02\x00")
            except Exception:
                pass
        self.usb.close()

    def get_rom_info(self) -> dict:
        rsp = assert_status(self.tls.cmd(b"\x01"), "ROM_INFO")
        ts, build, maj, min_, tgt, prod = struct.unpack_from("<IIBBBB", rsp, 2)
        return {
            "timestamp": ts,
            "build": build,
            "major": maj,
            "minor": min_,
            "target": tgt,
            "product": prod,
            "state": rsp[-1],
        }

    def get_flash_info(self) -> dict:
        rsp = assert_status(self.tls.cmd(b"\x3e"), "GET_FLASH_INFO")
        jid0, jid1, blocks, u0, bsz, u1, pcnt = struct.unpack_from("<HHHHHHH", rsp, 2)
        ic = flash_ic_table_lookup(jid0, jid1, blocks * bsz)
        parts = []
        off = 16
        for _ in range(pcnt):
            parts.append(struct.unpack_from("<BBHLL", rsp, off))
            off += 12
        return {"ic": ic, "blocks": blocks, "blocksize": bsz, "partitions": parts}

    def read_flash(self, part: int, addr: int, size: int) -> bytes:
        cmd = struct.pack("<BBBHLL", 0x40, part, 1, 0, addr, size)
        rsp = assert_status(self.tls.cmd(cmd), f"READ_FLASH p={part}")
        sz = struct.unpack_from("<L", rsp, 2)[0]
        return rsp[8 : 8 + sz]

    def call_cleanups(self) -> None:
        rsp = self.tls.cmd(b"\x1a")
        err = struct.unpack_from("<H", rsp, 0)[0]
        if err not in (0, 0x0491):
            raise RuntimeError(f"Erro em 0x1a cleanup: 0x{err:04x}")

    def erase_flash(self, part: int) -> None:
        assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_DB_WRITE_ENABLE), "DB_WRITE_ENABLE")
        try:
            assert_status(self.tls.cmd(struct.pack("<BB", 0x3F, part)), f"ERASE_FLASH p={part}")
        finally:
            self.call_cleanups()

    def write_flash(self, part: int, addr: int, buf: bytes) -> None:
        assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_DB_WRITE_ENABLE), "DB_WRITE_ENABLE")
        try:
            cmd = struct.pack("<BBBHLL", 0x41, part, 1, 0, addr, len(buf)) + buf
            assert_status(self.tls.cmd(cmd), f"WRITE_FLASH p={part}")
        finally:
            self.call_cleanups()

    def send_boot_init(self) -> None:
        self.get_rom_info()
        assert_status(self.usb.cmd(b"\x19"), "CMD_19")
        self.usb.cmd(b"\x43\x02")  # retorna 04b0 (sem xpfwext) — esperado no 0081
        assert_status(self.usb.cmd(b"\x06" + blobs_81.BLOB_INIT_1), "BLOB_INIT_1")

    def pair(self) -> None:
        print("[1/6] Conectando ao 06cb:0081 e executando factory reset (0x10)...")
        self.open_usb()
        self.send_boot_init()
        assert_status(self.usb.cmd(b"\x06" + blobs_81.BLOB_INIT_2), "BLOB_INIT_2")
        assert_status(self.usb.cmd(b"\x10" + b"\x00" * 97), "FACTORY_RESET_0x10")
        self.call_cleanups()
        assert_status(self.usb.cmd(b"\x05\x02\x00"), "REBOOT_AFTER_RESET")
        self.usb.close()

        print("[2/6] Aguardando re-enumeração USB...")
        time.sleep(2.0)
        self.open_usb()
        self.tls.reset_state()

        print("[3/6] Inicializando sensor pós-reset e verificando Flash IC...")
        self.get_rom_info()
        assert_status(self.usb.cmd(b"\x19"), "CMD_19")
        assert_status(self.usb.cmd(b"\x06" + blobs_81.BLOB_INIT_1), "BLOB_INIT_1")
        finfo = self.get_flash_info()
        ic = finfo["ic"]
        print(f"      Flash IC: {ic.name} ({ic.size} bytes), partições atuais: {len(finfo['partitions'])}")
        assert_status(self.usb.cmd(struct.pack("<BLLB", 0x08, 0x8000205C, 7, 4)), "WRITE_REG")
        assert_status(self.usb.cmd(struct.pack("<BLB", 0x07, 0x80002080, 4)), "READ_REG")
        assert_status(self.usb.cmd(b"\x75"), "IDENTIFY_SENSOR")
        assert_status(self.usb.cmd(b"\x06" + blobs_81.BLOB_INIT_2), "BLOB_INIT_2")

        print("[4/6] Gerando par ECDSA P-256 local e enviando provisionamento 0x4f...")
        skey = ec.generate_private_key(ec.SECP256R1(), BACKEND)
        snums = skey.private_numbers()
        c_priv, c_pub = snums.private_value, snums.public_numbers

        def whdr(tag: int, body: bytes) -> bytes:
            return struct.pack("<HH", tag, len(body)) + body

        flash_params = struct.pack("<LLxxBx", ic.size, ic.secror_size, ic.sector_erase_cmd)
        part_entries = []
        for pid, ptype, access, off, sz in FLASH_LAYOUT_0081:
            hdr = struct.pack("<BBHLL", pid, ptype, access, off, sz)
            part_entries.append(hdr + b"\x00" * 4 + hashlib.sha256(hdr).digest())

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
            + whdr(1, b"".join(part_entries))
            + whdr(5, cert_req)
            + whdr(3, crt_hardcoded)
        )
        rsp_4f = assert_status(self.usb.cmd(cmd_4f), "PROVISION_0x4f")
        crt_len = struct.unpack_from("<L", rsp_4f, 2)[0]
        self.tls.tls_cert = rsp_4f[6 : 6 + crt_len]
        print(f"      Certificado assinado recebido: {crt_len} bytes")

        self.get_rom_info()
        rsp_50 = assert_status(self.usb.cmd(b"\x50"), "GET_CERT_0x50")
        self.call_cleanups()
        self.tls.handle_ecdh(rsp_50[2:][-400:])
        self.tls.handle_priv(self.tls.encrypt_priv_blob(c_priv, c_pub))
        print("      Certificado ECDH do sensor verificado com sucesso!")

        print("[5/6] Abrindo sessão TLS 1.2 (0xc005) e gravando chaves na Partição 1...")
        self.tls.open()
        for pid in (1, 2, 5, 6, 4):
            self.erase_flash(pid)
        self.write_flash(1, 0, self.tls.make_tls_flash())

        print("[6/6] Reiniciando sensor...")
        self.close(do_reboot=True)
        print("\n[SUCESSO] Sensor 06cb:0081 pareado com este Linux! Agora rode: python3 poc_0081.py info")

    def connect_tls(self) -> None:
        self.open_usb()
        self.send_boot_init()
        flash_p1 = self.read_flash(1, 0, 0x1000)
        self.tls.parse_tls_flash(flash_p1)
        self.tls.open()

    def info(self) -> None:
        self.connect_tls()
        try:
            ri = self.get_rom_info()
            fi = self.get_flash_info()
            rsp_75 = assert_status(self.tls.cmd(b"\x75"), "IDENTIFY_SENSOR")
            _, minor, major = struct.unpack_from("<LHH", rsp_75, 2)
            dinfo = dev_info_lookup(major, minor)
            tinfo = SensorTypeInfo.get_by_type(dinfo.type) if dinfo else None

            print("[+] Sessão TLS 1.2 (0xc005) ATIVA e autenticada!")
            print(f"    ROM Info   : v{ri['major']}.{ri['minor']} build={ri['build']} product=0x{ri['product']:02x} state=0x{ri['state']:02x}")
            print(f"    Flash IC   : {fi['ic'].name} ({fi['ic'].size} bytes), {len(fi['partitions'])} partições")
            print(f"    Sensor     : {dinfo.name.strip() if dinfo else 'desconhecido'} (major=0x{major:04x}, minor=0x{minor:04x}, type=0x{dinfo.type:04x})")
            if tinfo:
                print(f"    Geometria  : {tinfo.line_width}x{tinfo.lines_per_calibration_data} px (bytes_per_line={tinfo.bytes_per_line}, mult={tinfo.repeat_multiplier})")

            # Lê factory bits 0x0e00 dentro do túnel TLS!
            rsp_6f = assert_status(self.tls.cmd(struct.pack("<BHHL", 0x6F, 0x0E00, 0, 0)), "FACTORY_BITS")
            _, entries = struct.unpack_from("<LL", rsp_6f, 2)
            print(f"    FactoryBits: {entries} entradas lidas via TLS 0x6f!")
        finally:
            self.close(do_reboot=True)

    def _get_factory_bits(self, tag: int) -> dict[int, bytes]:
        rsp = assert_status(self.tls.cmd(struct.pack("<BHHL", 0x6F, tag, 0, 0)), "FACTORY_BITS")
        rsp = rsp[2:]
        _, entries = struct.unpack_from("<LL", rsp, 0)
        pos = 8
        out = {}
        for _ in range(entries):
            _, l, _, subtag, _ = struct.unpack_from("<LHHHH", rsp, pos)
            pos += 12
            out[subtag] = rsp[pos : pos + l]
            pos += l
        return out

    @staticmethod
    def _clip_s8(x: int) -> int:
        if x < -128:
            x = -128
        elif x > 127:
            x = 127
        return x & 0xFF

    @classmethod
    def _scale_cal(cls, x: int) -> int:
        return cls._clip_s8(int((x - 0x80) * 10 / 0x22))

    @classmethod
    def _add_s8(cls, a: int, b: int) -> int:
        sa = a - 256 if a >= 128 else a
        sb = b - 256 if b >= 128 else b
        return cls._clip_s8(sa + sb)

    @staticmethod
    def _average_frame(raw: bytes, lines_per_frame: int, tinfo: SensorTypeInfo) -> bytes:
        bpl = tinfo.bytes_per_line
        frame_size = lines_per_frame * bpl
        if len(raw) < frame_size * 2:
            raise RuntimeError(f"Frame curto demais: {len(raw)} bytes (esperado >= {frame_size * 2})")
        frame = raw[frame_size : frame_size * 2]
        interleave = lines_per_frame // tinfo.lines_per_calibration_data
        out_lines = []
        for y in range(tinfo.lines_per_calibration_data):
            acc = [0] * bpl
            for k in range(interleave):
                off = (y * interleave + k) * bpl
                for x in range(bpl):
                    acc[x] += frame[off + x]
            out_lines.append(bytes(v // interleave for v in acc))
        return b"".join(out_lines)

    def _build_capture_cmd_02(
        self,
        rom_info: dict,
        dinfo,
        tinfo: SensorTypeInfo,
        factory_cal: bytes,
        calib_data: bytes = b"",
        num_frames: int = 3,
    ) -> tuple[bytes, int]:
        from validitysensor.sensor import RomInfo as RefRomInfo, bitpack

        ref_ri = RefRomInfo(
            rom_info["timestamp"],
            rom_info["build"],
            rom_info["major"],
            rom_info["minor"],
            rom_info["product"],
            0,
        )
        hardcoded_prog = SensorCaptureProg.get(ref_ri, dinfo.type, 0x18, 0x19)
        chunks = list(prg.split_chunks(hardcoded_prog))
        lines_2d = [struct.unpack("<L", v)[0] for k, v in chunks if k == 0x2F][0]
        lines_per_frame = lines_2d * tinfo.repeat_multiplier

        # Linha chave de calibração (meio do sensor: linha 0x38 = 56 para 112x112)
        if calib_data:
            bpl_cal = len(calib_data) // tinfo.lines_per_calibration_data
            kl_off = 8 + bpl_cal * 0x38
            key_line = bytes(i - 1 if i == 5 else i for i in calib_data[kl_off : kl_off + tinfo.line_width])
        else:
            key_line = b"\x00" * tinfo.line_width

        tst = b""
        for c in chunks:
            if c[0] == 0x34:
                b = bytearray(c[1])
                i = 0
                while i + 3 < len(b):
                    if (b[i] & 0xF8) == 0x10:
                        if b[i + 2] > 1:
                            b[i + 2] *= tinfo.repeat_multiplier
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
                c[1] = key_line + tst[tinfo.line_width :]

        chunks.append([0x17, b""])
        chunks.append([0x44, struct.pack("<L", 1)])

        # Line updates: (1) Rx enable, (2) factory_cal, (3..30) per-pixel calib_data
        lines_hdr = []
        inline_data = []
        transform_parts = []

        pc1, _ = prg.find_nth_insn(tst, 6, 2)
        f1 = (pc1 + 1) | (2 << 0x14) | 0x07000000
        d1 = tinfo.calibration_blob
        if len(d1) % 4:
            d1 += b"\x00" * (4 - len(d1) % 4)
        lines_hdr.append((0xFF, f1))
        transform_parts.append(struct.pack("<BBH", 0x0F, 0, 0) + d1)

        pc2, _ = prg.find_nth_regwrite(tst, 0x8000203C, 1)
        f2 = (pc2 + 1) | (3 << 0x14) | 0x07000000
        u, m, d2 = bitpack(factory_cal)
        v0_2 = (u - 1) | 8
        if len(d2) % 4:
            d2 += b"\x00" * (4 - len(d2) % 4)
        lines_hdr.append((0xFF, f2))
        transform_parts.append(struct.pack("<BBH", v0_2, m, 0) + d2)

        if calib_data:
            bpl_cal = len(calib_data) // tinfo.lines_per_calibration_data
            for col in range(0, tinfo.line_width, 4):
                col_bytes = bytearray()
                for row in range(tinfo.lines_per_calibration_data):
                    p = 8 + row * bpl_cal + col
                    col_bytes.extend(calib_data[p : p + 4])
                lines_hdr.append((0xFFFFFFFF, col | (0x85 << 24)))
                inline_data.append(bytes(col_bytes))

        line_update = struct.pack("<L", len(lines_hdr))
        line_update += b"".join(struct.pack("<LL", mask, flg) for mask, flg in lines_hdr)
        line_update += b"".join(inline_data)
        chunks.append([0x30, line_update])
        chunks.append([0x43, b"".join(transform_parts)])

        req_lines = num_frames * lines_per_frame + 1
        return struct.pack("<BHH", 0x02, tinfo.bytes_per_line, req_lines) + prg.merge_chunks(chunks), lines_per_frame

    @staticmethod
    def _extract_pixels(averaged: bytes, tinfo: SensorTypeInfo) -> bytes:
        bpl = tinfo.bytes_per_line
        w = tinfo.line_width
        return b"".join(averaged[y * bpl + 8 : y * bpl + 8 + w] for y in range(tinfo.lines_per_calibration_data))

    @staticmethod
    def _save_pgm(path: Path, pixels: bytes, width: int = 112, height: int = 112) -> None:
        header = f"P5\n{width} {height}\n255\n".encode("ascii")
        path.write_bytes(header + pixels)

    def _load_calibration(self) -> tuple[bytes, bytes]:
        if not CALIB_FILE.exists():
            return b"", b""
        data = CALIB_FILE.read_bytes()
        cal_len, bg_len = struct.unpack_from("<II", data, 0)
        cal = data[8 : 8 + cal_len]
        bg = data[8 + cal_len : 8 + cal_len + bg_len]
        return cal, bg

    def calibrate(self) -> None:
        print("[*] NÃO toque no leitor biométrico durante a calibração!")
        self.connect_tls()
        try:
            ri = self.get_rom_info()
            rsp_75 = assert_status(self.tls.cmd(b"\x75"), "IDENTIFY_SENSOR")
            _, minor, major = struct.unpack_from("<LHH", rsp_75, 2)
            dinfo = dev_info_lookup(major, minor)
            tinfo = SensorTypeInfo.get_by_type(dinfo.type)
            factory_cal = self._get_factory_bits(0x0E00)[3][4:]

            # Carrega o patch de captura (6676 bytes, Frame 596 do 01b_reinit) antes de enviar cmd 0x02 grande
            assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_CAPTURE_PATCH), "BLOB_CAPTURE_PATCH")
            print("[+] Patch de captura (6676 bytes) carregado no sensor.")

            calib_data = b""
            bpl = tinfo.bytes_per_line
            for it in range(3):
                cmd02, lpf = self._build_capture_cmd_02(ri, dinfo, tinfo, factory_cal, calib_data=calib_data, num_frames=3)
                assert_status(self.tls.cmd(cmd02), f"CALIB_ITER_{it}")
                raw = self.usb.read_82(timeout=10000)
                avg = self._average_frame(raw, lpf, tinfo)
                scaled = b"".join(
                    avg[y * bpl : y * bpl + 8] + bytes(self._scale_cal(v) for v in avg[y * bpl + 8 : (y + 1) * bpl])
                    for y in range(tinfo.lines_per_calibration_data)
                )
                if calib_data:
                    calib_data = b"".join(
                        calib_data[y * bpl : y * bpl + 8]
                        + bytes(
                            self._add_s8(a, b)
                            for a, b in zip(
                                calib_data[y * bpl + 8 : (y + 1) * bpl],
                                scaled[y * bpl + 8 : (y + 1) * bpl],
                            )
                        )
                        for y in range(tinfo.lines_per_calibration_data)
                    )
                else:
                    calib_data = scaled
                px = self._extract_pixels(avg, tinfo)
                mean = sum(px) / len(px)
                std = (sum((v - mean) ** 2 for v in px) / len(px)) ** 0.5
                print(f"    Iteração {it + 1}/3 concluída (fundo mean={mean:.1f}, std={std:.1f})")

            # Captura imagem clean-slate (fundo final já calibrado)
            cmd02, lpf = self._build_capture_cmd_02(ri, dinfo, tinfo, factory_cal, calib_data=calib_data, num_frames=3)
            assert_status(self.tls.cmd(cmd02), "CALIB_CLEAN_SLATE")
            raw_bg = self.usb.read_82(timeout=10000)
            avg_bg = self._average_frame(raw_bg, lpf, tinfo)
            bg_px = self._extract_pixels(avg_bg, tinfo)
            bg_mean = sum(bg_px) / len(bg_px)
            bg_std = (sum((v - bg_mean) ** 2 for v in bg_px) / len(bg_px)) ** 0.5
            print(f"    Clean-slate capturado (mean={bg_mean:.1f}, std={bg_std:.1f})")

            CALIB_FILE.write_bytes(struct.pack("<II", len(calib_data), len(bg_px)) + calib_data + bg_px)
            self._save_pgm(POC_DIR / "clean_slate.pgm", bg_px, tinfo.line_width, tinfo.lines_per_calibration_data)
            print(f"[SUCESSO] Calibração salva em: {CALIB_FILE}")
        finally:
            self.close(do_reboot=True)

    @staticmethod
    def _postprocess_image(px: bytes, bg_px: bytes) -> tuple[bytes, float]:
        if bg_px and len(bg_px) == len(px):
            diffs = [p - b for p, b in zip(px, bg_px)]
            finger_score = sum(abs(d) for d in diffs) / len(diffs)
            s = sorted(diffs)
            lo = s[int(len(s) * 0.02)]
            hi = s[int(len(s) * 0.98)]
            span = max(1, hi - lo)
            norm = bytes(max(0, min(255, int((d - lo) * 255 / span))) for d in diffs)
            return norm, finger_score
        mean = sum(px) / len(px)
        std = (sum((v - mean) ** 2 for v in px) / len(px)) ** 0.5
        return px, std

    def _prepare_capture_session(self) -> tuple[bytes, int, SensorTypeInfo, bytes]:
        calib_data, bg_px = self._load_calibration()
        if not calib_data or not bg_px:
            raise RuntimeError("Calibração não encontrada. Rode primeiro: python3 poc_0081.py calibrate")
        ri = self.get_rom_info()
        rsp_75 = assert_status(self.tls.cmd(b"\x75"), "IDENTIFY_SENSOR")
        _, minor, major = struct.unpack_from("<LHH", rsp_75, 2)
        dinfo = dev_info_lookup(major, minor)
        tinfo = SensorTypeInfo.get_by_type(dinfo.type)
        factory_cal = self._get_factory_bits(0x0E00)[3][4:]
        assert_status(self.tls.cmd(b"\x06" + blobs_81.BLOB_CAPTURE_PATCH), "BLOB_CAPTURE_PATCH")
        cmd02, lpf = self._build_capture_cmd_02(ri, dinfo, tinfo, factory_cal, calib_data=calib_data, num_frames=3)
        return cmd02, lpf, tinfo, bg_px

    def _grab_one_frame(self, cmd02: bytes, lpf: int, tinfo: SensorTypeInfo, bg_px: bytes) -> tuple[bytes, float]:
        assert_status(self.tls.cmd(cmd02), "CMD_02_FRAME")
        raw = self.usb.read_82(timeout=10000)
        avg = self._average_frame(raw, lpf, tinfo)
        px = self._extract_pixels(avg, tinfo)
        return self._postprocess_image(px, bg_px)

    def _wait_touch_image(
        self,
        cmd02: bytes,
        lpf: int,
        tinfo: SensorTypeInfo,
        bg_px: bytes,
        timeout_s: float = 20.0,
        touch_threshold: float = 10.0,
    ) -> tuple[bytes, float]:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            _, score = self._grab_one_frame(cmd02, lpf, tinfo, bg_px)
            if score >= touch_threshold:
                time.sleep(0.15)
                img, score2 = self._grab_one_frame(cmd02, lpf, tinfo, bg_px)
                if score2 >= touch_threshold * 0.8:
                    return img, score2
            time.sleep(0.08)
        raise TimeoutError("Tempo esgotado aguardando dedo no leitor biométrico.")

    def _wait_finger_lift(
        self,
        cmd02: bytes,
        lpf: int,
        tinfo: SensorTypeInfo,
        bg_px: bytes,
        timeout_s: float = 15.0,
        lift_threshold: float = 5.5,
    ) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            _, score = self._grab_one_frame(cmd02, lpf, tinfo, bg_px)
            if score <= lift_threshold:
                return
            time.sleep(0.08)

    @staticmethod
    def _require_cv2():
        try:
            import cv2
            import numpy as np
            return cv2, np
        except ImportError:
            print("Erro: opencv-python-headless não instalado no venv.")
            print("Instale com: pip install opencv-python-headless")
            sys.exit(1)

    @classmethod
    def _enhance_fingerprint(cls, pixels: bytes, width: int = 112, height: int = 112):
        cv2, np = cls._require_cv2()
        img = np.frombuffer(pixels, dtype=np.uint8).reshape((height, width)).astype(np.float32)

        # Remove leve padrão alternado (linhas/colunas pares vs ímpares) típico de matriz capacitiva
        even_r, odd_r = img[0::2, :].mean(), img[1::2, :].mean()
        img[0::2, :] -= (even_r - odd_r) * 0.5
        img[1::2, :] += (even_r - odd_r) * 0.5
        even_c, odd_c = img[:, 0::2].mean(), img[:, 1::2].mean()
        img[:, 0::2] -= (even_c - odd_c) * 0.5
        img[:, 1::2] += (even_c - odd_c) * 0.5

        img = np.clip(img, 0, 255).astype(np.uint8)
        up = cv2.resize(img, (width * 2, height * 2), interpolation=cv2.INTER_CUBIC)
        blur = cv2.GaussianBlur(up, (3, 3), 0.9)
        clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
        return clahe.apply(blur)

    @classmethod
    def _extract_features(cls, enhanced_img):
        cv2, np = cls._require_cv2()
        sift = cv2.SIFT_create(nfeatures=400, contrastThreshold=0.02, edgeThreshold=15)
        kps, desc = sift.detectAndCompute(enhanced_img, None)
        if not kps or desc is None or len(kps) < 8:
            return np.zeros((0, 2), dtype=np.float32), np.zeros((0, 128), dtype=np.float32)
        pts = np.array([kp.pt for kp in kps], dtype=np.float32)
        return pts, desc.astype(np.float32)

    @classmethod
    def _match_features(cls, pts1, desc1, pts2, desc2) -> tuple[int, int]:
        """Retorna (inliers_geometricos, good_matches_lowe) usando RANSAC rígido/similaridade."""
        cv2, np = cls._require_cv2()
        if len(desc1) < 8 or len(desc2) < 8:
            return 0, 0
        bf = cv2.BFMatcher(cv2.NORM_L2)
        matches = bf.knnMatch(desc1, desc2, k=2)
        good = []
        for pair in matches:
            if len(pair) == 2 and pair[0].distance < 0.78 * pair[1].distance:
                good.append(pair[0])
        if len(good) < 4:
            return 0, len(good)

        src = np.float32([pts1[m.queryIdx] for m in good]).reshape(-1, 1, 2)
        dst = np.float32([pts2[m.trainIdx] for m in good]).reshape(-1, 1, 2)
        mat, mask = cv2.estimateAffinePartial2D(
            src, dst, method=cv2.RANSAC, ransacReprojThreshold=5.0, maxIters=2000, confidence=0.99
        )
        if mat is None or mask is None:
            return 0, len(good)

        # Verifica escala próxima de 1.0 (dedo no mesmo sensor não muda de tamanho)
        scale = float((mat[0, 0] ** 2 + mat[0, 1] ** 2) ** 0.5)
        if not (0.85 <= scale <= 1.15):
            return 0, len(good)

        inliers = int(mask.ravel().sum())
        return inliers, len(good)

    def capture_raw(self, out_path: Path, wait_finger: bool = True) -> None:
        self.connect_tls()
        try:
            cmd02, lpf, tinfo, bg_px = self._prepare_capture_session()
            if wait_finger:
                print("[*] Aguardando dedo no leitor biométrico (até 20s)...")
                img, score = self._wait_touch_image(cmd02, lpf, tinfo, bg_px)
            else:
                print("[*] Coloque e MANTENHA o dedo no leitor biométrico agora! Capturando em 2 segundos...")
                time.sleep(2.0)
                img, score = self._grab_one_frame(cmd02, lpf, tinfo, bg_px)
            self._save_pgm(out_path, img, tinfo.line_width, tinfo.lines_per_calibration_data)
            print(f"[SUCESSO] Digital capturada (score={score:.1f}) e salva em: {out_path}")
        finally:
            self.close(do_reboot=True)

    def enroll(self, finger_name: str, samples: int = 8) -> None:
        cv2, np = self._require_cv2()
        DB_DIR.mkdir(parents=True, exist_ok=True)
        finger_dir = DB_DIR / finger_name
        finger_dir.mkdir(parents=True, exist_ok=True)

        print(f"[*] Cadastrando biometria '{finger_name}' ({samples} toques).")
        print("[*] Dica: varie levemente posição/ângulo do dedo entre os toques para melhor reconhecimento.")
        self.connect_tls()
        try:
            cmd02, lpf, tinfo, bg_px = self._prepare_capture_session()
            saved_pts = []
            saved_desc = []

            for idx in range(1, samples + 1):
                print(f"\n  [{idx}/{samples}] Encoste o dedo no leitor...")
                img, score = self._wait_touch_image(cmd02, lpf, tinfo, bg_px)
                enhanced = self._enhance_fingerprint(img, tinfo.line_width, tinfo.lines_per_calibration_data)
                pts, desc = self._extract_features(enhanced)
                if len(pts) < 12:
                    print(f"      [!] Toque com poucos pontos ({len(pts)}, score={score:.1f}). Tente posicionar melhor.")
                    print("      Retire o dedo...")
                    self._wait_finger_lift(cmd02, lpf, tinfo, bg_px)
                    # Repete este índice se falhar? Mantém simples e coleta novamente na próxima iteração:
                    img, score = self._wait_touch_image(cmd02, lpf, tinfo, bg_px)
                    enhanced = self._enhance_fingerprint(img, tinfo.line_width, tinfo.lines_per_calibration_data)
                    pts, desc = self._extract_features(enhanced)

                saved_pts.append(pts)
                saved_desc.append(desc)
                cv2.imwrite(str(finger_dir / f"sample_{idx:02d}.png"), enhanced)
                print(f"      [+] Amostra {idx}/{samples} capturada! (score={score:.1f}, keypoints={len(pts)})")

                if idx < samples:
                    print("      Retire o dedo...")
                    self._wait_finger_lift(cmd02, lpf, tinfo, bg_px)

            # Salva banco de descritores
            arrays = {}
            for i, (p, d) in enumerate(zip(saved_pts, saved_desc)):
                arrays[f"pts_{i}"] = p
                arrays[f"desc_{i}"] = d
            np.savez_compressed(finger_dir / "templates.npz", **arrays)
            meta = {
                "finger": finger_name,
                "samples": len(saved_pts),
                "enrolled_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            (finger_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            print(f"\n[SUCESSO] Biometria '{finger_name}' registrada com {len(saved_pts)} amostras em {finger_dir}")
        finally:
            self.close(do_reboot=True)

    def verify(self, threshold: int = 12) -> bool:
        _, np = self._require_cv2()
        if not DB_DIR.exists():
            print("[!] Nenhuma biometria cadastrada ainda. Rode: python3 poc_0081.py enroll <nome>")
            return False

        enrolled = []
        for fdir in sorted(DB_DIR.iterdir()):
            tpl_file = fdir / "templates.npz"
            if fdir.is_dir() and tpl_file.exists():
                data = np.load(tpl_file)
                n = len(data.files) // 2
                samples = [(data[f"pts_{i}"], data[f"desc_{i}"]) for i in range(n)]
                enrolled.append((fdir.name, samples))

        if not enrolled:
            print("[!] Nenhuma biometria cadastrada. Rode: python3 poc_0081.py enroll <nome>")
            return False

        self.connect_tls()
        try:
            cmd02, lpf, tinfo, bg_px = self._prepare_capture_session()
            print(f"[*] Aguardando dedo para verificação ({len(enrolled)} biometria(s) cadastrada(s))...")
            img, score = self._wait_touch_image(cmd02, lpf, tinfo, bg_px)
            enhanced = self._enhance_fingerprint(img, tinfo.line_width, tinfo.lines_per_calibration_data)
            pts_live, desc_live = self._extract_features(enhanced)
            print(f"[+] Leitura capturada (score={score:.1f}, keypoints={len(pts_live)}). Comparando...")

            best_finger = None
            best_inliers = 0
            for fname, samples in enrolled:
                inlier_list = []
                for pts_tpl, desc_tpl in samples:
                    inl, _ = self._match_features(pts_live, desc_live, pts_tpl, desc_tpl)
                    inlier_list.append(inl)
                top = max(inlier_list) if inlier_list else 0
                top2_sum = sum(sorted(inlier_list, reverse=True)[:2])
                print(f"    -> {fname:20s}: max_inliers={top:3d} (top2_sum={top2_sum:3d}, por_amostra={inlier_list})")
                if top > best_inliers:
                    best_inliers = top
                    best_finger = fname

            if best_inliers >= threshold:
                print(f"\n[MATCH] Biometria RECONHECIDA: '{best_finger}' (inliers={best_inliers} >= {threshold})")
                return True
            print(f"\n[NO MATCH] Biometria NÃO reconhecida (melhor: {best_finger} com {best_inliers} < {threshold})")
            return False
        finally:
            self.close(do_reboot=True)

    @staticmethod
    def list_enrolled() -> None:
        if not DB_DIR.exists():
            print("Nenhuma biometria cadastrada.")
            return
        found = False
        for fdir in sorted(DB_DIR.iterdir()):
            meta_file = fdir / "meta.json"
            if fdir.is_dir() and meta_file.exists():
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                print(f"  - {meta['finger']:20s} ({meta['samples']} amostras, cadastrado em {meta['enrolled_at']})")
                found = True
        if not found:
            print("Nenhuma biometria cadastrada.")

    def clear_enrolled(self, finger_name: str | None = None, wipe_flash: bool = False) -> None:
        import shutil

        if finger_name:
            target = DB_DIR / finger_name
            if target.exists():
                shutil.rmtree(target)
                print(f"[+] Biometria '{finger_name}' removida.")
            else:
                print(f"[!] Biometria '{finger_name}' não encontrada.")
        else:
            if DB_DIR.exists():
                shutil.rmtree(DB_DIR)
                print("[+] Todas as biometrias locais foram limpas.")
            else:
                print("Nenhuma biometria local para limpar.")

        if wipe_flash:
            print("[*] Limpando Partição 4 (banco na flash do sensor)...")
            self.connect_tls()
            try:
                self.erase_flash(4)
                print("[+] Partição 4 da flash limpa com sucesso.")
            finally:
                self.close(do_reboot=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Protótipo de driver Synaptics 06cb:0081")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("pair", help="Faz factory reset (0x10) e pareia o sensor com este Linux")
    sub.add_parser("info", help="Abre sessão TLS 1.2 e mostra status/info do sensor")
    sub.add_parser("calibrate", help="Executa calibração de 3 passos (NÃO encoste o dedo!)")

    p_cap = sub.add_parser("capture", help="Captura imagem 112x112 calibrada da digital em PGM")
    p_cap.add_argument("output", nargs="?", default=str(POC_DIR / "capture.pgm"))

    p_enr = sub.add_parser("enroll", help="Registra uma biometria no banco local")
    p_enr.add_argument("finger", help="Nome da digital (ex: indicador-direito)")
    p_enr.add_argument("--samples", type=int, default=8, help="Quantidade de toques (padrão: 8)")

    p_ver = sub.add_parser("verify", help="Verifica se um toque bate com alguma biometria cadastrada")
    p_ver.add_argument("--threshold", type=int, default=12, help="Mínimo de inliers geométricos (padrão: 12)")

    sub.add_parser("list", help="Lista as biometrias cadastradas")

    p_clr = sub.add_parser("clear", help="Limpa uma biometria específica ou todas")
    p_clr.add_argument("finger", nargs="?", default=None, help="Nome da digital (omita para limpar todas)")
    p_clr.add_argument("--flash", action="store_true", help="Também apaga a Partição 4 na flash do sensor")

    args = parser.parse_args()
    drv = Driver0081()
    if args.cmd == "pair":
        drv.pair()
    elif args.cmd == "info":
        drv.info()
    elif args.cmd == "calibrate":
        drv.calibrate()
    elif args.cmd == "capture":
        drv.capture_raw(Path(args.output))
    elif args.cmd == "enroll":
        drv.enroll(args.finger, samples=args.samples)
    elif args.cmd == "verify":
        ok = drv.verify(threshold=args.threshold)
        sys.exit(0 if ok else 1)
    elif args.cmd == "list":
        drv.list_enrolled()
    elif args.cmd == "clear":
        drv.clear_enrolled(args.finger, wipe_flash=args.flash)


if __name__ == "__main__":
    main()
