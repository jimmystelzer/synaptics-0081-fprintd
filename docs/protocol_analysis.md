# Análise do Protocolo USB — Synaptics `06cb:0081` (Lenovo Yoga 520-14IKB)

Análise baseada nas capturas `usbmon` reais (`01_init`, `01b_reinit`, `02_enroll`, `03_verify`, `04_deleta`) e na inspeção do driver oficial Lenovo `f9y103af.exe` (`5.5.2613.1050` — `synaWudfBioUsb.dll` + `synaAdvAdapter.dll`).

---

## 1. Descoberta Principal: Arquitetura `EohMohStgOnFlash` + TLS 1.2 (`0xc005`)

1. **Modo de operação:**
   Strings de `synaWudfBioUsb.dll` + tamanhos dos pacotes capturados confirmam que o `06cb:0081` usa **`CEohMohStgOnFlashEIV`** (*Enroll-on-Host, Match-on-Host, Storage-on-Flash*):
   - **`02_enroll` (3,2 MB):** o sensor envia **110 capturas de ~13,6 KB** (`2 × 4864B + 3909B`, frames de imagem bruta ~112×112 da digital) dentro do túnel TLS, e ao final o host grava o template (~32 KB, pacote OUT `32293B`) na flash SPI interna do sensor.
   - **`03_verify` (537 KB):** o host lê o template armazenado na flash (`32261B`, 2x), captura **14 frames de ~13,6 KB** via TLS (`28 × 4864B + 14 × 3909B`, 2 toques), e executa `CMatchImageToTemplates::Match` no host.
   - **`04_deleta` (24 KB):** apenas pequenos comandos TLS (`69B`–`2757B`) removendo o registro na flash.
   - **Implicação excelente para Linux:** como o sensor entrega **imagens brutas da digital** (não depende de matching proprietário fechado no chip), além do protótipo em Python podemos futuramente integrá-lo diretamente ao **`libfprint`** como driver de imagem (usando o motor de matching NBIS nativo do `libfprint`!).

2. **Protocolo TLS 1.2 idêntico ao `Validity90` / `python-validity`:**
   - Comando de handshake: `44 00 00 00` + registro TLS 1.2 (`16 03 03 ...`)
   - Cipher suite selecionada pelo sensor: **`0xc005` (`TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA`)**
   - Curva elíptica: **`secp256r1` (P-256)** (`0x0017`)
   - Certificado do cliente: formato compacto proprietário Validity de **184 bytes (`0x00b8`)**
   - Tráfego pós-handshake: registros TLS 1.2 `17 03 03 ...` (`ApplicationData`) trafegando em `EP 0x01` (OUT) e `EP 0x81` (IN), com notificações de 5 bytes em `EP 0x83` (Interrupt).

3. **Por que o `python-validity` (Issue #41) falhava no `06cb:0081`:**
   No `synaWudfBioLenovoLBG.inf`, os arquivos `.xpfwext` estão comentados (`FW extensions not used for this Customer Project`). Os dois blobs de inicialização ficam **embutidos diretamente dentro de `synaWudfBioUsb.dll`** e foram confirmados byte-a-byte contra o tráfego USB:
   - **`BLOB_INIT_1`:** 484 bytes em `synaWudfBioUsb.dll @ 0x1898a0` (`sha256: 7071967a90f5a5ad...`) — enviado com opcode `0x06` (`485 bytes` totais).
   - **`BLOB_INIT_2`:** 11.492 bytes em `synaWudfBioUsb.dll @ 0x189a90` (`sha256: 86f331d912cb02d4...`) — enviado com opcode `0x06` (`11.493 bytes` totais).

---

## 2. Sequência Exata de Inicialização e Pareamento Capturada

### A. Reset / Re-inicialização inicial (`01_init`, addr 3)
1. `01` → `ROM_INFO` (38 bytes, `6.7 build 164 product 0x30`)
2. `19` → `GET_FW_INFO` (68 bytes)
3. `43 02` → `b0 04`
4. `06` + **`BLOB_INIT_1`** (485 bytes) → `00 00`
5. `3e` → `PARTITION_INFO` (76 bytes)
6. `40 01 01 00 00 00 00 00 00 00 10 00 00` → leitura da partição 1 (4096 bytes)
7. `01` → `ROM_INFO`
8. `06` + **`BLOB_INIT_2`** (11.493 bytes) → `00 00`
9. `10 <97 bytes>` → `00 00` (factory reset / limpa flash; leva ~1,6s)
10. `1a` → `00 00`
11. `05 02 00` → `00 00` (reinicia sensor)

### B. Provisionamento TLS (`01b_reinit`, addr 5)
1. `01`, `19`, `06` + **`BLOB_INIT_1`** (485 bytes)
2. `3e` → 16 bytes (flash limpa/sem partições)
3. `08 5c 20 00 80 07 00 00 00 04` → `00 00`
4. `07 80 20 00 80 04` → `00 00 03 00 00 00`
5. `75` → `00 00 00 00 00 00 05 00 90 01`
6. `06` + **`BLOB_INIT_2`** (11.493 bytes) → `00 00`
7. **`4f <1136 bytes>`** → cria tabela de partições na flash + provisiona chave ECDSA P-256 do host → sensor devolve certificado cliente assinado de 184 bytes (`b8 00 00 00 17 00 00 00 ...`)
8. `01` → `ROM_INFO` (byte 17 muda de `0x00` para `0x0a`)
9. `50` → retorna dados/certificados TLS do sensor (926 bytes)
10. `1a` → `00 00`
11. **`44 00 00 00` + TLS 1.2 Handshake (`0xc005`)** → sessão criptografada estabelecida!

### C. Inicialização Normal Pós-Provisionamento (`01b_reinit`, addr 6)
1. `01`, `19`, `43 02`
2. `06` + **`BLOB_INIT_1`** (485 bytes) — *apenas o Blob 1 é necessário no boot normal!*
3. `3e` → 76 bytes (partições já existem)
4. `40 01 01 ...` → lê partição 1 (no Windows, o driver guarda sua chave privada TLS protegida com DPAPI `d0 8c 9d df ...` dentro dessa partição)
5. **`44 00 00 00` + TLS 1.2 Handshake (`0xc005`)** → sessão pronta!

---

## 3. Próximo Marco do Protótipo Python

1. Rodar `poc/extract_blobs.py` para gerar `poc/blobs_81.py`.
2. Implementar `poc/tls_session.py` em Python (reutilizando a estrutura `0x4f` / certificado 184B / TLS 1.2 `0xc005` do `Validity90`/`python-validity`) para:
   - Parear o sensor com um par de chaves ECDSA P-256 gerado localmente pelo nosso script;
   - Abrir uma **sessão TLS 1.2 real e autenticada** direto do CachyOS!
3. Com o túnel TLS aberto a partir do Python, testar os comandos internos VFS75xx para **capturar uma imagem real da digital (`fingerprint.png`)**, e então implementar **enroll / verify / delete**!
