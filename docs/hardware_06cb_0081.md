# Hardware Notes — Synaptics `06cb:0081` (Lenovo Yoga 520-14IKB)

## Informações do Host Coletadas (2026-12-15)

- **OS:** CachyOS (Arch Linux), kernel `7.3.8-1-cachyos`
- **CPU / RAM:** 4 vCPUs, 7.5 GiB RAM (Lenovo Yoga 520-14IKB)
- **Virtualização:** `/dev/kvm` disponível (`crw-rw-rw-`)
- **Módulo USB Monitor:** `/lib/modules/7.3.8-1-cachyos/kernel/drivers/usb/mon/usbmon.ko.zst` disponível

## Descritor USB (`lsusb -v -d 06cb:0081`)

- **Bus/Device inicial:** `Bus 001 Device 003`
- **VID:PID:** `06cb:0081` (Synaptics, Inc.)
- **bcdUSB:** `2.00` (Full Speed, 12 Mbps)
- **bcdDevice:** `1.64`
- **iSerial:** `<REDACTED_SERIAL>` (6 bytes hex)
- **bDeviceClass / SubClass / Protocol:** `255 / 16 / 255` (Vendor Specific)
- **MaxPower:** `100mA` (Bus Powered, Remote Wakeup)

### Mapa de Endpoints (Interface 0)

| Endpoint | Direção | Tipo | MaxPacketSize | Interval | Função Esperada (Família VFS75xx) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x01` | OUT | Bulk | 64 bytes | 0 | Envio de comandos / payloads / TLS TX |
| `0x81` | IN | Bulk | 64 bytes | 0 | Respostas de comando / TLS RX |
| `0x82` | IN | Bulk | 64 bytes | 0 | Transferência de dados maiores / captura |
| `0x83` | IN | Interrupt | 8 bytes | 4 ms | Notificações de evento (dedo no sensor, etc.) |
| `0x84` | IN | Interrupt | 16 bytes | 10 ms | Eventos secundários / estado |

## Referências da Comunidade (Reverse Engineering)

1. **`uunicorn/python-validity` (Issue #41 — Support for `06cb:0081`):**
   - Tentar inicializar o `06cb:0081` com os blobs do `06cb:009a` (`blobs_9a.py`) falha em `init_hardcoded` com erro `04be`.
   - Indica que o protocolo base de transporte é muito próximo, mas os blobs de inicialização / firmware (`xpfwext` ou tabela de init) são específicos do `0081`.
2. **`nmikhailov/Validity90`:**
   - Contém documentação do protocolo TLS, derivação de chaves, estrutura de comandos (`0x01` ROM info, partições flash, pareamento) e um dissector Lua para Wireshark.
3. **`Popax21/synaTudor`:**
   - Referência adicional para engenharia reversa de sensores Synaptics Tudor/Metallica modernos com TLS/WUDF.

## Resultado do Probe `ROM_INFO` (comando `0x01`) — 2026-12-15

```text
HEX (38 bytes):
00 00 f0 b0 5e 54 a4 00 00 00 06 07 01 30 00 01 00 00 XX XX XX XX XX XX 00 23 00 00 00 00 01 00 00 00 00 00 00 07
```

- **Status:** `0x0000` (OK)
- **Build timestamp:** `1415491824` (`2014-11-09T00:10:24+00:00`, assinatura `f0 b0 5e 54`)
- **Build number:** `164` (`0xa4`)
- **Firmware version:** `6.7`
- **Target:** `0x01`
- **Product byte:** `0x30` (**Metallica / VFS75xx — mesma ROM base do `138a:0090`!**)
- **Silicon rev / Formal release:** `0x00` / `1`
- **Serial (chip, nibble-swapped):** bytes `[18:24]` correspondem ao `iSerial` USB com os nibbles de cada byte invertidos
- **Device state (último byte):** `0x07`

## Checklist de Investigação

- [x] Rodar `poc/probe_device.py` e registrar a saída completa do comando `0x01` (`ROM_INFO`).
- [ ] Baixar o driver oficial do Yoga 520-14IKB no site da Lenovo e extrair os arquivos em `driver_extract/`.
- [ ] Verificar no `.inf` e nas DLLs (`synaWudfBioUsb*.dll`) se há arquivos `.xpfwext`, `.bin` ou blobs embarcados, e se o driver opera em modo **MOC** ou **MOH**.
- [ ] Subir a VM Windows enxuta e capturar `01_init`, `02_enroll`, `03_verify`, `04_delete`.
- [ ] Rodar `capture/analyze_pcap.py` para confirmar exatamente onde o handshake TLS começa e o que é enviado em texto claro antes dele.
