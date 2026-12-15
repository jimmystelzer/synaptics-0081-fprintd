#!/usr/bin/env python3
"""
Utilitário CLI de configuração inicial do synaptics-0081-fprintd.
Uso:
  sudo synaptics-0081-setup            # Executa pair + calibrate (configuração inicial completa)
  sudo synaptics-0081-setup pair       # Apenas factory reset + pareamento TLS 1.2
  sudo synaptics-0081-setup calibrate  # Apenas calibração analógica (sem dedo no leitor)
  sudo synaptics-0081-setup info       # Testa sessão TLS 1.2 com o sensor
"""

import argparse
import os
import subprocess
import sys
import time

sys.path.insert(0, "/usr/lib/synaptics-0081-fprintd")
from synaptics_0081_core import Synaptics0081Engine  # noqa: E402


def _service_is_active() -> bool:
    res = subprocess.run(
        ["systemctl", "is-active", "--quiet", "synaptics-0081-fprintd.service"],
        check=False,
    )
    return res.returncode == 0


def main() -> None:
    if os.geteuid() != 0:
        print("Este comando deve ser executado como root: sudo synaptics-0081-setup", file=sys.stderr)
        sys.exit(1)

    parser = argparse.ArgumentParser(description="Configuração inicial do leitor Synaptics 06cb:0081")
    parser.add_argument(
        "action",
        nargs="?",
        default="init",
        choices=["init", "pair", "calibrate", "info"],
        help="Ação a executar (padrão: init = pair + calibrate)",
    )
    args = parser.parse_args()

    was_active = _service_is_active()
    if was_active:
        print("[*] Pausando synaptics-0081-fprintd.service temporariamente...")
        subprocess.run(["systemctl", "stop", "synaptics-0081-fprintd.service"], check=True)

    engine = Synaptics0081Engine()
    try:
        if args.action in ("init", "pair"):
            print("[1/2] Executando factory reset e pareamento TLS 1.2 com o sensor 06cb:0081...")
            engine.pair()
            print("      Pareamento concluído! Aguardando sensor reiniciar...")
            time.sleep(2.0)

        if args.action in ("init", "calibrate"):
            print("[2/2] Executando calibração analógica (NÃO encoste o dedo no leitor)...")
            stats = engine.calibrate()
            for idx, (mean, std) in enumerate(stats[:3], start=1):
                print(f"      Iteração {idx}/3: mean={mean:.1f}, std={std:.1f}")
            print(f"      Clean-slate : mean={stats[-1][0]:.1f}, std={stats[-1][1]:.1f}")
            print(f"[OK] Calibração salva em {engine.calib_file}")

        if args.action == "info":
            info = engine.check_connection()
            print(f"[OK] Sessão TLS 1.2 ativa! ROM={info['rom']} product={info['product']} state={info['state']}")
    finally:
        if was_active:
            print("[*] Reiniciando synaptics-0081-fprintd.service...")
            subprocess.run(["systemctl", "start", "synaptics-0081-fprintd.service"], check=True)


if __name__ == "__main__":
    main()
