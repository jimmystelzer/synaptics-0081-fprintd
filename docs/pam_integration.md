# Integração com `fprintd`, KDE Plasma 6 e PAM no CachyOS

Este guia ativa o leitor biométrico **Synaptics `06cb:0081`** como um dispositivo de biometria nativo do sistema (`net.reactivated.Fprint`) no CachyOS (KDE Plasma 6 + `plasmalogin`).

---

## 1. Instalar `fprintd` (clientes + `pam_fprintd.so`) e nosso daemon

```bash
# 1. Instala fprintd-enroll, fprintd-verify, fprintd-list, fprintd-delete e pam_fprintd.so
sudo pacman -S fprintd

# 2. Instala e inicia o serviço synaptics-0081-fprintd (substitui o fprintd padrão via systemd/D-Bus)
cd ~/Development/synaptics-06cb-0081/service
sudo ./install.sh
```

Verifique se o serviço está respondendo via D-Bus:
```bash
fprintd-list "$USER"
```
*(Se ainda não houver digitais cadastradas para o serviço, vai retornar lista vazia ou "no fingers enrolled" — o importante é detectar o dispositivo `Synaptics 06cb:0081 (Yoga 520)` sem erro de conexão!)*

---

## 2. Cadastrar e validar sua digital pelos comandos oficiais (ou KDE Configurações)

```bash
# Cadastra o indicador direito (8 toques, variando levemente posição/ângulo):
fprintd-enroll -f right-index-finger

# Testa a verificação (teste com o dedo certo e depois com um dedo errado!):
fprintd-verify
```

Você também pode gerenciar suas digitais graficamente em:
**Configurações do Sistema (KDE) → Usuários → [Seu Usuário] → Configurar Autenticação por Impressão Digital**.

Para acompanhar logs e pontuação (`inliers`) em tempo real:
```bash
journalctl -u synaptics-0081-fprintd.service -f
```

---

## 3. Ativar no PAM (`sudo`, tela de bloqueio KDE, `polkit` e login `plasmalogin`)

> **REGRA DE OURO DE SEGURANÇA PAM:** antes de editar qualquer arquivo em `/etc/pam.d/`, abra um **segundo terminal com `sudo -i`** (sessão `root` aberta) e **só feche** depois de testar que o novo login/`sudo` funciona tanto com digital quanto com senha!

### A. `sudo` (`/etc/pam.d/sudo`)
Edite `/etc/pam.d/sudo` e adicione a linha `auth sufficient pam_fprintd.so` **no topo** (antes do `include system-auth`):

```text
#%PAM-1.0
auth        sufficient  pam_fprintd.so
auth        include     system-auth
account     include     system-auth
session     include     system-auth
session     optional    pam_systemd.so class=none
```

Teste em um **novo terminal** (mantendo seu terminal `root` aberto):
```bash
sudo -k && sudo true
```
- Encostar o dedo cadastrado → libera na hora!
- Pressionar Ctrl+C / errar 3x / esperar timeout → cai automaticamente para senha!

### B. Tela de bloqueio do KDE Plasma (`kscreenlocker`)
O CachyOS/KDE Plasma 6 **já vem** com `/usr/lib/pam.d/kde-fingerprint` configurado com `-auth required pam_fprintd.so`!
Ou seja, assim que você cadastrar sua digital com `fprintd-enroll`, **a tela de bloqueio (`Meta+L`) já passa a aceitar biometria automaticamente** (mantendo a senha disponível em paralelo!).

### C. Polkit — diálogos gráficos de administrador (`/etc/pam.d/polkit-1`)
Copie o padrão para `/etc/pam.d/polkit-1` e adicione `pam_fprintd.so` no topo:

```bash
sudo cp /usr/lib/pam.d/polkit-1 /etc/pam.d/polkit-1
```
Deixe `/etc/pam.d/polkit-1` assim:
```text
#%PAM-1.0
auth       sufficient   pam_fprintd.so
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    include      system-auth
```

### D. Login inicial no `plasmalogin` (`/etc/pam.d/plasmalogin`)
> **Nota sobre KWallet:** ao entrar apenas com digital no login inicial, o `pam_kwallet5` não recebe a senha de login para destravar automaticamente a carteira KWallet (pode pedir a senha do KWallet uma vez após o login — isso é comportamento padrão do Linux/KDE com qualquer leitor biométrico).

Se quiser ativar também no `plasmalogin`:
```bash
sudo cp /usr/lib/pam.d/plasmalogin /etc/pam.d/plasmalogin
```
Adicione `auth sufficient pam_fprintd.so` na primeira linha `auth` de `/etc/pam.d/plasmalogin`:
```text
#%PAM-1.0
auth        sufficient  pam_fprintd.so
auth        include     system-login
-auth       optional    pam_gnome_keyring.so
-auth       optional    pam_kwallet5.so
...
```

---

## 4. Desinstalação / Rollback

Para remover completamente o serviço e restaurar o `fprintd` padrão:
```bash
sudo ~/Development/synaptics-06cb-0081/service/uninstall.sh
```
