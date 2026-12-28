# Adamastor SOC · aplicar atualizações. Corre localmente pelo agente (como root), só quando o Vigia
# autoriza o anel deste servidor; o modo vem validado pelo agente (seguranca ou tudo).
# VF_MODE=seguranca: só atualizações de segurança · VF_MODE=tudo: todas.
# VF_SEC_PKGS: pacotes de segurança (fallback no Debian/Ubuntu sem unattended-upgrades).
# Linhas "@@chave valor" são para o VulnFlux; o resto é a saída do gestor de pacotes (fica no registo).
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
has() { command -v "$1" >/dev/null 2>&1; }
SUDO="sudo -n"
[ "$(id -u)" = 0 ] && SUDO=""
MODE=${VF_MODE:-seguranca}
rc=0
if has apt-get; then
  echo "@@pkg apt"
  $SUDO apt-get update -qq || { echo "@@error sem permissão para apt-get (perfil atualizar em falta)"; exit 3; }
  OPTS="-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
  if [ "$MODE" = tudo ]; then
    # shellcheck disable=SC2086
    $SUDO apt-get $OPTS dist-upgrade; rc=$?
  elif has unattended-upgrade && { [ -z "$SUDO" ] || $SUDO -l unattended-upgrade >/dev/null 2>&1; }; then
    echo "@@method unattended-upgrade"
    $SUDO unattended-upgrade -v; rc=$?
  elif [ -n "${VF_SEC_PKGS:-}" ]; then
    echo "@@method only-upgrade"
    # shellcheck disable=SC2086
    $SUDO apt-get $OPTS install --only-upgrade $VF_SEC_PKGS; rc=$?
  else
    echo "@@method nada"
  fi
elif has dnf || has yum; then
  P=dnf; has dnf || P=yum
  echo "@@pkg $P"
  if [ "$MODE" = tudo ]; then $SUDO "$P" -y upgrade; rc=$?
  else $SUDO "$P" -y upgrade --security; rc=$?; fi
elif has zypper; then
  echo "@@pkg zypper"
  if [ "$MODE" = tudo ]; then $SUDO zypper --non-interactive update; rc=$?
  else $SUDO zypper --non-interactive patch --category security; rc=$?; fi
else
  echo "@@error gestor de pacotes não suportado"; exit 4
fi
echo "@@rc $rc"
if [ -f /var/run/reboot-required ]; then echo "@@reboot 1"
elif has needs-restarting; then needs-restarting -r >/dev/null 2>&1; [ $? -eq 1 ] && echo "@@reboot 1" || echo "@@reboot 0"
else echo "@@reboot 0"; fi
echo "@@end 1"
