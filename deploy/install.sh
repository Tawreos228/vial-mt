#!/usr/bin/env bash
set -euo pipefail

REPO="Tawreos228/vial-mt"
INSTALL_DIR="/opt/vial-mt"
PORT="${VIAL_PORT:-24444}"
TLS_DOMAIN="${VIAL_TLS_DOMAIN:-yandex.ru}"
PUBLIC_HOST_OVERRIDE="${VIAL_DOMAIN:-}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Запустите скрипт от root (sudo bash install.sh)" >&2
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Неподдерживаемая архитектура: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

for cmd in curl tar openssl ip iptables; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y -qq curl tar openssl iproute2 iptables
    break
  fi
done

mkdir -p "${INSTALL_DIR}/deploy"

echo "[1/5] Скачивание последнего релиза vial-mt (linux-${ARCH})..."
LATEST_URL="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
  | grep -oE "https://[^\"]+linux-${ARCH}\\.tar\\.gz" | head -n 1)"

if [[ -z "${LATEST_URL}" ]]; then
  echo "Не удалось найти архив релиза в ${REPO}" >&2
  exit 1
fi

TMP_TAR="$(mktemp /tmp/vial-mt.XXXXXX.tar.gz)"
curl -fsSL "${LATEST_URL}" -o "${TMP_TAR}"
tar -xzf "${TMP_TAR}" -C "${INSTALL_DIR}"
rm -f "${TMP_TAR}"
chmod +x "${INSTALL_DIR}/vial-mt"

PUB_IP="$(curl -4 -fsSL --max-time 5 https://ifconfig.me || curl -4 -fsSL --max-time 5 https://api.ipify.org)"
PUB_HOST="${PUBLIC_HOST_OVERRIDE:-${PUB_IP}}"
NIC="$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
NIC="${NIC:-eth0}"

if [[ ! -f "${INSTALL_DIR}/config.json" ]]; then
  echo "[2/5] Генерация ${INSTALL_DIR}/config.json (host=${PUB_HOST}, iface=${NIC}, port=${PORT})..."
  SECRET="$("${INSTALL_DIR}/vial-mt" -gen-secret)"
  cat > "${INSTALL_DIR}/config.json" <<EOF
{
  "listen_addr": "0.0.0.0:${PORT}",
  "public_host": "${PUB_HOST}",
  "public_port": ${PORT},
  "stats_addr": "127.0.0.1:9445",
  "state_file": "adaptive_state.json",
  "tls_domain": "${TLS_DOMAIN}",
  "tls_domains": [
    "${TLS_DOMAIN}",
    "ozon.ru",
    "ubuntu.com",
    "dl.google.com"
  ],
  "use_middle_proxy": true,
  "direct_fallback": true,
  "proxy_secret_path": "${INSTALL_DIR}/proxy-secret",
  "proxy_config_path": "${INSTALL_DIR}/proxy-multi.conf",
  "handshake_timeout_sec": 12,
  "users": {
    "main": "${SECRET}"
  },
  "desync": {
    "enabled": true,
    "interface": "${NIC}",
    "port": ${PORT},
    "syn_queue_num": 243,
    "out_queue_num": 244,
    "default_strategy": "S5_COMBO_STEALTH",
    "adaptive": true
  },
  "shaper": {
    "enabled": true,
    "clone_shadow_tls": true,
    "startup_burst_bytes": 16384,
    "min_record_bytes": 180,
    "max_record_bytes": 1320,
    "max_jitter_ms": 5
  }
}
EOF
  chmod 600 "${INSTALL_DIR}/config.json"
else
  echo "[2/5] Найден существующий ${INSTALL_DIR}/config.json — оставляем без изменений."
fi

echo "[3/5] Настройка лимитов systemd-journald и файрвола..."
mkdir -p /etc/systemd/journald.conf.d
if [[ ! -f /etc/systemd/journald.conf.d/vial-mt-limit.conf ]]; then
  cat > /etc/systemd/journald.conf.d/vial-mt-limit.conf <<'EOF'
[Journal]
SystemMaxUse=150M
MaxRetentionSec=7day
RateLimitIntervalSec=30s
RateLimitBurst=200
EOF
  systemctl restart systemd-journald || true
fi

if command -v ufw >/dev/null 2>&1; then
  ufw allow "${PORT}/tcp" >/dev/null 2>&1 || true
fi

echo "[4/5] Установка и запуск systemd-сервиса vial-mt..."
cp -f "${INSTALL_DIR}/deploy/vial-mt.service" /etc/systemd/system/vial-mt.service
systemctl daemon-reload
systemctl enable --now vial-mt
systemctl restart vial-mt
sleep 2

echo "[5/5] Готово! Статус сервиса: $(systemctl is-active vial-mt)"
echo ""
echo "Ваши ссылки для подключения в Telegram:"
"${INSTALL_DIR}/vial-mt" -print-links -config "${INSTALL_DIR}/config.json"
