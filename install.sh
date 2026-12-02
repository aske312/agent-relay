#!/usr/bin/env bash
set -Eeuo pipefail

REPOSITORY="${VPS_CONTROL_REPOSITORY:-https://github.com/aske312/agent-relay}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BRANCH="${VPS_CONTROL_BRANCH:-$(git -C "${SCRIPT_DIR}" branch --show-current 2>/dev/null || true)}"
if [[ -z "${BRANCH}" ]] && command -v python3 >/dev/null; then
  for source_manifest in "${SCRIPT_DIR}/protocol-images/relay-agent/manifest.json" "${SCRIPT_DIR}/../protocol-images/relay-agent/manifest.json"; do
    if [[ -f "${source_manifest}" ]]; then
      BRANCH="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_branch"])' "${source_manifest}")"
      break
    fi
  done
fi
case "${BRANCH}" in
  agent|test-agent) ;;
  test-pro) BRANCH=test-agent ;;
  pro|'') BRANCH=agent ;;
  *) printf 'Use agent or test-agent as the source branch.\n' >&2; exit 2 ;;
esac
export VPS_CONTROL_BRANCH="${BRANCH}"
WORK_DIR=""
PUBLIC_IP=""
API_PORT=""
DOMAINS=()
CDN_DOMAINS=()
cleanup() { [[ -z "${WORK_DIR}" ]] || rm -rf -- "${WORK_DIR}"; }
trap cleanup EXIT
usage() {
  printf 'Установка Relay Agent без панели: bash install-agent.sh [--public-ip IPv4] [--api-port PORT] [--domain NAME ...] [--cdn-domain NAME ...] [--version]\n'
}
agent_version() {
  for source in "${SCRIPT_DIR}/protocol-images/relay-agent/agent.py" "${SCRIPT_DIR}/../protocol-images/relay-agent/agent.py"; do
    if [[ -f "${source}" ]]; then python3 "${source}" --version; return; fi
  done
  printf 'Agent sources are required to show the version.\n' >&2
  return 1
}
while (($#)); do
  case "$1" in
    --public-ip)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      PUBLIC_IP="$2"; shift 2 ;;
    --public-ip=*) PUBLIC_IP="${1#*=}"; shift ;;
    --api-port)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      API_PORT="$2"; shift 2 ;;
    --api-port=*) API_PORT="${1#*=}"; shift ;;
    --domain)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      DOMAINS+=("$2"); shift 2 ;;
    --domain=*) DOMAINS+=("${1#*=}"); shift ;;
    --cdn-domain)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      CDN_DOMAINS+=("$2"); shift 2 ;;
    --cdn-domain=*) CDN_DOMAINS+=("${1#*=}"); shift ;;
    --version) agent_version; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Неизвестный параметр: %s\n' "$1" >&2; exit 2 ;;
  esac
done
if [[ -n "${API_PORT}" ]] && { [[ ! "${API_PORT}" =~ ^[0-9]{1,5}$ ]] || (( 10#${API_PORT} < 1024 || 10#${API_PORT} > 65535 || (10#${API_PORT} >= 20000 && 10#${API_PORT} <= 20999) )); }; then
  printf 'Invalid Relay API port. Use 1024-65535 outside 20000-20999.\n' >&2
  exit 2
fi
[[ ${EUID} -eq 0 ]] || { printf 'Установщик необходимо запустить от root.\n' >&2; exit 1; }
command -v apt-get >/dev/null || { printf 'Требуется ОС с apt-get (Debian/Ubuntu).\n' >&2; exit 1; }
if command -v python3 >/dev/null; then
python3 - <<'PY_RUNTIME'
import sys
if sys.version_info < (3, 11):
    raise SystemExit('Relay Agent requires Python 3.11+ for protected TCP; install a supported Python before continuing.')
PY_RUNTIME
fi
export DEBIAN_FRONTEND=noninteractive
umask 077
if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null || ! command -v curl >/dev/null || ! command -v tar >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
  apt-get -o DPkg::Lock::Timeout=300 update
  apt-get -o DPkg::Lock::Timeout=300 install -y ca-certificates curl tar python3 openssl
fi
python3 - <<'PY_RUNTIME'
import sys
if sys.version_info < (3, 11):
    raise SystemExit('Relay Agent requires Python 3.11+ for protected TCP; install a supported Python before continuing.')
PY_RUNTIME
if [[ -z "${PUBLIC_IP}" && -f /etc/vps-control-relay-agent/config.json ]]; then
  PUBLIC_IP="$(python3 -c 'import json; print(json.load(open("/etc/vps-control-relay-agent/config.json"))["public_ip"])')"
fi
if [[ -z "${PUBLIC_IP}" ]]; then
  PUBLIC_IP="$(curl -4 --fail --silent --show-error --connect-timeout 10 --max-time 30 https://api.ipify.org)"
fi
python3 - "${PUBLIC_IP}" <<'PY'
import ipaddress, sys
try:
    address = ipaddress.ip_address(sys.argv[1])
    if address.version != 4 or not address.is_global: raise ValueError()
except ValueError:
    raise SystemExit('Требуется публичный IPv4. Укажите его через --public-ip IPv4.')
PY
SOURCE="${SCRIPT_DIR}/protocol-images/relay-agent"
[[ -d "${SOURCE}" ]] || SOURCE="${SCRIPT_DIR}/../protocol-images/relay-agent"
if [[ ! -f "${SOURCE}/install.sh" || ! -f "${SOURCE}/agent.py" || ! -f "${SOURCE}/credentials.py" || ! -f "${SOURCE}/addresses.py" ]]; then
  WORK_DIR="$(mktemp -d /tmp/vps-relay-installer.XXXXXX)"
  curl --fail --location --silent --show-error --retry 3 --retry-delay 2 \
    --connect-timeout 15 --max-time 180 --output "${WORK_DIR}/source.tar.gz" \
    "${REPOSITORY}/archive/${BRANCH}.tar.gz"
  tar -xzf "${WORK_DIR}/source.tar.gz" -C "${WORK_DIR}"
  candidates=("${WORK_DIR}"/*/protocol-images/relay-agent)
  [[ ${#candidates[@]} -eq 1 && -f "${candidates[0]}/install.sh" && -f "${candidates[0]}/agent.py" && -f "${candidates[0]}/credentials.py" && -f "${candidates[0]}/addresses.py" ]] \
    || { printf 'Архив не содержит Relay Agent.\n' >&2; exit 1; }
  SOURCE="${candidates[0]}"
fi
printf 'Устанавливаем Relay Agent для %s…\n' "${PUBLIC_IP}"
printf 'Relay Agent %s\n' "$(python3 "${SOURCE}/agent.py" --version)"
RELAY_CDN_DOMAINS_JSON="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${CDN_DOMAINS[@]}")" RELAY_DOMAINS_JSON="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "${DOMAINS[@]}")" RELAY_PUBLIC_IP="${PUBLIC_IP}" RELAY_API_PORT="${API_PORT}" bash "${SOURCE}/install.sh"
printf '\nДанные для добавления в изолированную сеть (сохраните токен):\n'
python3 /usr/local/lib/vps-control-relay-agent/credentials.py
printf '\nПовторно показать: python3 /usr/local/lib/vps-control-relay-agent/credentials.py\n'
printf 'Состояние службы: systemctl status vps-control-relay-agent\n'
