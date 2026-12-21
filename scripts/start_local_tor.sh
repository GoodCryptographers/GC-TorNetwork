#!/usr/bin/env bash
set -euo pipefail

# Manages an isolated repo-local Tor daemon under <repo>/.local/
# without modifying any system-wide Tor configuration.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOCAL_DIR="${REPO_ROOT}/.local"
DATA_DIR="${LOCAL_DIR}/tor-data"
TORRC_PATH="${LOCAL_DIR}/torrc"
PID_FILE="${LOCAL_DIR}/tor.pid"
LOG_FILE="${LOCAL_DIR}/tor.log"
COOKIE_FILE="${DATA_DIR}/control_auth_cookie"

find_tor() {
  if command -v tor >/dev/null 2>&1; then
    command -v tor
    return 0
  fi
  if [[ -x /opt/homebrew/bin/tor ]]; then
    echo /opt/homebrew/bin/tor
    return 0
  fi
  if [[ -x /usr/local/bin/tor ]]; then
    echo /usr/local/bin/tor
    return 0
  fi
  return 1
}

is_running() {
  if [[ -f "${PID_FILE}" ]]; then
    local pid
    pid="$(cat "${PID_FILE}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      return 0
    fi
  fi
  return 1
}

cmd_start() {
  local tor_bin
  if ! tor_bin="$(find_tor)"; then
    echo "Error: tor binary not found. Install it first (e.g. brew install tor)." >&2
    exit 1
  fi

  if is_running; then
    echo "Local Tor daemon is already running (PID $(cat "${PID_FILE}"))."
    echo "ControlPort cookie: ${COOKIE_FILE}"
    return 0
  fi

  mkdir -p "${DATA_DIR}"
  chmod 700 "${DATA_DIR}"
  rm -f "${PID_FILE}"

  cat >"${TORRC_PATH}" <<EOF
SocksPort 127.0.0.1:9050
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFileGroupReadable 0
DataDirectory ${DATA_DIR}
PidFile ${PID_FILE}
Log notice file ${LOG_FILE}
EOF

  "${tor_bin}" -f "${TORRC_PATH}" --RunAsDaemon 1

  # Wait briefly for PID file creation.
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if is_running; then
      break
    fi
    sleep 0.2
  done

  if is_running; then
    echo "Started local Tor daemon (PID $(cat "${PID_FILE}"))."
    echo "SOCKS5: 127.0.0.1:9050 | ControlPort: 127.0.0.1:9051"
    echo "ControlPort cookie: ${COOKIE_FILE}"
    echo "Log file: ${LOG_FILE}"
  else
    echo "Error: Tor daemon failed to stay running. Recent log output:" >&2
    [[ -f "${LOG_FILE}" ]] && tail -n 20 "${LOG_FILE}" >&2 || true
    exit 1
  fi
}

cmd_status() {
  if is_running; then
    echo "Local Tor daemon is running (PID $(cat "${PID_FILE}"))."
    echo "ControlPort cookie: ${COOKIE_FILE}"
  else
    echo "Local Tor daemon is not running."
  fi
  if [[ -f "${LOG_FILE}" ]]; then
    echo "--- Recent bootstrap log lines ---"
    grep -E "Bootstrapped|Opening|Notice" "${LOG_FILE}" | tail -n 10 || true
  fi
}

cmd_stop() {
  if ! is_running; then
    rm -f "${PID_FILE}"
    echo "Local Tor daemon is not running."
    return 0
  fi

  local pid
  pid="$(cat "${PID_FILE}")"
  kill -TERM "${pid}" 2>/dev/null || true

  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if ! kill -0 "${pid}" 2>/dev/null; then
      break
    fi
    sleep 0.3
  done

  if kill -0 "${pid}" 2>/dev/null; then
    echo "Warning: PID ${pid} did not exit after SIGTERM." >&2
    exit 1
  fi

  rm -f "${PID_FILE}"
  echo "Stopped local Tor daemon (PID ${pid})."
}

usage() {
  echo "Usage: $0 {start|status|stop}" >&2
  exit 1
}

if [[ $# -ne 1 ]]; then
  usage
fi

case "$1" in
  start) cmd_start ;;
  status) cmd_status ;;
  stop) cmd_stop ;;
  *) usage ;;
esac
