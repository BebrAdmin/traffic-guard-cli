#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_PATH="${TRAFFIC_GUARD_BIN:-${ROOT_DIR}/bin/traffic-guard}"
ANTISCANNER_URL="${ANTISCANNER_URL:-https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/antiscanner.list}"
GOV_NETWORKS_URL="${GOV_NETWORKS_URL:-https://raw.githubusercontent.com/shadow-netlab/traffic-guard-lists/refs/heads/main/public/government_networks.list}"
MANAGED_MARKER="# SCANNERS-BLOCK chain - managed by antiscan"

log() {
  printf '[integration] %s\n' "$*"
}

fail() {
  printf '[integration][ERROR] %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [[ -x "${BIN_PATH}" ]]; then
    "${BIN_PATH}" uninstall --yes --remove-logs >/dev/null 2>&1 || true
  fi
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    fail "Run this script as root"
  fi
}

require_linux() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    fail "This integration test must run on Linux"
  fi
}

require_cmd() {
  local cmd="$1"
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    fail "Required command not found: ${cmd}"
  fi
}

build_binary_if_needed() {
  if [[ -x "${BIN_PATH}" ]]; then
    return
  fi

  require_cmd go
  mkdir -p "$(dirname "${BIN_PATH}")"
  log "Building traffic-guard binary at ${BIN_PATH}"
  (cd "${ROOT_DIR}" && go build -o "${BIN_PATH}" ./cmd)
}

assert_file_exists() {
  local path="$1"
  [[ -e "${path}" ]] || fail "Expected file does not exist: ${path}"
}

assert_file_not_exists() {
  local path="$1"
  [[ ! -e "${path}" ]] || fail "Expected file to be removed: ${path}"
}

chain_exists() {
  local cmd="$1"
  "${cmd}" -S SCANNERS-BLOCK >/dev/null 2>&1
}

chain_has_jump() {
  local cmd="$1"
  local chain="$2"

  if ! "${cmd}" -S "${chain}" >/dev/null 2>&1; then
    return 1
  fi

  "${cmd}" -S "${chain}" | grep -q -- "-j SCANNERS-BLOCK"
}

assert_chain_linked_v4() {
  if chain_has_jump iptables INPUT || chain_has_jump iptables ufw-before-input; then
    return
  fi
  fail "SCANNERS-BLOCK is not linked for IPv4"
}

assert_chain_linked_v6() {
  if chain_has_jump ip6tables INPUT || chain_has_jump ip6tables ufw6-before-input; then
    return
  fi
  fail "SCANNERS-BLOCK is not linked for IPv6"
}

assert_chain_unlinked_everywhere() {
  local cmd="$1"
  local first_chain="$2"
  local second_chain="$3"

  if chain_has_jump "${cmd}" "${first_chain}"; then
    fail "Found SCANNERS-BLOCK jump in ${cmd} ${first_chain}"
  fi

  if chain_has_jump "${cmd}" "${second_chain}"; then
    fail "Found SCANNERS-BLOCK jump in ${cmd} ${second_chain}"
  fi
}

assert_ipset_exists() {
  local set_name="$1"
  ipset list "${set_name}" >/dev/null 2>&1 || fail "Expected ipset to exist: ${set_name}"
}

assert_ipset_not_exists() {
  local set_name="$1"
  if ipset list "${set_name}" >/dev/null 2>&1; then
    fail "Expected ipset to be removed: ${set_name}"
  fi
}

assert_service_not_enabled() {
  local service_name="$1"
  local output=""

  output="$(systemctl is-enabled "${service_name}" 2>&1 || true)"
  output="$(echo "${output}" | tr -d '\r' | head -n1 | xargs)"
  if [[ "${output}" == "enabled" ]]; then
    fail "Service is still enabled: ${service_name}"
  fi
}

assert_marker_removed_if_file_exists() {
  local path="$1"
  if [[ ! -f "${path}" ]]; then
    return
  fi

  if grep -q -- "${MANAGED_MARKER}" "${path}"; then
    fail "Managed UFW marker is still present in ${path}"
  fi
}

assert_no_scanners_block_in_saved_state() {
  if iptables-save | grep -q "SCANNERS-BLOCK"; then
    fail "SCANNERS-BLOCK still present in iptables-save output"
  fi

  if ip6tables-save | grep -q "SCANNERS-BLOCK"; then
    fail "SCANNERS-BLOCK still present in ip6tables-save output"
  fi
}

assert_no_scanner_logs() {
  shopt -s nullglob
  local logs=(/var/log/iptables-scanners-*)
  shopt -u nullglob

  if (( ${#logs[@]} > 0 )); then
    fail "Expected scanner log files to be removed, found: ${logs[*]}"
  fi
}

prepare_environment() {
  require_linux
  require_root
  require_cmd iptables
  require_cmd ip6tables
  require_cmd iptables-save
  require_cmd ip6tables-save
  require_cmd ipset
  require_cmd systemctl

  build_binary_if_needed

  log "Cleaning any previous test state"
  "${BIN_PATH}" uninstall --yes --remove-logs >/dev/null 2>&1 || true
}

run_full_install() {
  log "Running full install"
  "${BIN_PATH}" full -u "${ANTISCANNER_URL}" -u "${GOV_NETWORKS_URL}" --enable-logging

  assert_ipset_exists SCANNERS-BLOCK-V4
  assert_ipset_exists SCANNERS-BLOCK-V6

  chain_exists iptables || fail "IPv4 chain SCANNERS-BLOCK was not created"
  chain_exists ip6tables || fail "IPv6 chain SCANNERS-BLOCK was not created"

  assert_chain_linked_v4
  assert_chain_linked_v6

  assert_file_exists /etc/ipset.conf
  assert_file_exists /etc/systemd/system/antiscan-ipset-restore.service

  # Logging setup in traffic-guard is best-effort. On minimal images without
  # rsyslog directories, full still succeeds and uninstall must remain testable.
  if [[ -d /etc/rsyslog.d ]]; then
    if [[ -f /etc/rsyslog.d/10-iptables-scanners.conf ]]; then
      log "Logging artifacts detected: strict uninstall checks remain applicable"
    else
      log "Logging artifacts were not created on this host; continuing core flow checks"
    fi
  else
    log "Skipping strict logging artifact presence checks: /etc/rsyslog.d is absent"
  fi

  local status
  status=$("$BIN_PATH" status --verbose)
  grep -Eq "^ +Autostart +Enabled$" <<<"$status" || fail "expected boot restoration after full"
}

run_uninstall_without_log_removal() {
  log "Running uninstall without --remove-logs"
  "${BIN_PATH}" uninstall --yes

  chain_exists iptables && fail "IPv4 chain SCANNERS-BLOCK still exists after uninstall"
  chain_exists ip6tables && fail "IPv6 chain SCANNERS-BLOCK still exists after uninstall"

  assert_chain_unlinked_everywhere iptables INPUT ufw-before-input
  assert_chain_unlinked_everywhere ip6tables INPUT ufw6-before-input

  assert_ipset_not_exists SCANNERS-BLOCK-V4
  assert_ipset_not_exists SCANNERS-BLOCK-V6

  if [[ -f /etc/ipset.conf ]] && grep -q "SCANNERS-BLOCK" /etc/ipset.conf; then fail "TrafficGuard entries remain in ipset.conf"; fi
  assert_file_not_exists /etc/systemd/system/antiscan-ipset-restore.service
  assert_file_not_exists /etc/systemd/system/antiscan-move-rules.service
  assert_file_not_exists /etc/systemd/system/antiscan-aggregate.service
  assert_file_not_exists /etc/systemd/system/antiscan-aggregate.timer
  assert_file_not_exists /etc/rsyslog.d/10-iptables-scanners.conf
  assert_file_not_exists /etc/logrotate.d/iptables-scanners
  assert_file_not_exists /usr/local/bin/antiscan-aggregate-logs.sh

  assert_service_not_enabled antiscan-aggregate.timer
  assert_service_not_enabled antiscan-aggregate.service
  assert_service_not_enabled antiscan-move-rules.service
  assert_service_not_enabled antiscan-ipset-restore.service

  assert_marker_removed_if_file_exists /etc/ufw/before.rules
  assert_marker_removed_if_file_exists /etc/ufw/before6.rules
  assert_no_scanners_block_in_saved_state
}

run_remove_logs_subscenario() {
  log "Re-running full install for --remove-logs scenario"
  "${BIN_PATH}" full -u "${ANTISCANNER_URL}" -u "${GOV_NETWORKS_URL}" --enable-logging

  touch /var/log/iptables-scanners-ipv4.log
  touch /var/log/iptables-scanners-ipv6.log
  touch /var/log/iptables-scanners-aggregate.csv

  log "Running uninstall with --remove-logs"
  "${BIN_PATH}" uninstall --yes --remove-logs

  assert_no_scanner_logs

  chain_exists iptables && fail "IPv4 chain SCANNERS-BLOCK still exists after uninstall --remove-logs"
  chain_exists ip6tables && fail "IPv6 chain SCANNERS-BLOCK still exists after uninstall --remove-logs"
  assert_ipset_not_exists SCANNERS-BLOCK-V4
  assert_ipset_not_exists SCANNERS-BLOCK-V6
}

run_cli_lifecycle() {
  log "Running CLI lifecycle with documentation addresses"
  local tmp
  tmp=$(mktemp -d)
  printf '192.0.2.2\n2001:db8:40::2\n' >"$tmp/feed"
  printf 'malformed\n' >"$tmp/invalid"
  "$BIN_PATH" start custom -u "file://$tmp/feed" --enable-logging=false
  ipset test SCANNERS-BLOCK-V4 192.0.2.2
  ipset test SCANNERS-BLOCK-V6 2001:db8:40::2
  "$BIN_PATH" stop
  local status
  status=$("$BIN_PATH" status)
  { grep -Eq "^ +Protection +Inactive$" <<<"$status" && grep -Eq "^ +Autostart +Enabled$" <<<"$status"; } ||
    fail "stop did not preserve the boot state"
  "$BIN_PATH" restart
  "$BIN_PATH" disable
  "$BIN_PATH" update
  status=$("$BIN_PATH" status)
  { grep -Eq "^ +Protection +Active$" <<<"$status" && grep -Eq "^ +Autostart +Disabled$" <<<"$status"; } ||
    fail "update changed the independent boot setting"
  if "$BIN_PATH" full -u "file://$tmp/feed" -u "file://$tmp/invalid"; then
    fail "a partially invalid download was accepted"
  fi
  ipset test SCANNERS-BLOCK-V4 192.0.2.2
  ipset test SCANNERS-BLOCK-V6 2001:db8:40::2
  "$BIN_PATH" enable
  assert_chain_linked_v4
  assert_chain_linked_v6
  "$BIN_PATH" reset --yes
  [[ -x $BIN_PATH ]]
  [[ ! -e /etc/traffic-guard/profile.json ]]
  rm -- "$tmp/feed" "$tmp/invalid"
  rmdir -- "$tmp"
}

main() {
  trap cleanup EXIT

  prepare_environment
  run_full_install
  run_uninstall_without_log_removal
  run_remove_logs_subscenario
  run_cli_lifecycle

  log "PASS: full -> uninstall integration flow succeeded"
}

main "$@"
