#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../run-benchmarks.sh"

TESTS_RUN=0
TESTS_FAILED=0

assert_equals() {
  local description="$1"
  local expected="$2"
  local actual="$3"
  TESTS_RUN=$(( TESTS_RUN + 1 ))

  if [[ "$actual" == "$expected" ]]; then
    echo "PASS: ${description}"
  else
    echo "FAIL: ${description} (expected ${expected}, got ${actual})"
    TESTS_FAILED=$(( TESTS_FAILED + 1 ))
  fi
}

test_count_cpus() {
  assert_equals "single cpu (0)" \
    "1" "$(count_cpus "0")"

  assert_equals "single cpu (5)" \
    "1" "$(count_cpus "5")"

  assert_equals "simple range (0-3)" \
    "4" "$(count_cpus "0-3")"

  assert_equals "simple range (4-7)" \
    "4" "$(count_cpus "4-7")"

  assert_equals "step range (0-7:2)" \
    "4" "$(count_cpus "0-7:2")"

  assert_equals "step range (0-15:4)" \
    "4" "$(count_cpus "0-15:4")"

  assert_equals "comma-separated singles (0,1,2,3)" \
    "4" "$(count_cpus "0,1,2,3")"

  assert_equals "range + single (0-3,8)" \
    "5" "$(count_cpus "0-3,8")"

  assert_equals "range + singles (0-3,8,10-12)" \
    "8" "$(count_cpus "0-3,8,10-12")"

  assert_equals "range + step range (0-3,8-14:2)" \
    "8" "$(count_cpus "0-3,8-14:2")"

  assert_equals "multiple ranges (0-3,8-11)" \
    "8" "$(count_cpus "0-3,8-11")"
}

test_validate_nolla() {
  local t
  t="$(mktemp -d)"
  touch "$t/agent.jar" "$t/cli.jar"
  nolla_ok() { validate_nolla >/dev/null && echo ok || echo error; }

  PROFILER=none NOLLA_AGENT="" NOLLA_CLI="" NOLLA_DIR="" NOLLA_OPTIONS=""
  assert_equals "nolla options ignored for other profilers" "ok" "$(nolla_ok)"

  PROFILER=nolla NOLLA_AGENT="$t/agent.jar" NOLLA_CLI="$t/cli.jar" NOLLA_DIR="$t"
  assert_equals "nolla with agent, CLI and directory" "ok" "$(nolla_ok)"

  NOLLA_OPTIONS="workCounter=a:type=b:Count,window=10s"
  assert_equals "nolla with extra options" "ok" "$(nolla_ok)"

  NOLLA_OPTIONS="out=/tmp/x"
  assert_equals "nolla refuses out= in the options" "error" "$(nolla_ok)"

  NOLLA_OPTIONS="window"
  assert_equals "nolla refuses an option without a value" "error" "$(nolla_ok)"

  NOLLA_OPTIONS="" NOLLA_DIR="relative/dir"
  assert_equals "nolla refuses a relative directory" "error" "$(nolla_ok)"

  NOLLA_DIR="$t" NOLLA_AGENT="agent.jar"
  assert_equals "nolla refuses a relative agent jar" "error" "$(nolla_ok)"

  NOLLA_AGENT="$t/agent.jar" NOLLA_CLI=""
  assert_equals "nolla refuses a missing CLI" "error" "$(nolla_ok)"
  rm -rf "$t"
}

# --- Run tests ---

test_count_cpus
test_validate_nolla

# --- Summary ---

echo ""
echo "${TESTS_RUN} tests run, ${TESTS_FAILED} failed."

if [[ "${TESTS_FAILED}" -gt 0 ]]; then
  exit 1
fi
