#!/usr/bin/env bash
# Exact per-HotSpot-entry-point allocation counts of a running JVM with bpftrace uprobes.
# Ported from colata/mw-valhalla-999/alloc-exp (scripts/probe-bpf.sh); used by helpers/bpf.yml, but every
# subcommand also works standalone.
#
# Usage:
#   bpf-alloc.sh offsets  <java-home> <cache-dir>              (as user)  HotSpot struct offsets -> cached env file
#   bpf-alloc.sh start    <pid> <out-prefix> <cache-dir> [cpu] (as root)  attach bpftrace to <pid>, wait until attached
#   bpf-alloc.sh perfmap  <pid> <out-prefix>                   (as the JVM's user) <out-prefix>.perf.map via jcmd
#   bpf-alloc.sh stop     <out-prefix>                         (as root)  detach bpftrace, flush maps to <out-prefix>.raw
#   bpf-alloc.sh scopes   <pid> <out-prefix>                   (as the JVM's user, after stop, JVM still alive)
#                                                                         <out-prefix>.scopes: inlined frames with bci
#                                                                         and line of every recorded C2 site (SA)
#   bpf-alloc.sh report   <out-prefix>                         (as user)  <out-prefix>.txt from .raw + .perf.map
#                                                                         (+ .scopes if present)
#
# Requirements: Linux x86_64 with uprobes, root (bpftrace), bpftrace >= 0.20 (tested with 0.26), gdb + the
# libjvm debug info (offsets only; see "offsets" below), java >= 25 on the PATH (report, AllocReport.java), a libjvm.so built with frame
# pointers (the JDK default on Linux x86_64) and with a symbol table (not stripped).
#
# The JVM should run with -XX:-UseTLAB so that every allocation reaches the runtime (exact counts).
# Expect a large slowdown while attached: each allocation costs one uprobe hit (a few microseconds).
#
# Environment overrides:
#   BPF_OFFSETS="KLASS_NAME=24 SYMBOL_LENGTH=4 SYMBOL_BODY=6 THREAD_LAST_JAVA_SP=1128"  skip gdb (same build only!)
#   LIBJVM_DEBUGINFO=/path/to/libjvm.debuginfo                                           debug info location
#   STORE_BUF_FRAME_WORDS=18   frame size of store_value_type_fields_to_buf_blob (x86_64; verify on other builds)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STORE_BUF_FRAME_WORDS="${STORE_BUF_FRAME_WORDS:-18}"
MAX_FRAMES="${MAX_FRAMES:-8}"   # native frames walked above allocate_instance to find the entry point

# HotSpot entry points that allocate instances: id|context label|mangled symbol.
# ids 1 (new_instance_C) and 7 (store_value_type_fields_to_buf) are referenced in alloc_ctx.bt.in.
ENTRY_POINTS=(
  "1|C2  OptoRuntime::new_instance_C|_ZN11OptoRuntime14new_instance_CEP5KlassP10JavaThread"
  "2|C2  OptoRuntime::load_unknown_value_C|_ZN11OptoRuntime20load_unknown_value_CEP16flatArrayOopDesciP10JavaThread"
  "3|C1  Runtime1::new_instance|_ZN8Runtime112new_instanceEP10JavaThreadP5Klass"
  "4|INT InterpreterRuntime::_new|_ZN18InterpreterRuntime4_newEP10JavaThreadP12ConstantPooli"
  "5|INT InterpreterRuntime::read_flat_field|_ZN18InterpreterRuntime15read_flat_fieldEP10JavaThreadP7oopDescP18ResolvedFieldEntry"
  "6|INT InterpreterRuntime::flat_array_load|_ZN18InterpreterRuntime15flat_array_loadEP10JavaThreadP12arrayOopDesci"
  "7|ANY SharedRuntime::store_value_type_fields_to_buf|_ZN13SharedRuntime30store_value_type_fields_to_bufEP10JavaThreadl"
  "8|ANY SharedRuntime::allocate_value_types|_ZN13SharedRuntime20allocate_value_typesEP10JavaThreadP6Methodb"
  "9|C2  Deoptimization::realloc_objects|_ZN14Deoptimization15realloc_objectsEP10JavaThreadP5frameP11RegisterMapP13GrowableArrayIP10ScopeValueES1_"
  "10|C2  Deoptimization::realloc_value_type_result|_ZN14Deoptimization25realloc_value_type_resultEP10ValueKlassRK11RegisterMapR13GrowableArrayI6HandleEP10JavaThread"
  "11|C1  Runtime1::buffer_value_args|_ZN8Runtime117buffer_value_argsEP10JavaThreadP6Method"
  "12|C1  Runtime1::buffer_value_args_no_receiver|_ZN8Runtime129buffer_value_args_no_receiverEP10JavaThreadP6Method"
  "13|C1  Runtime1::load_flat_array|_ZN8Runtime115load_flat_arrayEP10JavaThreadP16flatArrayOopDesci"
)

die() { echo "bpf-alloc: ERROR: $*" >&2; exit 1; }

# cache key: one offsets file per libjvm.so build (path + size + mtime)
offsets_file() {
  local lib; lib="$(realpath "$1")"
  echo "$2/offsets-$(stat -c '%n %s %Y' "$lib" | sha256sum | cut -c1-16).env"
}

find_debuginfo() {
  local lib="$1" home; home="$(dirname "$(dirname "$(dirname "$lib")")")"   # <java-home>/lib/server/libjvm.so
  if [[ -n "${LIBJVM_DEBUGINFO:-}" ]]; then echo "$LIBJVM_DEBUGINFO"; return; fi
  # default Linux JDK build (--with-native-debug-symbols=external): debuginfo stays in <build>/support/
  for c in "$(dirname "$lib")/libjvm.debuginfo" "$home/../../support/modules_libs/java.base/server/libjvm.debuginfo"; do
    [[ -f "$c" ]] && { realpath "$c"; return; }
  done
  # --with-native-debug-symbols=internal
  [[ $(readelf -S "$lib" 2>/dev/null | grep -c '\.debug_info') -gt 0 ]] && { echo "$lib"; return; }
  return 1
}

cmd_offsets() {
  local java_home="$1" cache="$2" lib out dbg
  lib="$java_home/lib/server/libjvm.so"
  [[ -f "$lib" ]] || die "no libjvm.so at $lib"
  mkdir -p "$cache"; out="$(offsets_file "$lib" "$cache")"
  if [[ -n "${BPF_OFFSETS:-}" ]]; then
    tr ' ' '\n' <<<"$BPF_OFFSETS" | grep '=' > "$out"
  elif [[ ! -s "$out" ]]; then
    dbg="$(find_debuginfo "$lib")" || die "libjvm debug info not found for $lib; set LIBJVM_DEBUGINFO or BPF_OFFSETS"
    command -v gdb >/dev/null || die "gdb is required to read struct offsets from $dbg"
    echo "bpf-alloc: reading HotSpot struct offsets from $dbg (gdb, ~2 min, cached in $out)" >&2
    gdb -q -batch -nx \
      -ex 'printf "KLASS_NAME=%d\n", &((Klass*)0)->_name' \
      -ex 'printf "SYMBOL_LENGTH=%d\n", &((Symbol*)0)->_length' \
      -ex 'printf "SYMBOL_BODY=%d\n", &((Symbol*)0)->_body' \
      -ex 'printf "THREAD_LAST_JAVA_SP=%d\n", &((JavaThread*)0)->_anchor._last_Java_sp' \
      "$dbg" 2>/dev/null | grep -E '^[A-Z_]+=[0-9]+$' > "$out.tmp" || true
    [[ $(wc -l < "$out.tmp") -eq 4 ]] || { rm -f "$out.tmp"; die "could not read the 4 offsets from $dbg"; }
    mv "$out.tmp" "$out"
  fi
  # sanity: the probed symbols must exist in this libjvm.so (release builds keep .symtab)
  # (grep -c, not grep -q: with pipefail an early grep exit makes nm fail with SIGPIPE)
  [[ $(nm "$lib" 2>/dev/null | grep -c '_ZN13InstanceKlass17allocate_instanceEP10JavaThread') -gt 0 ]] \
    || die "symbol InstanceKlass::allocate_instance(JavaThread*) not found in $lib (stripped?)"
  echo "$out"; cat "$out" >&2
}

cmd_start() {
  local pid="$1" prefix="$2" cache="$3" cpu="${4:-}" lib offs bt
  [[ $EUID -eq 0 ]] || die "start must run as root"
  command -v bpftrace >/dev/null || die "bpftrace not installed"
  [[ -d /proc/$pid ]] || die "no process $pid"
  # the libjvm.so actually mapped by the target (taskset/wrappers do not matter)
  lib="$(awk '$6 ~ /\/libjvm\.so$/ {print $6; exit}' "/proc/$pid/maps")"
  [[ -n "$lib" ]] || die "process $pid has no libjvm.so mapped (not a HotSpot JVM? native image?)"
  offs="$(offsets_file "$lib" "$cache")"
  [[ -s "$offs" ]] || die "no cached offsets for $lib; run '$0 offsets <java-home> $cache' first"
  bt="$prefix.bt"
  # absolute address ranges of the entry points in this process: load bias (mapping at file offset 0) +
  # symbol value, size from the symbol table; compiler clones (.cold, .part.N, ...) belong to the same entry
  local bias match="" nmout
  bias="$(awk -v lib="$lib" '$6 == lib && $3 == "00000000" { split($1, r, "-"); print r[1]; exit }' "/proc/$pid/maps")"
  [[ -n "$bias" ]] || die "no load address for $lib in /proc/$pid/maps"
  nmout="$(nm -S --defined-only "$lib")"
  local table=""
  local e id label mangled n=0
  for e in "${ENTRY_POINTS[@]}"; do
    IFS='|' read -r id label mangled <<<"$e"
    local ranges
    ranges="$(awk -v m="$mangled" -v b=$((16#$bias)) '$4 == m || index($4, m ".") == 1 {
                printf "%s($pc >= 0x%x && $pc < 0x%x)", (n++ ? " || " : ""), b + strtonum("0x" $1), b + strtonum("0x" $1) + strtonum("0x" $2) }' <<<"$nmout")"
    if [[ -z "$ranges" ]]; then
      echo "bpf-alloc: note: $label not in this libjvm.so (not counted separately)" >&2; continue
    fi
    local kw="if"; (( n++ > 0 )) && kw="else if"
    match+="        $kw ($ranges) { \$id = $id; }"$'\n'
    table+="  printf(\"ctx $id $label\\n\");"$'\n'
  done
  [[ -n "$match" ]] || die "none of the entry points found in $lib"
  local tmpl; tmpl="$(<"$HERE/alloc_ctx.bt.in")"
  shopt -u patsub_replacement 2>/dev/null || true   # bash >= 5.2: '&' in a replacement would expand to the match
  tmpl="${tmpl//@CTX_MATCH@/${match%$'\n'}}"
  tmpl="${tmpl//@CTX_TABLE@/${table%$'\n'}}"
  printf '%s\n' "$tmpl" > "$bt"
  sed -i -e "s|@LIBJVM@|$lib|g" -e "s|@STORE_BUF_FRAME_WORDS@|$STORE_BUF_FRAME_WORDS|g" -e "s|@MAX_FRAMES@|$MAX_FRAMES|g" "$bt"
  while IFS='=' read -r k v; do sed -i "s|@$k@|$v|g" "$bt"; done < "$offs"
  ! grep -q '@[A-Z_]*@' "$bt" || die "unsubstituted placeholders in $bt"
  rm -f "$prefix.raw" "$prefix.bpftrace.log"
  # Attach to the running JVM (-p) instead of starting it (-c): uprobes are then only active in that process
  # (other JVMs using the same libjvm.so, e.g. the load generator, are not slowed down), and -c would split
  # the command on single spaces. The bpftrace process itself only works at exit; keep it off the app CPUs.
  local pin=(); [[ -n "$cpu" ]] && pin=(taskset --cpu-list "$cpu")
  setsid nohup "${pin[@]}" bpftrace -q -o "$prefix.raw" -p "$pid" "$bt" "$pid" \
    > "$prefix.bpftrace.log" 2>&1 < /dev/null &
  echo $! > "$prefix.bpftrace.pid"
  # BEGIN prints "attached" while the probes are being attached; the program does not count the first 500 ms
  # (@settle_skipped). Return only after that, so that a load started by the caller is counted from its start.
  for _ in $(seq 1 300); do
    if grep -q '^attached' "$prefix.raw" 2>/dev/null; then
      sleep 1
      echo "bpf-alloc: attached to pid $pid (bpftrace pid $(cat "$prefix.bpftrace.pid"))"; return 0
    fi
    kill -0 "$(cat "$prefix.bpftrace.pid")" 2>/dev/null || break
    sleep 0.2
  done
  cat "$prefix.bpftrace.log" >&2
  die "bpftrace did not attach to pid $pid"
}

cmd_perfmap() {
  local pid="$1" prefix="$2"
  # resolve C2 return pcs against the code cache as it is now (before the JVM shuts down)
  jcmd "$pid" Compiler.perfmap "$prefix.perf.map" >/dev/null 2>&1 \
    || { jcmd "$pid" Compiler.perfmap >/dev/null && cp "/tmp/perf-$pid.map" "$prefix.perf.map"; }
  echo "bpf-alloc: perf map -> $prefix.perf.map ($(wc -l < "$prefix.perf.map") entries)"
}

cmd_stop() {
  local prefix="$1" bpid
  [[ $EUID -eq 0 ]] || die "stop must run as root"
  bpid="$(cat "$prefix.bpftrace.pid")"
  # SIGUSR1 freezes the counting (self:signal:SIGUSR1 in alloc_ctx.bt) so that the maps are stable while
  # bpftrace prints them after SIGINT
  if kill -USR1 "$bpid" 2>/dev/null && sleep 1 && kill -INT "$bpid" 2>/dev/null; then
    for _ in $(seq 1 1500); do kill -0 "$bpid" 2>/dev/null || break; sleep 0.2; done
    kill -0 "$bpid" 2>/dev/null && { kill -KILL "$bpid"; die "bpftrace did not exit within 5 min of SIGINT"; }
  else
    # with -p, bpftrace exits by itself (printing its maps) when the target JVM exits
    echo "bpf-alloc: WARNING: bpftrace (pid $bpid) had already exited (target JVM gone?)" >&2
  fi
  # hand root-owned outputs back to the invoking user
  [[ -n "${SUDO_USER:-}" ]] && chown "$SUDO_USER:" "$prefix".* 2>/dev/null || true
  grep -q '^@alloc\[' "$prefix.raw" || { cat "$prefix.bpftrace.log" >&2; die "no allocations recorded in $prefix.raw"; }
  echo "bpf-alloc: $(grep -c '^@alloc\[' "$prefix.raw") (context, class) entries in $prefix.raw"
  # map overflow means lost data
  ! grep -qi 'map full\|lost' "$prefix.bpftrace.log" || echo "bpf-alloc: WARNING: see $prefix.bpftrace.log (map full / lost events)" >&2
}

# Resolve the recorded return pcs (C2 and C1 allocation sites, store_buf callers) to their debug-info scopes with the
# Serviceability Agent of the target's own JDK (PcScopes.java). The JVM is stopped while SA is attached
# (a few seconds). Optional: the report falls back to the perf map (compiled method only) without it.
cmd_scopes() {
  local pid="$1" prefix="$2" java x=()
  java="$(readlink -f "/proc/$pid/exe")" || die "no process $pid"
  grep -E '^@(c2_site|buf_site|c1_site)\[' "$prefix.raw" | sed -E 's/.*, ([0-9]+)\]:.*/\1/' | sort -un \
    | while read -r d; do printf '0x%x\n' "$d"; done > "$prefix.pcs"
  x=(--add-modules jdk.hotspot.agent --add-opens jdk.hotspot.agent/sun.jvm.hotspot.code=ALL-UNNAMED)
  for p in sun.jvm.hotspot sun.jvm.hotspot.code sun.jvm.hotspot.debugger sun.jvm.hotspot.oops sun.jvm.hotspot.runtime; do
    x+=(--add-exports "jdk.hotspot.agent/$p=ALL-UNNAMED")
  done
  "$java" "${x[@]}" "$HERE/PcScopes.java" "$pid" "$prefix.pcs" > "$prefix.scopes" 2> "$prefix.scopes.log" \
    || { cat "$prefix.scopes.log" >&2; echo "bpf-alloc: WARNING: SA could not resolve the pcs (report without scopes)" >&2; rm -f "$prefix.scopes"; return 0; }
  echo "bpf-alloc: scopes -> $prefix.scopes ($(wc -l < "$prefix.scopes") pcs)"
}

cmd_report() {
  local prefix="$1"
  "${JAVA:-java}" "$HERE/AllocReport.java" "$prefix.raw" "$prefix.perf.map" "$prefix.scopes" > "$prefix.txt"
  echo "bpf-alloc: report -> $prefix.txt"
}

sub="${1:-}"; shift || true
case "$sub" in
  offsets) cmd_offsets "$@" ;;
  start)   cmd_start "$@" ;;
  perfmap) cmd_perfmap "$@" ;;
  stop)    cmd_stop "$@" ;;
  scopes)  cmd_scopes "$@" ;;
  report)  cmd_report "$@" ;;
  *) sed -n '2,/^set -euo/{ /^set -euo/d; s/^# \{0,1\}//; p }' "$0"; exit 1 ;;
esac
