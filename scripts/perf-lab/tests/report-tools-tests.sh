#!/usr/bin/env bash
#
# Golden tests for the report tools (scripts/bpf/AllocReport.java, AllocDiff.java,
# scripts/async-profiler/ApAllocReport.java). The expected outputs in tests/fixtures/expected/ were produced by the
# Python scripts these tools replace (alloc-report.py, alloc-diff.py, ap-alloc-report.py), on synthetic inputs in
# tests/fixtures/{bpf,ap}/ whose counts are all distinct, so that the Python output did not depend on set order.
#
# Usage: tests/report-tools-tests.sh       needs a JDK >= 25 as `java` (or JAVA=<path>) and jjq-core (JJQ_JAR=<jar>;
#                                          default: ~/.m2/repository/io/hyperfoil/tools/jjq-core/0.2.4/)

set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
S="$HERE/../scripts"
F="$HERE/fixtures"
JAVA="${JAVA:-java}"
JJQ_JAR="${JJQ_JAR:-$HOME/.m2/repository/io/hyperfoil/tools/jjq-core/0.2.4/jjq-core-0.2.4.jar}"
run=0
failed=0

check() {   # check <name> <expected file> <command...>
    local name="$1" expected="$2" actual
    shift 2
    run=$((run + 1))
    actual="$(mktemp)"
    (cd "$F/.." && "$@") >"$actual" 2>&1
    if diff -u "$expected" "$actual" >"$actual.diff"; then
        echo "PASS: $name"
    else
        echo "FAIL: $name"
        head -30 "$actual.diff"
        failed=$((failed + 1))
    fi
    rm -f "$actual" "$actual.diff"
}

# the commands run in tests/, so the fixture paths in the expected outputs stay relative
P="fixtures/bpf/id-1/target-host/bpf-alloc.quarkus3-jvm-0"
check "AllocReport: perf map and scopes" "$F/expected/alloc-report-1.txt" \
    "$JAVA" "$S/bpf/AllocReport.java" "$P.raw" "$P.perf.map" "$P.scopes"
check "AllocReport: no scopes" "$F/expected/alloc-report-2.txt" \
    "$JAVA" "$S/bpf/AllocReport.java" "$P.raw" "$P.perf.map"
check "AllocReport: missing files, --top 5" "$F/expected/alloc-report-3.txt" \
    "$JAVA" "$S/bpf/AllocReport.java" "$P.raw" /nonexistent.map /nonexistent.scopes --top 5
check "ApAllocReport: defaults" "$F/expected/ap-alloc-report-1.txt" \
    "$JAVA" "$S/async-profiler/ApAllocReport.java" fixtures/ap/alloc.collapsed
check "ApAllocReport: --requests --top --callers" "$F/expected/ap-alloc-report-2.txt" \
    "$JAVA" "$S/async-profiler/ApAllocReport.java" fixtures/ap/alloc.collapsed --requests 210000 --top 7 --callers 2
check "AllocDiff: pooled run directories, labels" "$F/expected/alloc-diff-1.txt" \
    "$JAVA" -cp "$JJQ_JAR" "$S/bpf/AllocDiff.java" fixtures/bpf/id-1,fixtures/bpf/id-2 fixtures/bpf/vc-1 --labels id,vc
check "AllocDiff: prefix:requests, --top --min" "$F/expected/alloc-diff-2.txt" \
    "$JAVA" -cp "$JJQ_JAR" "$S/bpf/AllocDiff.java" "$P:210123" fixtures/bpf/vc-1 --top 4 --min 0.05

echo "${run} tests run, ${failed} failed."
[[ $failed -eq 0 ]]
