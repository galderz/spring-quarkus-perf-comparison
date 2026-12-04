#!/usr/bin/env python3
"""Summarize an async-profiler allocation profile recorded with cstack=vmx, focusing on boxed classes.

usage: ap-alloc-report.py <collapsed> [--requests N] [--top N] [--callers N]

<collapsed> is the output of JfrAllocCollapsed.java for a recording made with
`asprof -e alloc --alloc 1 --cstack vmx` on a JVM running with -XX:-UseTLAB. Then every allocation
is a sample, so counts are objects (as in the bpf report, helpers/bpf.yml), and each stack has:
  root ... Java frames ... HotSpot frames (stubs, C++) ... <allocated class>
Java frames end in _[0] interpreted, _[1] C1, _[j] C2, _[i] inlined (into the next non-inlined frame
towards the root), and carry the source line and bci (Class.method:line@bci).
Do not use `jfrconv -o collapsed` output: it merges the tiers of a frame by majority vote, so the
C1/C2 labels (and with them the compilation units) are not reliable. The sections mirror the bpf report:
the entry point is the HotSpot function that allocated (OptoRuntime::new_instance_C, ...), the
compilation unit is the compiled method that contains the allocating (possibly inlined) Java frame.
"""
import collections, re, sys

BOXES = ["java.lang." + c for c in ("Byte", "Short", "Integer", "Long", "Float", "Double", "Character", "Boolean")]
# same entry points and labels as scripts/bpf/bpf-alloc.sh (instance allocations)
KNOWN = {
    "OptoRuntime::new_instance_C": "C2  OptoRuntime::new_instance_C",
    "OptoRuntime::load_unknown_value_C": "C2  OptoRuntime::load_unknown_value_C",
    "Runtime1::new_instance": "C1  Runtime1::new_instance",
    "InterpreterRuntime::_new": "INT InterpreterRuntime::_new",
    "InterpreterRuntime::read_flat_field": "INT InterpreterRuntime::read_flat_field",
    "InterpreterRuntime::flat_array_load": "INT InterpreterRuntime::flat_array_load",
    "SharedRuntime::store_value_type_fields_to_buf": "ANY SharedRuntime::store_value_type_fields_to_buf",
    "SharedRuntime::allocate_value_types": "ANY SharedRuntime::allocate_value_types",
    "Deoptimization::realloc_objects": "C2  Deoptimization::realloc_objects",
    "Deoptimization::realloc_value_type_result": "C2  Deoptimization::realloc_value_type_result",
}
GENERIC = [("OptoRuntime::", "C2  "), ("Runtime1::", "C1  "), ("InterpreterRuntime::", "INT "),
           ("SharedRuntime::", "ANY "), ("Deoptimization::", "C2  ")]
JAVA = re.compile(r'^(.*)_\[([01ji])\]$')
TIER = {"0": "INT", "1": "C1", "j": "C2"}

args = sys.argv[1:]
def opt(name, default):
    if name in args:
        i = args.index(name); v = args[i + 1]; del args[i:i + 2]; return int(v)
    return default
requests = opt("--requests", 0); top = opt("--top", 20); ncallers = opt("--callers", 3)
src = args[0]

def java_frame(f):
    m = JAVA.match(f)
    return (m.group(1), m.group(2)) if m else None

def entry_point(native):
    for f in reversed(native):                       # nearest to the allocation, as the bpf probe does
        n = f.split('(')[0].strip()
        if n in KNOWN: return KNOWN[n]
    for f in native:                                 # outermost runtime entry
        for p, tag in GENERIC:
            if f.startswith(p): return tag + f
    return "VM  other runtime path" if native else "VM  other runtime path"

alloc = collections.Counter()      # (entry, class) -> n            instances
arrays = collections.Counter()     # (entry, class) -> n            arrays (not counted by bpf)
unit = collections.Counter()       # (entry, class, comp unit) -> n
site = collections.Counter()       # (entry, class, comp unit, inlined chain, callers) -> n
for line in open(src):
    line = line.rstrip('\n')
    if not line: continue
    stack, _, n = line.rpartition(' ')
    n = int(n)
    frames = stack.split(';')
    cls = re.sub(r'_\[[ik]\]$', '', frames[-1])
    frames = frames[:-1]
    last_java = max((i for i, f in enumerate(frames) if java_frame(f)), default=-1)
    native = frames[last_java + 1:]
    if last_java < 0:
        ep, cu, chain, callers = "VM  other runtime path (no Java frame)", "-", "", ""
    else:
        ep = entry_point(native)
        i = last_java
        while i > 0 and java_frame(frames[i])[1] == "i" and java_frame(frames[i - 1]):
            i -= 1
        name, t = java_frame(frames[i])
        tier = TIER.get(t, "?")
        cu = "Interpreter" if tier == "INT" else "%s [%s]" % (re.sub(r'(:\d+)?(@\d+)?$', '', name), tier)
        chain = " > ".join(java_frame(f)[0] for f in frames[i:last_java + 1])
        cs = [java_frame(f)[0] + ("" if java_frame(f)[1] != "i" else "(i)") for f in frames[max(0, i - ncallers):i] if java_frame(f)]
        callers = " < ".join(reversed(cs))
    (arrays if cls.endswith("[]") else alloc)[(ep, cls)] += n
    if not cls.endswith("[]"):
        unit[(ep, cls, cu)] += n
        site[(ep, cls, cu, chain, callers)] += n

def pct(n, d): return 100.0 * n / d if d else 0.0
def per_req(n): return "  %8.3f/req" % (n / requests) if requests else ""

by_ep = collections.Counter()
for (e, c), n in alloc.items(): by_ep[e] += n
total = sum(by_ep.values())
print("Instance allocations by HotSpot entry point (async-profiler alloc, cstack=vmx; exact with --alloc 1 -XX:-UseTLAB)")
for e, n in by_ep.most_common():
    print("  %-52s %14d  %5.1f%%%s" % (e, n, pct(n, total), per_req(n)))
print("  %-52s %14d%s" % ("total", total, per_req(total)))
print("  (+ %d array allocations, not counted by the bpf profiler)" % sum(arrays.values()))
if requests: print("  (%d requests)" % requests)

print("\nBoxed primitive classes: allocations by entry point")
for b in BOXES:
    bt = sum(n for (e, c), n in alloc.items() if c == b)
    if not bt: continue
    print("  %-26s %10d  %5.1f%% of all%s" % (b, bt, pct(bt, total), per_req(bt)))
    for e, _ in by_ep.most_common():
        n = alloc.get((e, b), 0)
        if n: print("      %-52s %10d  %5.1f%%" % (e, n, pct(n, bt)))

def units(ep_pred, title):
    print("\n" + title)
    rows = [(n, c, cu) for (e, c, cu), n in unit.items() if c in BOXES and ep_pred(e)]
    tot = collections.Counter()
    for n, c, cu in rows: tot[c] += n
    for n, c, cu in sorted(rows, reverse=True)[:top * 2]:
        print("  %-20s %9d  %5.1f%%  in  %s" % (c, n, pct(n, tot[c]), cu))

units(lambda e: e.startswith("C2  OptoRuntime::new_instance_C"),
      "C2 allocation sites of boxed classes (OptoRuntime::new_instance_C) by compilation unit, % of that class's C2 allocations")
units(lambda e: "store_value_type_fields_to_buf" in e,
      "Callers of SharedRuntime::store_value_type_fields_to_buf for boxed classes (Interpreter or compiled method)")

print("\nBoxed classes: allocation stacks (compilation unit > inlined frames down to the allocating frame :line; "
      "< up to %d callers of the compilation unit, (i) = inlined)" % ncallers)
for b in BOXES:
    rows = [(n, e, cu, ch, ca) for (e, c, cu, ch, ca), n in site.items() if c == b]
    bt = sum(r[0] for r in rows)
    if not bt: continue
    print("  %s  (%d)" % (b, bt))
    for n, e, cu, ch, ca in sorted(rows, reverse=True)[:top]:
        if pct(n, bt) < 0.5: break
        print("    %9d %5.1f%%  %s   %s" % (n, pct(n, bt), e, cu))
        print("        at   %s" % (ch or "-"))
        if ca: print("        from %s" % ca)

print("\nConsistency: tier of the compilation unit vs the allocating entry point (a C2 runtime entry below a"
      " frame labelled C1, or vice versa, means async-profiler mislabelled the frame or lost one)")
mism = collections.Counter()
for (e, c, cu), n in unit.items():
    t = cu.rsplit('[', 1)[-1].rstrip(']') if cu.endswith(']') else cu
    if e.startswith("C2  OptoRuntime::new_instance_C") and t != "C2": mism[(e, t)] += n
    if e.startswith("C1  Runtime1::new_instance") and t != "C1": mism[(e, t)] += n
if not mism: print("  (consistent)")
for (e, t), n in mism.most_common():
    print("  %-50s below a %-12s frame %10d  (%.3f%% of all)" % (e, t, n, pct(n, total)))

print("\nTop (entry point, class)")
for (e, c), n in alloc.most_common(top):
    print("  %-50s %-60s %10d%s" % (e, c, n, per_req(n)))

print("\nTop C2 allocation sites, all classes (OptoRuntime::new_instance_C)")
ctot = collections.Counter()
for (e, c), n in alloc.items():
    if e.startswith("C2  OptoRuntime::new_instance_C"): ctot[c] += n
rows = [(n, c, cu) for (e, c, cu), n in unit.items() if e.startswith("C2  OptoRuntime::new_instance_C")]
for n, c, cu in sorted(rows, reverse=True)[:top]:
    print("  %-40s %10d  %5.1f%%  in  %s" % (c, n, pct(n, ctot[c]), cu))
