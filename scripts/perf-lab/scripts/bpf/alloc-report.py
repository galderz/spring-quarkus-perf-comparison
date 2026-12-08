#!/usr/bin/env python3
"""Summarize the raw output of alloc_ctx.bt (bpftrace map dump), focusing on boxed primitive classes.

usage: alloc-report.py <raw-output> [perf-map] [scopes] [--top N]

Input lines (written by alloc_ctx.bt):
  ctx <id> <label>                                 entry point labels
  @klass[<Klass*>]: <class/name>                   class names
  @alloc[<ctx id>, <Klass*>]: <count>
  @c2_site[<Klass*>, <return pc>]: <count>         C2 OptoRuntime::new_instance_C allocation sites
  @buf_site[<Klass*>, <return pc>]: <count>        callers of SharedRuntime::store_value_type_fields_to_buf
  @c1_site[<Klass*>, <return pc>]: <count>         C1 Runtime1::new_instance allocation sites
  @vm_stack[<Klass*>, <native stack>]: <count>     "VM other" allocations (multi-line key)
The perf map (jcmd <pid> Compiler.perfmap) resolves return pcs to the compiled method (compilation unit)
containing the allocation, or to "Interpreter" / stubs. The scopes file (bpf-alloc.sh scopes, PcScopes.java)
adds the tier and the inlined frames with bci and source line at each pc.
"""
import bisect, collections, re, sys

BOXES = ["java/lang/" + c for c in ("Byte", "Short", "Integer", "Long", "Float", "Double", "Character", "Boolean")]

args = [a for a in sys.argv[1:] if not a.startswith("--")]
top = 20
if "--top" in sys.argv:
    top = int(sys.argv[sys.argv.index("--top") + 1]); args.remove(str(top))

labels = {}; klass = {}; raw_alloc = []; raw_sites = []; skipped = 0; raw_vm = collections.Counter(); stack = None
for line in open(args[0]):
    line = line.rstrip('\n')
    if stack is not None:
        m = re.match(r'\]: (\d+)$', line)
        if m: raw_vm[(stack[0], " < ".join(stack[1]))] += int(m.group(1)); stack = None; continue
        f = re.match(r'\s*[0-9a-f]+ (.*?)(\+\d+)? \(', line)
        if f and "allocate_instance" not in f.group(1) and len(stack[1]) < 4: stack[1].append(f.group(1))
        continue
    m = re.match(r'@vm_stack\[(\d+), $', line)
    if m: stack = (int(m.group(1)), []); continue
    m = re.match(r'ctx (\d+) (.*)$', line)
    if m: labels[int(m.group(1))] = m.group(2); continue
    m = re.match(r'@klass\[(\d+)\]: (.*)$', line)
    if m: klass[int(m.group(1))] = m.group(2); continue
    m = re.match(r'@alloc\[(\d+), (\d+)\]: (\d+)$', line)
    if m: raw_alloc.append((int(m.group(1)), int(m.group(2)), int(m.group(3)))); continue
    m = re.match(r'@(c2_site|buf_site|c1_site)\[(\d+), (\d+)\]: (\d+)$', line)
    if m: raw_sites.append((m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)))); continue
    m = re.match(r'@settle_skipped: (\d+)$', line)
    if m: skipped = int(m.group(1))

def kname(k): return klass.get(k, "0x%x (unknown Klass*)" % k)
alloc = collections.Counter(); c2 = collections.Counter(); buf = collections.Counter(); c1 = collections.Counter()
for c, k, n in raw_alloc: alloc[(labels.get(c, "ctx %d" % c), kname(k))] += n
for which, k, pc, n in raw_sites: {"c2_site": c2, "buf_site": buf, "c1_site": c1}[which][(kname(k), pc)] += n
vm = collections.Counter()
for (k, st), n in raw_vm.items(): vm[(kname(k), st)] += n

starts, ends, names = [], [], []
if len(args) > 1:
    try:
        entries = []
        for l in open(args[1]):
            a, s, n = l.rstrip('\n').split(' ', 2)
            entries.append((int(a, 16), int(s, 16), n))
        entries.sort()
        starts = [e[0] for e in entries]; ends = [e[0] + e[1] for e in entries]; names = [e[2] for e in entries]
    except FileNotFoundError:
        print("(no perf map: C2 sites stay unresolved)\n")

def resolve(pc):
    i = bisect.bisect_right(starts, pc) - 1
    if i >= 0 and pc < ends[i]: return names[i]
    return "0x%x (unresolved: code no longer in the code cache?)" % pc

def dotted(k): return k.replace('/', '.')
def pct(n, d): return 100.0 * n / d if d else 0.0

by_ctx = collections.Counter()
for (c, k), n in alloc.items(): by_ctx[c] += n
total = sum(by_ctx.values())

print("Instance allocations by HotSpot entry point (exact counts with -XX:-UseTLAB)")
for c, n in by_ctx.most_common():
    print("  %-50s %14d  %5.1f%%" % (c, n, pct(n, total)))
print("  %-50s %14d" % ("total", total))
if skipped:
    print("  (%d allocations in the first 500 ms after attaching were not counted)" % skipped)

# --- boxed classes -------------------------------------------------------------------------------------
ctxs = [c for c, _ in by_ctx.most_common()]
box_tot = collections.Counter({b: sum(n for (c, k), n in alloc.items() if k == b) for b in BOXES})
print("\nBoxed primitive classes: allocations by entry point")
present = [b for b in BOXES if box_tot[b]]
if not present:
    print("  (none)")
for b in sorted(present, key=lambda b: -box_tot[b]):
    print("  %-22s %14d  %5.1f%% of all" % (dotted(b), box_tot[b], pct(box_tot[b], total)))
    for c in ctxs:
        n = alloc.get((c, b), 0)
        if n: print("      %-50s %14d  %5.1f%%" % (c, n, pct(n, box_tot[b])))

def sites(counter, title, classes=None):
    agg = collections.Counter(); per_class = collections.Counter()
    for (k, pc), n in counter.items():
        if classes is None or k in classes:
            agg[(k, resolve(pc))] += n; per_class[k] += n
    if not agg: return
    print("\n" + title)
    for (k, meth), n in agg.most_common(top):
        print("  %-22s %12d  %5.1f%%  in  %s" % (dotted(k), n, pct(n, per_class[k]), meth))

sites(c2, "C2 allocation sites of boxed classes (OptoRuntime::new_instance_C), % of that class's C2 allocations", set(BOXES))
sites(buf, "Callers of SharedRuntime::store_value_type_fields_to_buf for boxed classes (Interpreter or compiled method)", set(BOXES))
sites(c1, "C1 allocation sites of boxed classes (Runtime1::new_instance), % of that class's C1 allocations", set(BOXES))
if vm:
    print("\n'VM other runtime path' allocations of boxed classes by native caller (frames below allocate_instance)")
    for (k, st), n in sorted(((key, n) for key, n in vm.items() if key[0] in BOXES), key=lambda x: -x[1])[:top]:
        print("  %-22s %12d  %s" % (dotted(k), n, st))

# --- scopes (debug info at each pc, from the Serviceability Agent) -----------------------------------
scopes = {}
if len(args) > 2:
    try:
        for l in open(args[2]):
            f = l.rstrip('\n').split(' ', 3)
            if len(f) == 4: scopes[int(f[0], 16)] = (f[1], f[2], f[3])
    except FileNotFoundError:
        pass
if scopes:
    print("\nBoxed classes: sites with inlined frames (debug info at the pc, from SA): tier, nmethod address,"
          "\n  frames from the compilation unit down to the allocating frame (Class.method@bci:line)")
    for which, counter, label in ((c2, c2, "C2  OptoRuntime::new_instance_C"),
                                  (c1, c1, "C1  Runtime1::new_instance"),
                                  (buf, buf, "ANY store_value_type_fields_to_buf, caller")):
        agg = collections.Counter(); per_class = collections.Counter()
        for (k, pc), n in counter.items():
            if k not in BOXES: continue
            tier, nm, sc = scopes.get(pc, ("?", "-", resolve(pc)))
            chain = " > ".join(reversed(sc.split(" < "))) if tier not in ("-", "?") else sc
            agg[(k, tier, nm, chain)] += n; per_class[k] += n
        for (k, tier, nm, chain), n in agg.most_common(top):
            print("  %-18s %10d %5.1f%%  %s  %s %s" % (dotted(k), n, pct(n, per_class[k]), label, tier, nm))
            print("        at %s" % chain)

# --- everything ----------------------------------------------------------------------------------------
print("\nTop (entry point, class)")
for (c, k), n in alloc.most_common(top):
    print("  %-50s %-50s %12d" % (c, dotted(k), n))
sites(c2, "Top C2 allocation sites, all classes (OptoRuntime::new_instance_C)")
