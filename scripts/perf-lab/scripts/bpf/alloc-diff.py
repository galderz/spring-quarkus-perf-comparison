#!/usr/bin/env python3
"""Compare two bpf allocation profiles (alloc_ctx.bt raw output) per request, e.g. an identity-class
baseline (A) against a value-class run (B).

usage: alloc-diff.py <A> <B> [--labels A,B] [--top N] [--min F]

<A> and <B> may each be a comma-separated list of runs of the same variant: counts and requests are summed.

<A>, <B>: either a bpf output prefix (.../bpf-alloc.quarkus3-jvm-0, i.e. without .raw), followed by
``:<requests>``, or a run directory (the harness's target-host, or a directory containing it), in which case
the prefix is <dir>/bpf-alloc.*.raw and the request count is the sum of requestCount over all phases of
<dir>/hyperfoil/*/run/*/all.json (Hyperfoil warm-up + load test; bpftrace is attached before warm-up).

Counts are divided by the number of requests, because the load is fixed-duration and traced throughput
differs between runs. Klass* values and code addresses differ between runs, so everything is joined on class
names and on method names from each run's own perf map / SA scopes (hidden-class addresses such as
$$Lambda/0x... are stripped).

Sections: entry point totals; boxed classes per entry point; boxed C2 sites and store_buf callers per
compilation unit (with tier from the scopes) and per allocating frame (innermost inlined frame, bci and line);
the classes with the largest per-request deltas.
"""
import bisect, collections, glob, json, os, re, sys

BOXES = ["java.lang." + c for c in ("Integer", "Long", "Short", "Byte", "Character", "Boolean", "Float", "Double")]

args = sys.argv[1:]
def opt(name, default, conv=str):
    if name in args:
        i = args.index(name); v = args[i + 1]; del args[i:i + 2]; return conv(v)
    return default
top = opt("--top", 30, int); minimum = opt("--min", 0.001, float)
labels = opt("--labels", "A,B").split(",")

def norm(s):
    s = re.sub(r'(\$\$Lambda|\$Lambda|LambdaForm\$[A-Z]+)[/+]0x[0-9a-f]+', r'\1', s)
    return re.sub(r'\.0x[0-9a-f]+', '', s)

def requests_of(d):
    tot = 0
    for f in glob.glob(os.path.join(d, "hyperfoil/*/run/*/all.json")):
        for s in json.load(open(f))["stats"]:
            tot += s["total"]["summary"]["requestCount"]
    return tot

class Run:
    def __init__(self, spec):
        if os.path.isdir(spec):
            d = spec if glob.glob(os.path.join(spec, "bpf-alloc.*.raw")) else os.path.join(spec, "target-host")
            self.prefix = glob.glob(os.path.join(d, "bpf-alloc.*.raw"))[0][:-4]
            self.req = requests_of(d)
        else:
            self.prefix, req = spec.rsplit(":", 1); self.req = int(req)
        ctx, klass, alloc, sites = {}, {}, [], []
        self.vm = collections.Counter()         # (class, native frames below allocate_instance)
        stack = None
        for line in open(self.prefix + ".raw"):
            line = line.rstrip("\n")
            if stack is not None:               # inside a multi-line @vm_stack[<Klass*>, <ustack>]: n entry
                m = re.match(r'\]: (\d+)$', line)
                if m:
                    self.vm[(stack[0], stack[1])] += int(m.group(1)); stack = None
                else:
                    f = re.match(r'\s*[0-9a-f]+ (.*?)(\+\d+)? \(', line)
                    if f and "allocate_instance" not in f.group(1) and len(stack[2]) < 4: stack[2].append(f.group(1))
                    stack = (stack[0], " < ".join(stack[2]), stack[2])
                continue
            m = re.match(r'@vm_stack\[(\d+), $', line)
            if m: stack = (int(m.group(1)), "", []); continue
            m = re.match(r'ctx (\d+) (.*)$', line)
            if m: ctx[int(m.group(1))] = m.group(2); continue
            m = re.match(r'@klass\[(\d+)\]: (.*)$', line)
            if m: klass[int(m.group(1))] = m.group(2).replace("/", "."); continue
            m = re.match(r'@alloc\[(\d+), (\d+)\]: (\d+)$', line)
            if m: alloc.append(tuple(map(int, m.groups()))); continue
            m = re.match(r'@(c2_site|buf_site|c1_site)\[(\d+), (\d+)\]: (\d+)$', line)
            if m: sites.append((m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4))))
        kn = lambda k: norm(klass.get(k, "0x%x" % k))
        self.vm = collections.Counter({(kn(k), st): n for (k, st), n in self.vm.items()})
        entries = []
        try:
            for l in open(self.prefix + ".perf.map"):
                a, s, n = l.rstrip("\n").split(" ", 2); entries.append((int(a, 16), int(s, 16), n))
        except FileNotFoundError:
            pass
        entries.sort()
        starts = [e[0] for e in entries]
        def resolve(pc):
            i = bisect.bisect_right(starts, pc) - 1
            if i >= 0 and pc < entries[i][0] + entries[i][1]: return norm(entries[i][2])
            return "(unresolved)"
        scopes = {}; self.has_c1 = any(w == "c1_site" for w, *_ in sites)
        try:
            for l in open(self.prefix + ".scopes"):
                f = l.rstrip("\n").split(" ", 3)
                if len(f) == 4: scopes[int(f[0], 16)] = (f[1], f[3])
            self.has_c1 = any(w == "c1_site" for w, *_ in sites)
        except FileNotFoundError:
            pass
        self.alloc = collections.Counter()      # (entry, class)
        for c, k, n in alloc:
            e = ctx.get(c, "VM  other runtime path")
            self.alloc[(e, kn(k))] += n
        self.unit = collections.Counter()       # (kind, class, compilation unit, tier)
        self.frame = collections.Counter()      # (kind, class, innermost frame, tier)
        self.chain = collections.Counter()      # (kind, class, full chain, tier)
        for which, k, pc, n in sites:
            kind = {"c2_site": "C2", "c1_site": "C1", "buf_site": "BUF"}[which]
            unit = resolve(pc)
            tier, sc = scopes.get(pc, ("?", unit))
            if tier in ("-", "?"):
                inner = chain = unit
            else:
                fr = [norm(x) for x in sc.split(" < ")]   # innermost first
                inner = fr[0]; chain = " > ".join(reversed(fr))
            self.unit[(kind, kn(k), unit, tier)] += n
            self.frame[(kind, kn(k), inner, tier)] += n
            self.chain[(kind, kn(k), chain, tier)] += n
        self.total = sum(self.alloc.values())

class Pooled:
    """Several runs of one variant (comma-separated specs): counts and requests are summed."""
    def __init__(self, specs):
        runs = [Run(os.path.expanduser(x)) for x in specs.split(",")]
        self.prefix = " + ".join(r.prefix for r in runs); self.req = sum(r.req for r in runs)
        self.has_c1 = all(r.has_c1 for r in runs)
        for attr in ("alloc", "unit", "frame", "chain", "vm"):
            c = collections.Counter()
            for r in runs: c.update(getattr(r, attr))
            setattr(self, attr, c)
        self.total = sum(self.alloc.values())

A, B = Pooled(args[0]), Pooled(args[1])
la, lb = labels
def pr(c, run): return c / run.req

print("A = %s: %s, %d requests, %d instance allocations (%.1f/req)" % (la, A.prefix, A.req, A.total, pr(A.total, A)))
print("B = %s: %s, %d requests, %d instance allocations (%.1f/req)" % (lb, B.prefix, B.req, B.total, pr(B.total, B)))
H = "%12s %12s %12s" % (la + "/req", lb + "/req", "B-A")
def row(name, a, b, w=60):
    print("  %-*s %12.3f %12.3f %+12.3f" % (w, name[:w] if len(name) > w else name, a, b, b - a))

def sumc(c, pred): return sum(n for key, n in c.items() if pred(key))

print("\n1. Instance allocations per request by entry point")
print("  %-60s %s" % ("", H))
eps = sorted({e for e, _ in A.alloc} | {e for e, _ in B.alloc},
             key=lambda e: -max(sumc(A.alloc, lambda x: x[0] == e), sumc(B.alloc, lambda x: x[0] == e)))
for e in eps:
    row(e, pr(sumc(A.alloc, lambda x: x[0] == e), A), pr(sumc(B.alloc, lambda x: x[0] == e), B))
row("total", pr(A.total, A), pr(B.total, B))

print("\n2. Boxed classes per request, by entry point")
print("  %-60s %s" % ("", H))
for b in sorted(BOXES, key=lambda b: -(sumc(A.alloc, lambda x: x[1] == b) + sumc(B.alloc, lambda x: x[1] == b))):
    ta, tb = sumc(A.alloc, lambda x: x[1] == b), sumc(B.alloc, lambda x: x[1] == b)
    if not ta and not tb: continue
    row(b, pr(ta, A), pr(tb, B))
    for e in eps:
        na, nb = A.alloc.get((e, b), 0), B.alloc.get((e, b), 0)
        if na or nb: row("    " + e, pr(na, A), pr(nb, B))

def origins(run):
    """Boxed allocations per (class, origin): entry point, refined with the C1 site's innermost frame."""
    o = collections.Counter()
    for (e, k), n in run.alloc.items():
        if k in BOXES and not e.startswith("C1  Runtime1::new_instance"): o[(k, e)] += n
    c1 = collections.Counter()
    for (kind, k, inner, tier), n in run.frame.items():
        if kind == "C1" and k in BOXES:
            what = ("C1  new in %s.valueOf (not a cached value)" % k.split(".")[-1]
                    if re.match(r'java\.lang\.\w+\.valueOf@', inner) else
                    "C1  other C1 site (flattened field getfield, see section 4)")
            c1[(k, what)] += n
    for k in BOXES:
        tot = sum(n for (e, kk), n in run.alloc.items() if kk == k and e.startswith("C1  Runtime1::new_instance"))
        if not tot: continue
        if run.has_c1:
            o.update({key: n for key, n in c1.items() if key[0] == k})
            rest = tot - sum(n for key, n in c1.items() if key[0] == k)
            if rest: o[(k, "C1  site not resolved")] += rest
        else:
            o[(k, "C1  Runtime1::new_instance (no C1 sites recorded)")] += tot
    return o

print("\n2b. Boxed classes per request by origin (C1 split by the allocating frame when C1 sites are recorded)")
print("  %-70s %s" % ("", H))
oa, ob = origins(A), origins(B)
for k in BOXES:
    keys = sorted({key for key in set(oa) | set(ob) if key[0] == k}, key=lambda key: -(oa[key] / A.req + ob[key] / B.req))
    if not keys: continue
    row(k, sum(oa[x] for x in keys) / A.req, sum(ob[x] for x in keys) / B.req, 70)
    for key in keys: row("    " + key[1], oa[key] / A.req, ob[key] / B.req, 70)

def site_table(attr, title, classes, w=110):
    ca, cb = getattr(A, attr), getattr(B, attr)
    # join on (kind, class, name); show tiers per side
    agg = collections.defaultdict(lambda: [0, 0, set(), set()])
    for (kind, k, name, tier), n in ca.items():
        if k in classes: v = agg[(kind, k, name)]; v[0] += n; v[2].add(tier)
    for (kind, k, name, tier), n in cb.items():
        if k in classes: v = agg[(kind, k, name)]; v[1] += n; v[3].add(tier)
    rows = [(key, pr(v[0], A), pr(v[1], B), v[2], v[3]) for key, v in agg.items()]
    rows = [r for r in rows if max(r[1], r[2]) >= minimum]
    rows.sort(key=lambda r: (r[0][1], -max(r[1], r[2])))
    print("\n" + title)
    print("  %-4s %-18s %12s %12s %12s  %-9s %-9s  %s" % ("kind", "class", la + "/req", lb + "/req", "B-A",
                                                      "tier " + la, "tier " + lb, "site"))
    shown = collections.Counter()
    for (kind, k, name), a, b, ta, tb in rows:
        if shown[k] >= top: continue
        shown[k] += 1
        print("  %-4s %-18s %12.4f %12.4f %+12.4f  %-9s %-9s  %s" % (kind, k.replace("java.lang.", ""), a, b, b - a,
              ",".join(sorted(ta)) or "-", ",".join(sorted(tb)) or "-", name))

boxes = set(BOXES)
site_table("unit", "3. Boxed classes: C2 sites (C2), C1 sites (C1, if recorded) and store_value_type_fields_to_buf callers (BUF) per compilation unit, per request", boxes)
site_table("frame", "4. Boxed classes: same, per allocating frame (innermost inlined frame at the pc: method@bci:line)", boxes)
site_table("chain", "5. Boxed classes: same, per full inlining chain at the pc (compilation unit > ... > allocating frame)", boxes)

print("\n6. Classes with the largest per-request delta (all entry points)")
print("  %-80s %s" % ("", H))
cls = collections.Counter(); ca = collections.Counter(); cb = collections.Counter()
for (e, k), n in A.alloc.items(): ca[k] += n
for (e, k), n in B.alloc.items(): cb[k] += n
deltas = sorted(set(ca) | set(cb), key=lambda k: -abs(pr(cb[k], B) - pr(ca[k], A)))
for k in deltas[:top]:
    row(k, pr(ca[k], A), pr(cb[k], B), 80)

print("\n7. Largest per-request deltas per (entry point, class)")
print("  %-4s %-80s %s" % ("", "", H))
keys = sorted(set(A.alloc) | set(B.alloc), key=lambda key: -abs(pr(B.alloc[key], B) - pr(A.alloc[key], A)))
for key in keys[:top]:
    print("  %-4s %-80s %12.3f %12.3f %+12.3f" % (key[0][:3], key[1][:80], pr(A.alloc[key], A), pr(B.alloc[key], B),
                                               pr(B.alloc[key], B) - pr(A.alloc[key], A)))

for run, l in ((A, la), (B, lb)):
    if not run.has_c1: print("\n(%s: no C1 sites recorded: older probe)" % l)

print("\n6b. 'VM other runtime path' allocations by native caller (top frames below allocate_instance), per request")
print("  %-18s %12s %12s %12s  %s" % ("class", la + "/req", lb + "/req", "B-A", "native frames"))
va = collections.Counter(); vb = collections.Counter()
for (k, st), n in A.vm.items(): va[(k, st)] += n
for (k, st), n in B.vm.items(): vb[(k, st)] += n
keys = sorted(set(va) | set(vb), key=lambda key: -abs(pr(vb[key], B) - pr(va[key], A)))
for key in keys[:top]:
    print("  %-18s %12.4f %12.4f %+12.4f  %s" % (key[0].replace("java.lang.", "")[:18], pr(va[key], A), pr(vb[key], B),
                                              pr(vb[key], B) - pr(va[key], A), key[1]))

print("\n8. Largest per-request deltas per C2 site (class, compilation unit), all classes")
print("  %-110s %s" % ("", H))
ua = collections.Counter(); ub = collections.Counter()
for (kind, k, u, t), n in A.unit.items():
    if kind == "C2": ua[(k, u)] += n
for (kind, k, u, t), n in B.unit.items():
    if kind == "C2": ub[(k, u)] += n
keys = sorted(set(ua) | set(ub), key=lambda key: -abs(pr(ub[key], B) - pr(ua[key], A)))
for key in keys[:top]:
    row("%s  in  %s" % (key[0], key[1]), pr(ua[key], A), pr(ub[key], B), 110)
