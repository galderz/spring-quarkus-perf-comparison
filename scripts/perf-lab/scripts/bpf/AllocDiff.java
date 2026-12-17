// Compares two bpf allocation profiles (alloc_ctx.bt raw output) per request, e.g. an identity-class baseline (A)
// against a value-class run (B). Java port of alloc-diff.py (removed; same arguments, same output).
// Needs jjq (io.hyperfoil.tools:jjq-core) on the class path to read Hyperfoil's all.json:
//
// usage: java -cp jjq-core.jar AllocDiff.java <A> <B> [--labels A,B] [--top N] [--min F]
//
// <A> and <B> may each be a comma-separated list of runs of the same variant: counts and requests are summed.
//
// <A>, <B>: either a bpf output prefix (.../bpf-alloc.quarkus3-jvm-0, i.e. without .raw), followed by
// ":<requests>", or a run directory (the harness's target-host, or a directory containing it), in which case
// the prefix is <dir>/bpf-alloc.*.raw and the request count is the sum of requestCount over all phases of
// <dir>/hyperfoil/*/run/*/all.json (Hyperfoil warm-up + load test; bpftrace is attached before warm-up).
//
// Counts are divided by the number of requests, because the load is fixed-duration and traced throughput
// differs between runs. Klass* values and code addresses differ between runs, so everything is joined on class
// names and on method names from each run's own perf map / SA scopes (hidden-class addresses such as
// $$Lambda/0x... are stripped).
//
// Sections: entry point totals; boxed classes per entry point; boxed C2 sites and store_buf callers per
// compilation unit (with tier from the scopes) and per allocating frame (innermost inlined frame, bci and line);
// the classes with the largest per-request deltas.
//
// Numbers match the Python version (rounding half to even on the exact binary value, as '%.Nf'). Rows that the
// Python version sorted out of a set are sorted by value and, for equal values, by name (Python left those in set
// order, which changed from run to run).

import io.hyperfoil.tools.jjq.JqProgram;
import io.hyperfoil.tools.jjq.value.JqValues;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.function.Function;
import java.util.function.ToDoubleFunction;
import java.util.regex.Pattern;

static final List<String> BOXES = Stream.of("Integer", "Long", "Short", "Byte", "Character", "Boolean", "Float", "Double")
        .map(c -> "java.lang." + c).toList();
static final String C1_NEW = "C1  Runtime1::new_instance";

record Pair(String a, String b) {}
record SiteKey(String kind, String cls, String name, String tier) {}
record Entry(long start, long size, String name) {}

class Run {
    String prefix;
    long req;
    boolean hasC1;
    Map<Pair, Long> alloc = new LinkedHashMap<>();       // (entry, class)
    Map<SiteKey, Long> unit = new LinkedHashMap<>();     // (kind, class, compilation unit, tier)
    Map<SiteKey, Long> frame = new LinkedHashMap<>();    // (kind, class, innermost frame, tier)
    Map<SiteKey, Long> chain = new LinkedHashMap<>();    // (kind, class, full chain, tier)
    Map<Pair, Long> vm = new LinkedHashMap<>();          // (class, native frames below allocate_instance)
    long total;
}

int top = 30;
double minimum = 0.001;
String la = "A";
String lb = "B";
Run A;
Run B;

void main(String[] argv) throws IOException {
    List<String> args = new ArrayList<>(List.of(argv));
    String t = opt(args, "--top");
    if (t != null) top = Integer.parseInt(t);
    String m = opt(args, "--min");
    if (m != null) minimum = Double.parseDouble(m);
    String l = opt(args, "--labels");
    if (l != null) {
        String[] p = l.split(",", -1);
        la = p[0];
        lb = p[1];
    }
    A = pooled(args.get(0));
    B = pooled(args.get(1));

    out("A = %s: %s, %d requests, %d instance allocations (%s/req)", la, A.prefix, A.req, A.total, f(pr(A.total, A), 1, 0));
    out("B = %s: %s, %d requests, %d instance allocations (%s/req)", lb, B.prefix, B.req, B.total, f(pr(B.total, B), 1, 0));
    String H = String.format("%12s %12s %12s", la + "/req", lb + "/req", "B-A");

    out("\n1. Instance allocations per request by entry point");
    out("  %-60s %s", "", H);
    Set<String> epSet = new LinkedHashSet<>();
    A.alloc.keySet().forEach(k -> epSet.add(k.a()));
    B.alloc.keySet().forEach(k -> epSet.add(k.a()));
    List<String> eps = sortedBy(epSet, e -> -Math.max(sumc(A.alloc, x -> x.a().equals(e)), sumc(B.alloc, x -> x.a().equals(e))));
    for (String e : eps) {
        row(e, pr(sumc(A.alloc, x -> x.a().equals(e)), A), pr(sumc(B.alloc, x -> x.a().equals(e)), B), 60);
    }
    row("total", pr(A.total, A), pr(B.total, B), 60);

    out("\n2. Boxed classes per request, by entry point");
    out("  %-60s %s", "", H);
    List<String> boxes = new ArrayList<>(BOXES);
    boxes.sort(Comparator.comparingLong(b -> -(sumc(A.alloc, x -> x.b().equals(b)) + sumc(B.alloc, x -> x.b().equals(b)))));
    for (String b : boxes) {
        long ta = sumc(A.alloc, x -> x.b().equals(b)), tb = sumc(B.alloc, x -> x.b().equals(b));
        if (ta == 0 && tb == 0) continue;
        row(b, pr(ta, A), pr(tb, B), 60);
        for (String e : eps) {
            long na = A.alloc.getOrDefault(new Pair(e, b), 0L), nb = B.alloc.getOrDefault(new Pair(e, b), 0L);
            if (na != 0 || nb != 0) row("    " + e, pr(na, A), pr(nb, B), 60);
        }
    }

    out("\n2b. Boxed classes per request by origin (C1 split by the allocating frame when C1 sites are recorded)");
    out("  %-70s %s", "", H);
    Map<Pair, Long> oa = origins(A), ob = origins(B);
    for (String k : BOXES) {
        Set<Pair> keySet = new LinkedHashSet<>();
        Stream.concat(oa.keySet().stream(), ob.keySet().stream()).filter(x -> x.a().equals(k)).forEach(keySet::add);
        List<Pair> keys = sortedBy(keySet, x -> -((double) oa.getOrDefault(x, 0L) / A.req + (double) ob.getOrDefault(x, 0L) / B.req));
        if (keys.isEmpty()) continue;
        row(k, (double) keys.stream().mapToLong(x -> oa.getOrDefault(x, 0L)).sum() / A.req,
                (double) keys.stream().mapToLong(x -> ob.getOrDefault(x, 0L)).sum() / B.req, 70);
        for (Pair x : keys) row("    " + x.b(), (double) oa.getOrDefault(x, 0L) / A.req, (double) ob.getOrDefault(x, 0L) / B.req, 70);
    }

    Set<String> boxSet = new HashSet<>(BOXES);
    siteTable(r -> r.unit, "3. Boxed classes: C2 sites (C2), C1 sites (C1, if recorded) and store_value_type_fields_to_buf callers (BUF) per compilation unit, per request", boxSet);
    siteTable(r -> r.frame, "4. Boxed classes: same, per allocating frame (innermost inlined frame at the pc: method@bci:line)", boxSet);
    siteTable(r -> r.chain, "5. Boxed classes: same, per full inlining chain at the pc (compilation unit > ... > allocating frame)", boxSet);

    out("\n6. Classes with the largest per-request delta (all entry points)");
    out("  %-80s %s", "", H);
    Map<String, Long> ca = new LinkedHashMap<>(), cb = new LinkedHashMap<>();
    A.alloc.forEach((k, n) -> ca.merge(k.b(), n, Long::sum));
    B.alloc.forEach((k, n) -> cb.merge(k.b(), n, Long::sum));
    for (String k : top(byAbsDelta(union(ca.keySet(), cb.keySet()), ca, cb))) {
        row(k, pr(ca.getOrDefault(k, 0L), A), pr(cb.getOrDefault(k, 0L), B), 80);
    }

    out("\n7. Largest per-request deltas per (entry point, class)");
    out("  %-4s %-80s %s", "", "", H);
    for (Pair key : top(byAbsDelta(union(A.alloc.keySet(), B.alloc.keySet()), A.alloc, B.alloc))) {
        double a = pr(A.alloc.getOrDefault(key, 0L), A), b = pr(B.alloc.getOrDefault(key, 0L), B);
        out("  %-4s %-80s %s %s %s", cut(key.a(), 3), cut(key.b(), 80), f(a, 3, 12), f(b, 3, 12), fp(b - a, 3, 12));
    }

    if (!A.hasC1) out("\n(%s: no C1 sites recorded: older probe)", la);
    if (!B.hasC1) out("\n(%s: no C1 sites recorded: older probe)", lb);

    out("\n6b. 'VM other runtime path' allocations by native caller (top frames below allocate_instance), per request");
    out("  %-18s %12s %12s %12s  %s", "class", la + "/req", lb + "/req", "B-A", "native frames");
    for (Pair key : top(byAbsDelta(union(A.vm.keySet(), B.vm.keySet()), A.vm, B.vm))) {
        double a = pr(A.vm.getOrDefault(key, 0L), A), b = pr(B.vm.getOrDefault(key, 0L), B);
        out("  %-18s %s %s %s  %s", cut(key.a().replace("java.lang.", ""), 18), f(a, 4, 12), f(b, 4, 12), fp(b - a, 4, 12), key.b());
    }

    out("\n8. Largest per-request deltas per C2 site (class, compilation unit), all classes");
    out("  %-110s %s", "", H);
    Map<Pair, Long> ua = new LinkedHashMap<>(), ub = new LinkedHashMap<>();
    A.unit.forEach((k, n) -> { if (k.kind().equals("C2")) ua.merge(new Pair(k.cls(), k.name()), n, Long::sum); });
    B.unit.forEach((k, n) -> { if (k.kind().equals("C2")) ub.merge(new Pair(k.cls(), k.name()), n, Long::sum); });
    for (Pair key : top(byAbsDelta(union(ua.keySet(), ub.keySet()), ua, ub))) {
        row(key.a() + "  in  " + key.b(), pr(ua.getOrDefault(key, 0L), A), pr(ub.getOrDefault(key, 0L), B), 110);
    }
}

// ── reading runs ─────────────────────────────────────────────────────────────

String norm(String s) {
    s = s.replaceAll("(\\$\\$Lambda|\\$Lambda|LambdaForm\\$[A-Z]+)[/+]0x[0-9a-f]+", "$1");
    return s.replaceAll("\\.0x[0-9a-f]+", "");
}

long requestsOf(Path d) throws IOException {
    long tot = 0;
    Path hyperfoil = d.resolve("hyperfoil");
    if (!Files.isDirectory(hyperfoil)) return 0;
    var matcher = d.getFileSystem().getPathMatcher("glob:*/run/*/all.json");
    List<Path> files;
    try (var s = Files.walk(hyperfoil, 4)) {
        files = s.filter(p -> matcher.matches(hyperfoil.relativize(p))).sorted().toList();
    }
    for (Path f : files) {
        var v = JqProgram.compile("[.stats[].total.summary.requestCount] | add").apply(JqValues.parse(Files.readString(f)));
        if (v.isNumber()) tot += v.longValue();
    }
    return tot;
}

List<Path> raws(Path d) throws IOException {
    if (!Files.isDirectory(d)) return List.of();
    var matcher = d.getFileSystem().getPathMatcher("glob:bpf-alloc.*.raw");
    try (var s = Files.list(d)) {
        return s.filter(p -> matcher.matches(p.getFileName())).sorted().toList();
    }
}

Run run(String spec) throws IOException {
    Run r = new Run();
    Path p = Path.of(spec);
    if (Files.isDirectory(p)) {
        Path d = raws(p).isEmpty() ? p.resolve("target-host") : p;
        String raw = raws(d).getFirst().toString();
        r.prefix = raw.substring(0, raw.length() - 4);
        r.req = requestsOf(d);
    } else {
        int i = spec.lastIndexOf(':');
        r.prefix = spec.substring(0, i);
        r.req = Long.parseLong(spec.substring(i + 1));
    }
    Map<Long, String> ctx = new HashMap<>(), klass = new HashMap<>();
    List<long[]> alloc = new ArrayList<>();
    List<Object[]> sites = new ArrayList<>();
    Map<Pair, Long> vmRaw = new LinkedHashMap<>();
    Pattern stackEnd = Pattern.compile("\\]: (\\d+)"), frameLine = Pattern.compile("\\s*[0-9a-f]+ (.*?)(\\+\\d+)? \\(");
    Pattern vmStack = Pattern.compile("@vm_stack\\[(\\d+), "), ctxLine = Pattern.compile("ctx (\\d+) (.*)");
    Pattern klassLine = Pattern.compile("@klass\\[(\\d+)\\]: (.*)"), allocLine = Pattern.compile("@alloc\\[(\\d+), (\\d+)\\]: (\\d+)");
    Pattern siteLine = Pattern.compile("@(c2_site|buf_site|c1_site)\\[(\\d+), (\\d+)\\]: (\\d+)");
    Long stackKlass = null;
    List<String> stackFrames = null;
    for (String line : Files.readAllLines(Path.of(r.prefix + ".raw"))) {
        if (stackKlass != null) {   // inside a multi-line @vm_stack[<Klass*>, <ustack>]: n entry
            var m = stackEnd.matcher(line);
            if (m.matches()) {
                vmRaw.merge(new Pair(String.valueOf(stackKlass), String.join(" < ", stackFrames)), Long.parseUnsignedLong(m.group(1)), Long::sum);
                stackKlass = null;
            } else {
                var f = frameLine.matcher(line);
                if (f.lookingAt() && !f.group(1).contains("allocate_instance") && stackFrames.size() < 4) stackFrames.add(f.group(1));
            }
            continue;
        }
        var m = vmStack.matcher(line);
        if (m.matches()) { stackKlass = Long.parseUnsignedLong(m.group(1)); stackFrames = new ArrayList<>(); continue; }
        m = ctxLine.matcher(line);
        if (m.matches()) { ctx.put(Long.parseUnsignedLong(m.group(1)), m.group(2)); continue; }
        m = klassLine.matcher(line);
        if (m.matches()) { klass.put(Long.parseUnsignedLong(m.group(1)), m.group(2).replace("/", ".")); continue; }
        m = allocLine.matcher(line);
        if (m.matches()) { alloc.add(new long[] {Long.parseUnsignedLong(m.group(1)), Long.parseUnsignedLong(m.group(2)), Long.parseUnsignedLong(m.group(3))}); continue; }
        m = siteLine.matcher(line);
        if (m.matches()) sites.add(new Object[] {m.group(1), Long.parseUnsignedLong(m.group(2)), Long.parseUnsignedLong(m.group(3)), Long.parseUnsignedLong(m.group(4))});
    }
    Function<Long, String> kn = k -> norm(klass.getOrDefault(k, String.format("0x%x", k)));
    // Python built this with a dict comprehension: a repeated key keeps its first position and its last count
    vmRaw.forEach((k, n) -> r.vm.put(new Pair(kn.apply(Long.parseUnsignedLong(k.a())), k.b()), n));

    List<Entry> entries = new ArrayList<>();
    Path map = Path.of(r.prefix + ".perf.map");
    if (Files.exists(map)) {
        for (String l : Files.readAllLines(map)) {
            String[] p2 = l.split(" ", 3);
            entries.add(new Entry(hex(p2[0]), hex(p2[1]), p2[2]));
        }
    }
    entries.sort(Comparator.comparingLong(Entry::start).thenComparingLong(Entry::size).thenComparing(Entry::name));
    long[] starts = entries.stream().mapToLong(Entry::start).toArray();
    Function<Long, String> resolve = pc -> {
        int lo = 0, hi = starts.length;
        while (lo < hi) {
            int mid = (lo + hi) >>> 1;
            if (pc < starts[mid]) hi = mid; else lo = mid + 1;
        }
        int i = lo - 1;
        if (i >= 0 && pc < entries.get(i).start() + entries.get(i).size()) return norm(entries.get(i).name());
        return "(unresolved)";
    };
    Map<Long, String[]> scopes = new HashMap<>();
    r.hasC1 = sites.stream().anyMatch(s -> s[0].equals("c1_site"));
    Path sc = Path.of(r.prefix + ".scopes");
    if (Files.exists(sc)) {
        for (String l : Files.readAllLines(sc)) {
            String[] p2 = l.split(" ", 4);
            if (p2.length == 4) scopes.put(hex(p2[0]), new String[] {p2[1], p2[3]});
        }
    }
    for (long[] a : alloc) {
        r.alloc.merge(new Pair(ctx.getOrDefault(a[0], "VM  other runtime path"), kn.apply(a[1])), a[2], Long::sum);
    }
    for (Object[] s : sites) {
        String kind = switch ((String) s[0]) { case "c2_site" -> "C2"; case "c1_site" -> "C1"; default -> "BUF"; };
        long pc = (long) s[2], n = (long) s[3];
        String cls = kn.apply((long) s[1]);
        String unit = resolve.apply(pc);
        String[] scope = scopes.getOrDefault(pc, new String[] {"?", unit});
        String tier = scope[0], inner, chain;
        if (tier.equals("-") || tier.equals("?")) {
            inner = chain = unit;
        } else {
            List<String> fr = Arrays.stream(scope[1].split(" < ", -1)).map(this::norm).toList();   // innermost first
            inner = fr.getFirst();
            chain = String.join(" > ", fr.reversed());
        }
        r.unit.merge(new SiteKey(kind, cls, unit, tier), n, Long::sum);
        r.frame.merge(new SiteKey(kind, cls, inner, tier), n, Long::sum);
        r.chain.merge(new SiteKey(kind, cls, chain, tier), n, Long::sum);
    }
    r.total = r.alloc.values().stream().mapToLong(Long::longValue).sum();
    return r;
}

// several runs of one variant (comma-separated specs): counts and requests are summed
Run pooled(String specs) throws IOException {
    List<Run> runs = new ArrayList<>();
    for (String x : specs.split(",", -1)) {
        runs.add(run(x.startsWith("~") ? System.getProperty("user.home") + x.substring(1) : x));
    }
    Run p = new Run();
    p.prefix = String.join(" + ", runs.stream().map(r -> r.prefix).toList());
    p.req = runs.stream().mapToLong(r -> r.req).sum();
    p.hasC1 = runs.stream().allMatch(r -> r.hasC1);
    for (Run r : runs) {
        r.alloc.forEach((k, n) -> p.alloc.merge(k, n, Long::sum));
        r.unit.forEach((k, n) -> p.unit.merge(k, n, Long::sum));
        r.frame.forEach((k, n) -> p.frame.merge(k, n, Long::sum));
        r.chain.forEach((k, n) -> p.chain.merge(k, n, Long::sum));
        r.vm.forEach((k, n) -> p.vm.merge(k, n, Long::sum));
    }
    p.total = p.alloc.values().stream().mapToLong(Long::longValue).sum();
    return p;
}

// ── sections ─────────────────────────────────────────────────────────────────

// boxed allocations per (class, origin): entry point, refined with the C1 site's innermost frame
Map<Pair, Long> origins(Run run) {
    Map<Pair, Long> o = new LinkedHashMap<>();
    run.alloc.forEach((k, n) -> {
        if (BOXES.contains(k.b()) && !k.a().startsWith(C1_NEW)) o.merge(new Pair(k.b(), k.a()), n, Long::sum);
    });
    Map<Pair, Long> c1 = new LinkedHashMap<>();
    Pattern valueOf = Pattern.compile("java\\.lang\\.\\w+\\.valueOf@");
    run.frame.forEach((k, n) -> {
        if (k.kind().equals("C1") && BOXES.contains(k.cls())) {
            String what = valueOf.matcher(k.name()).lookingAt()
                    ? "C1  new in " + k.cls().substring(k.cls().lastIndexOf('.') + 1) + ".valueOf (not a cached value)"
                    : "C1  other C1 site (flattened field getfield, see section 4)";
            c1.merge(new Pair(k.cls(), what), n, Long::sum);
        }
    });
    for (String k : BOXES) {
        long tot = run.alloc.entrySet().stream().filter(e -> e.getKey().b().equals(k) && e.getKey().a().startsWith(C1_NEW))
                .mapToLong(Map.Entry::getValue).sum();
        if (tot == 0) continue;
        if (run.hasC1) {
            c1.forEach((key, n) -> { if (key.a().equals(k)) o.merge(key, n, Long::sum); });
            long rest = tot - c1.entrySet().stream().filter(e -> e.getKey().a().equals(k)).mapToLong(Map.Entry::getValue).sum();
            if (rest != 0) o.merge(new Pair(k, "C1  site not resolved"), rest, Long::sum);
        } else {
            o.merge(new Pair(k, "C1  Runtime1::new_instance (no C1 sites recorded)"), tot, Long::sum);
        }
    }
    return o;
}

void siteTable(Function<Run, Map<SiteKey, Long>> attr, String title, Set<String> classes) {
    record Key(String kind, String cls, String name) {}
    class Agg { long a, b; Set<String> ta = new TreeSet<>(), tb = new TreeSet<>(); }
    Map<Key, Agg> agg = new LinkedHashMap<>();
    attr.apply(A).forEach((k, n) -> {
        if (classes.contains(k.cls())) { Agg v = agg.computeIfAbsent(new Key(k.kind(), k.cls(), k.name()), x -> new Agg()); v.a += n; v.ta.add(k.tier()); }
    });
    attr.apply(B).forEach((k, n) -> {
        if (classes.contains(k.cls())) { Agg v = agg.computeIfAbsent(new Key(k.kind(), k.cls(), k.name()), x -> new Agg()); v.b += n; v.tb.add(k.tier()); }
    });
    record Row(Key key, double a, double b, Set<String> ta, Set<String> tb) {}
    List<Row> rows = new ArrayList<>();
    agg.forEach((k, v) -> rows.add(new Row(k, pr(v.a, A), pr(v.b, B), v.ta, v.tb)));
    rows.removeIf(r -> Math.max(r.a(), r.b()) < minimum);
    rows.sort(Comparator.<Row, String>comparing(r -> r.key().cls()).thenComparingDouble(r -> -Math.max(r.a(), r.b())));
    out("\n" + title);
    out("  %-4s %-18s %12s %12s %12s  %-9s %-9s  %s", "kind", "class", la + "/req", lb + "/req", "B-A", "tier " + la, "tier " + lb, "site");
    Map<String, Integer> shown = new HashMap<>();
    for (Row r : rows) {
        if (shown.getOrDefault(r.key().cls(), 0) >= top) continue;
        shown.merge(r.key().cls(), 1, Integer::sum);
        out("  %-4s %-18s %s %s %s  %-9s %-9s  %s", r.key().kind(), r.key().cls().replace("java.lang.", ""), f(r.a(), 4, 12),
                f(r.b(), 4, 12), fp(r.b() - r.a(), 4, 12), r.ta().isEmpty() ? "-" : String.join(",", r.ta()),
                r.tb().isEmpty() ? "-" : String.join(",", r.tb()), r.key().name());
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

String opt(List<String> args, String name) {
    int i = args.indexOf(name);
    if (i < 0) return null;
    String v = args.get(i + 1);
    args.subList(i, i + 2).clear();
    return v;
}

double pr(long c, Run run) {
    return (double) c / run.req;
}

<K> long sumc(Map<K, Long> c, java.util.function.Predicate<K> pred) {
    return c.entrySet().stream().filter(e -> pred.test(e.getKey())).mapToLong(Map.Entry::getValue).sum();
}

<K> Set<K> union(Set<K> a, Set<K> b) {
    Set<K> u = new LinkedHashSet<>(a);
    u.addAll(b);
    return u;
}

// sorted by key, then by name for equal keys
<K> List<K> sortedBy(Collection<K> items, ToDoubleFunction<K> key) {
    List<K> list = new ArrayList<>(items);
    list.sort(Comparator.comparing(Object::toString));
    list.sort(Comparator.comparingDouble(key));
    return list;
}

<K> List<K> byAbsDelta(Set<K> keys, Map<K, Long> a, Map<K, Long> b) {
    return sortedBy(keys, k -> -Math.abs(pr(b.getOrDefault(k, 0L), B) - pr(a.getOrDefault(k, 0L), A)));
}

<K> List<K> top(List<K> list) {
    return list.subList(0, Math.min(top, list.size()));
}

String cut(String s, int w) {
    return s.length() > w ? s.substring(0, w) : s;
}

void row(String name, double a, double b, int w) {
    out("  %-" + w + "s %s %s %s", cut(name, w), f(a, 3, 12), f(b, 3, 12), fp(b - a, 3, 12));
}

void out(String format, Object... args) {
    System.out.println(args.length == 0 ? format : String.format(format, args));
}

// Python's '%<width>.<digits>f'
static String f(double v, int digits, int width) {
    String s = new BigDecimal(v).setScale(digits, RoundingMode.HALF_EVEN).toPlainString();
    if ((v < 0 || (v == 0 && 1 / v < 0)) && !s.startsWith("-")) s = "-" + s;
    return s.length() >= width ? s : " ".repeat(width - s.length()) + s;
}

// Python's '%+<width>.<digits>f'
static String fp(double v, int digits, int width) {
    String s = f(v, digits, 0);
    if (!s.startsWith("-")) s = "+" + s;
    return s.length() >= width ? s : " ".repeat(width - s.length()) + s;
}

// a hex address with or without 0x (JDK 29's Compiler.perfmap and PcScopes write 0x00007f...; older JDKs did not)
static long hex(String s) {
    return Long.parseUnsignedLong(s.startsWith("0x") || s.startsWith("0X") ? s.substring(2) : s, 16);
}
