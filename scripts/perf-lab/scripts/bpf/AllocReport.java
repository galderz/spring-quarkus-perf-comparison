// Summarizes the raw output of alloc_ctx.bt (bpftrace map dump), focusing on boxed primitive classes.
// Java port of alloc-report.py (removed; same arguments, same output). Run with any JDK >= 25:
//
// usage: java AllocReport.java <raw-output> [perf-map] [scopes] [--top N]
//
// Input lines (written by alloc_ctx.bt):
//   ctx <id> <label>                                 entry point labels
//   @klass[<Klass*>]: <class/name>                   class names
//   @alloc[<ctx id>, <Klass*>]: <count>
//   @c2_site[<Klass*>, <return pc>]: <count>         C2 OptoRuntime::new_instance_C allocation sites
//   @buf_site[<Klass*>, <return pc>]: <count>        callers of SharedRuntime::store_value_type_fields_to_buf
//   @c1_site[<Klass*>, <return pc>]: <count>         C1 Runtime1::new_instance allocation sites
//   @vm_stack[<Klass*>, <native stack>]: <count>     "VM other" allocations (multi-line key)
// The perf map (jcmd <pid> Compiler.perfmap) resolves return pcs to the compiled method (compilation unit)
// containing the allocation, or to "Interpreter" / stubs. The scopes file (bpf-alloc.sh scopes, PcScopes.java)
// adds the tier and the inlined frames with bci and source line at each pc.
//
// Orders and numbers match the Python version: counters keep first-seen order for equal counts, and fixed-point
// numbers are rounded half to even on the exact binary value, as Python's '%.Nf' does.

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.regex.Pattern;

static final List<String> BOXES = Stream.of("Byte", "Short", "Integer", "Long", "Float", "Double", "Character", "Boolean")
        .map(c -> "java/lang/" + c).toList();

record Pair(String a, String b) {}
record Site(String klass, long pc) {}
record ScopeKey(String klass, String tier, String nmethod, String chain) {}
record Scope(String tier, String nmethod, String frames) {}
record Entry(long start, long size, String name) {}

Map<Long, String> labels = new HashMap<>();
Map<Long, String> klass = new HashMap<>();
List<long[]> rawAlloc = new ArrayList<>();
List<Object[]> rawSites = new ArrayList<>();
Map<Pair, Long> rawVm = new LinkedHashMap<>();
long skipped = 0;
long[] starts = new long[0];
long[] ends = new long[0];
String[] names = new String[0];
int top = 20;

void main(String[] argv) throws IOException {
    List<String> args = new ArrayList<>(Arrays.stream(argv).filter(a -> !a.startsWith("--")).toList());
    List<String> all = List.of(argv);
    if (all.contains("--top")) {
        top = Integer.parseInt(all.get(all.indexOf("--top") + 1));
        args.remove(String.valueOf(top));
    }
    Pattern stackEnd = Pattern.compile("\\]: (\\d+)"), frame = Pattern.compile("\\s*[0-9a-f]+ (.*?)(\\+\\d+)? \\(");
    Pattern vmStack = Pattern.compile("@vm_stack\\[(\\d+), "), ctx = Pattern.compile("ctx (\\d+) (.*)");
    Pattern klassLine = Pattern.compile("@klass\\[(\\d+)\\]: (.*)"), allocLine = Pattern.compile("@alloc\\[(\\d+), (\\d+)\\]: (\\d+)");
    Pattern siteLine = Pattern.compile("@(c2_site|buf_site|c1_site)\\[(\\d+), (\\d+)\\]: (\\d+)");
    Pattern settle = Pattern.compile("@settle_skipped: (\\d+)");
    Long stackKlass = null;
    List<String> stackFrames = null;
    for (String line : Files.readAllLines(Path.of(args.get(0)))) {
        if (stackKlass != null) {
            var m = stackEnd.matcher(line);
            if (m.matches()) {
                rawVm.merge(new Pair(String.valueOf(stackKlass), String.join(" < ", stackFrames)), Long.parseUnsignedLong(m.group(1)), Long::sum);
                stackKlass = null;
                continue;
            }
            var f = frame.matcher(line);
            if (f.lookingAt() && !f.group(1).contains("allocate_instance") && stackFrames.size() < 4) {
                stackFrames.add(f.group(1));
            }
            continue;
        }
        var m = vmStack.matcher(line);
        if (m.matches()) { stackKlass = Long.parseUnsignedLong(m.group(1)); stackFrames = new ArrayList<>(); continue; }
        m = ctx.matcher(line);
        if (m.matches()) { labels.put(Long.parseUnsignedLong(m.group(1)), m.group(2)); continue; }
        m = klassLine.matcher(line);
        if (m.matches()) { klass.put(Long.parseUnsignedLong(m.group(1)), m.group(2)); continue; }
        m = allocLine.matcher(line);
        if (m.matches()) { rawAlloc.add(new long[] {Long.parseUnsignedLong(m.group(1)), Long.parseUnsignedLong(m.group(2)), Long.parseUnsignedLong(m.group(3))}); continue; }
        m = siteLine.matcher(line);
        if (m.matches()) { rawSites.add(new Object[] {m.group(1), Long.parseUnsignedLong(m.group(2)), Long.parseUnsignedLong(m.group(3)), Long.parseUnsignedLong(m.group(4))}); continue; }
        m = settle.matcher(line);
        if (m.matches()) { skipped = Long.parseUnsignedLong(m.group(1)); }
    }

    Map<Pair, Long> alloc = new LinkedHashMap<>();
    Map<Site, Long> c2 = new LinkedHashMap<>(), buf = new LinkedHashMap<>(), c1 = new LinkedHashMap<>();
    for (long[] r : rawAlloc) {
        alloc.merge(new Pair(labels.getOrDefault(r[0], "ctx " + r[0]), kname(r[1])), r[2], Long::sum);
    }
    for (Object[] s : rawSites) {
        Map<Site, Long> target = switch ((String) s[0]) { case "c2_site" -> c2; case "buf_site" -> buf; default -> c1; };
        target.merge(new Site(kname((long) s[1]), (long) s[2]), (long) s[3], Long::sum);
    }
    Map<Pair, Long> vm = new LinkedHashMap<>();
    rawVm.forEach((k, n) -> vm.merge(new Pair(kname(Long.parseUnsignedLong(k.a())), k.b()), n, Long::sum));

    if (args.size() > 1) {
        Path map = Path.of(args.get(1));
        if (Files.exists(map)) {
            List<Entry> entries = new ArrayList<>();
            for (String l : Files.readAllLines(map)) {
                String[] p = l.split(" ", 3);
                entries.add(new Entry(hex(p[0]), hex(p[1]), p[2]));
            }
            entries.sort(Comparator.comparingLong(Entry::start).thenComparingLong(Entry::size).thenComparing(Entry::name));
            starts = entries.stream().mapToLong(Entry::start).toArray();
            ends = entries.stream().mapToLong(e -> e.start() + e.size()).toArray();
            names = entries.stream().map(Entry::name).toArray(String[]::new);
        } else {
            System.out.println("(no perf map: C2 sites stay unresolved)\n");
        }
    }

    Map<String, Long> byCtx = new LinkedHashMap<>();
    alloc.forEach((k, n) -> byCtx.merge(k.a(), n, Long::sum));
    long total = byCtx.values().stream().mapToLong(Long::longValue).sum();

    System.out.println("Instance allocations by HotSpot entry point (exact counts with -XX:-UseTLAB)");
    for (var e : mostCommon(byCtx, -1)) {
        System.out.printf("  %-50s %14d  %s%%%n", e.getKey(), e.getValue(), f(pct(e.getValue(), total), 1, 5));
    }
    System.out.printf("  %-50s %14d%n", "total", total);
    if (skipped != 0) {
        System.out.printf("  (%d allocations in the first 500 ms after attaching were not counted)%n", skipped);
    }

    // --- boxed classes ---
    List<String> ctxs = mostCommon(byCtx, -1).stream().map(Map.Entry::getKey).toList();
    Map<String, Long> boxTot = new LinkedHashMap<>();
    for (String b : BOXES) {
        boxTot.put(b, alloc.entrySet().stream().filter(e -> e.getKey().b().equals(b)).mapToLong(Map.Entry::getValue).sum());
    }
    System.out.println("\nBoxed primitive classes: allocations by entry point");
    List<String> present = new ArrayList<>(BOXES.stream().filter(b -> boxTot.get(b) != 0).toList());
    if (present.isEmpty()) {
        System.out.println("  (none)");
    }
    present.sort(Comparator.comparingLong(b -> -boxTot.get(b)));
    for (String b : present) {
        System.out.printf("  %-22s %14d  %s%% of all%n", dotted(b), boxTot.get(b), f(pct(boxTot.get(b), total), 1, 5));
        for (String c : ctxs) {
            long n = alloc.getOrDefault(new Pair(c, b), 0L);
            if (n != 0) {
                System.out.printf("      %-50s %14d  %s%%%n", c, n, f(pct(n, boxTot.get(b)), 1, 5));
            }
        }
    }

    Set<String> boxes = new HashSet<>(BOXES);
    sites(c2, "C2 allocation sites of boxed classes (OptoRuntime::new_instance_C), % of that class's C2 allocations", boxes);
    sites(buf, "Callers of SharedRuntime::store_value_type_fields_to_buf for boxed classes (Interpreter or compiled method)", boxes);
    sites(c1, "C1 allocation sites of boxed classes (Runtime1::new_instance), % of that class's C1 allocations", boxes);
    if (!vm.isEmpty()) {
        System.out.println("\n'VM other runtime path' allocations of boxed classes by native caller (frames below allocate_instance)");
        List<Map.Entry<Pair, Long>> rows = new ArrayList<>(vm.entrySet().stream().filter(e -> boxes.contains(e.getKey().a())).toList());
        rows.sort(Comparator.comparingLong(e -> -e.getValue()));
        for (var e : rows.subList(0, Math.min(top, rows.size()))) {
            System.out.printf("  %-22s %12d  %s%n", dotted(e.getKey().a()), e.getValue(), e.getKey().b());
        }
    }

    // --- scopes (debug info at each pc, from the Serviceability Agent) ---
    Map<Long, Scope> scopes = new HashMap<>();
    if (args.size() > 2 && Files.exists(Path.of(args.get(2)))) {
        for (String l : Files.readAllLines(Path.of(args.get(2)))) {
            String[] p = l.split(" ", 4);
            if (p.length == 4) {
                scopes.put(hex(p[0]), new Scope(p[1], p[2], p[3]));
            }
        }
    }
    if (!scopes.isEmpty()) {
        System.out.println("\nBoxed classes: sites with inlined frames (debug info at the pc, from SA): tier, nmethod address,"
                + "\n  frames from the compilation unit down to the allocating frame (Class.method@bci:line)");
        record Table(Map<Site, Long> counter, String label) {}
        for (Table t : List.of(new Table(c2, "C2  OptoRuntime::new_instance_C"), new Table(c1, "C1  Runtime1::new_instance"),
                new Table(buf, "ANY store_value_type_fields_to_buf, caller"))) {
            Map<ScopeKey, Long> agg = new LinkedHashMap<>();
            Map<String, Long> perClass = new LinkedHashMap<>();
            t.counter().forEach((s, n) -> {
                if (!boxes.contains(s.klass())) {
                    return;
                }
                Scope sc = scopes.getOrDefault(s.pc(), new Scope("?", "-", resolve(s.pc())));
                String chain = sc.tier().equals("-") || sc.tier().equals("?") ? sc.frames()
                        : String.join(" > ", Arrays.asList(sc.frames().split(" < ", -1)).reversed());
                agg.merge(new ScopeKey(s.klass(), sc.tier(), sc.nmethod(), chain), n, Long::sum);
                perClass.merge(s.klass(), n, Long::sum);
            });
            for (var e : mostCommon(agg, top)) {
                ScopeKey k = e.getKey();
                System.out.printf("  %-18s %10d %s%%  %s  %s %s%n", dotted(k.klass()), e.getValue(),
                        f(pct(e.getValue(), perClass.get(k.klass())), 1, 5), t.label(), k.tier(), k.nmethod());
                System.out.printf("        at %s%n", k.chain());
            }
        }
    }

    // --- everything ---
    System.out.println("\nTop (entry point, class)");
    for (var e : mostCommon(alloc, top)) {
        System.out.printf("  %-50s %-50s %12d%n", e.getKey().a(), dotted(e.getKey().b()), e.getValue());
    }
    sites(c2, "Top C2 allocation sites, all classes (OptoRuntime::new_instance_C)", null);
}

String kname(long k) {
    return klass.getOrDefault(k, String.format("0x%x (unknown Klass*)", k));
}

String dotted(String k) {
    return k.replace('/', '.');
}

double pct(long n, long d) {
    return d != 0 ? 100.0 * n / d : 0.0;
}

String resolve(long pc) {
    // the entry with the largest start <= pc (bisect_right - 1)
    int lo = 0, hi = starts.length;
    while (lo < hi) {
        int mid = (lo + hi) >>> 1;
        if (pc < starts[mid]) hi = mid; else lo = mid + 1;
    }
    int i = lo - 1;
    if (i >= 0 && pc < ends[i]) {
        return names[i];
    }
    return String.format("0x%x (unresolved: code no longer in the code cache?)", pc);
}

void sites(Map<Site, Long> counter, String title, Set<String> classes) {
    Map<Pair, Long> agg = new LinkedHashMap<>();
    Map<String, Long> perClass = new HashMap<>();
    counter.forEach((s, n) -> {
        if (classes == null || classes.contains(s.klass())) {
            agg.merge(new Pair(s.klass(), resolve(s.pc())), n, Long::sum);
            perClass.merge(s.klass(), n, Long::sum);
        }
    });
    if (agg.isEmpty()) {
        return;
    }
    System.out.println("\n" + title);
    for (var e : mostCommon(agg, top)) {
        System.out.printf("  %-22s %12d  %s%%  in  %s%n", dotted(e.getKey().a()), e.getValue(),
                f(pct(e.getValue(), perClass.get(e.getKey().a())), 1, 5), e.getKey().b());
    }
}

// Counter.most_common: by count, descending; equal counts keep first-seen order (List.sort is stable)
<K> List<Map.Entry<K, Long>> mostCommon(Map<K, Long> counts, int limit) {
    List<Map.Entry<K, Long>> entries = new ArrayList<>(counts.entrySet());
    entries.sort(Map.Entry.<K, Long>comparingByValue().reversed());
    return limit < 0 ? entries : entries.subList(0, Math.min(limit, entries.size()));
}

// Python's '%<width>.<digits>f'
static String f(double v, int digits, int width) {
    String s = new BigDecimal(v).setScale(digits, RoundingMode.HALF_EVEN).toPlainString();
    if ((v < 0 || (v == 0 && 1 / v < 0)) && !s.startsWith("-")) {
        s = "-" + s;
    }
    return s.length() >= width ? s : " ".repeat(width - s.length()) + s;
}

// a hex address with or without 0x (JDK 29's Compiler.perfmap and PcScopes write 0x00007f...; older JDKs did not)
static long hex(String s) {
    return Long.parseUnsignedLong(s.startsWith("0x") || s.startsWith("0X") ? s.substring(2) : s, 16);
}
