// Summarizes an async-profiler allocation profile recorded with cstack=vmx, focusing on boxed classes.
// Java port of ap-alloc-report.py (removed; same arguments, same output). Run with any JDK >= 25:
//
// usage: java ApAllocReport.java <collapsed> [--requests N] [--top N] [--callers N]
//
// <collapsed> is the output of JfrAllocCollapsed.java for a recording made with
// `asprof -e alloc --alloc 1 --cstack vmx` on a JVM running with -XX:-UseTLAB. Then every allocation
// is a sample, so counts are objects (as in the bpf report, helpers/bpf.yml), and each stack has:
//   root ... Java frames ... HotSpot frames (stubs, C++) ... <allocated class>
// Java frames end in _[0] interpreted, _[1] C1, _[j] C2, _[i] inlined (into the next non-inlined frame
// towards the root), and carry the source line and bci (Class.method:line@bci).
// Do not use `jfrconv -o collapsed` output: it merges the tiers of a frame by majority vote, so the
// C1/C2 labels (and with them the compilation units) are not reliable. The sections mirror the bpf report:
// the entry point is the HotSpot function that allocated (OptoRuntime::new_instance_C, ...), the
// compilation unit is the compiled method that contains the allocating (possibly inlined) Java frame.
//
// Orders and numbers match the Python version: counters keep first-seen order for equal counts, sorted rows
// compare whole tuples, and fixed-point numbers are rounded half to even on the exact binary value.

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.regex.Pattern;

static final List<String> BOXES = Stream.of("Byte", "Short", "Integer", "Long", "Float", "Double", "Character", "Boolean")
        .map(c -> "java.lang." + c).toList();
// same entry points and labels as scripts/bpf/bpf-alloc.sh (instance allocations)
static final Map<String, String> KNOWN = Map.ofEntries(
        Map.entry("OptoRuntime::new_instance_C", "C2  OptoRuntime::new_instance_C"),
        Map.entry("OptoRuntime::load_unknown_value_C", "C2  OptoRuntime::load_unknown_value_C"),
        Map.entry("Runtime1::new_instance", "C1  Runtime1::new_instance"),
        Map.entry("InterpreterRuntime::_new", "INT InterpreterRuntime::_new"),
        Map.entry("InterpreterRuntime::read_flat_field", "INT InterpreterRuntime::read_flat_field"),
        Map.entry("InterpreterRuntime::flat_array_load", "INT InterpreterRuntime::flat_array_load"),
        Map.entry("SharedRuntime::store_value_type_fields_to_buf", "ANY SharedRuntime::store_value_type_fields_to_buf"),
        Map.entry("SharedRuntime::allocate_value_types", "ANY SharedRuntime::allocate_value_types"),
        Map.entry("Deoptimization::realloc_objects", "C2  Deoptimization::realloc_objects"),
        Map.entry("Deoptimization::realloc_value_type_result", "C2  Deoptimization::realloc_value_type_result"));
static final List<String[]> GENERIC = List.of(new String[] {"OptoRuntime::", "C2  "}, new String[] {"Runtime1::", "C1  "},
        new String[] {"InterpreterRuntime::", "INT "}, new String[] {"SharedRuntime::", "ANY "},
        new String[] {"Deoptimization::", "C2  "});
static final Pattern JAVA = Pattern.compile("^(.*)_\\[([01ji])\\]$");
static final Map<String, String> TIER = Map.of("0", "INT", "1", "C1", "j", "C2");
static final String C2_NEW = "C2  OptoRuntime::new_instance_C", C1_NEW = "C1  Runtime1::new_instance";

record Frame(String name, String tier) {}
record Alloc(String entry, String cls) {}
record Unit(String entry, String cls, String unit) {}
record SiteKey(String entry, String cls, String unit, String chain, String callers) {}

long requests;
int top;
int ncallers;

void main(String[] argv) throws IOException {
    List<String> args = new ArrayList<>(List.of(argv));
    requests = opt(args, "--requests", 0);
    top = (int) opt(args, "--top", 20);
    ncallers = (int) opt(args, "--callers", 3);
    String src = args.get(0);

    Map<Alloc, Long> alloc = new LinkedHashMap<>(), arrays = new LinkedHashMap<>();
    Map<Unit, Long> unit = new LinkedHashMap<>();
    Map<SiteKey, Long> site = new LinkedHashMap<>();
    for (String line : Files.readAllLines(Path.of(src))) {
        if (line.isEmpty()) {
            continue;
        }
        int sp = line.lastIndexOf(' ');
        String stack = sp < 0 ? "" : line.substring(0, sp);
        long n = Long.parseLong(line.substring(sp + 1));
        List<String> frames = new ArrayList<>(Arrays.asList(stack.split(";", -1)));
        String cls = frames.getLast().replaceFirst("_\\[[ik]\\]$", "");
        frames.removeLast();
        int lastJava = -1;
        for (int i = 0; i < frames.size(); i++) {
            if (javaFrame(frames.get(i)) != null) {
                lastJava = i;
            }
        }
        List<String> nativeFrames = frames.subList(lastJava + 1, frames.size());
        String ep, cu, chain, callers;
        if (lastJava < 0) {
            ep = "VM  other runtime path (no Java frame)";
            cu = "-";
            chain = "";
            callers = "";
        } else {
            ep = entryPoint(nativeFrames);
            int i = lastJava;
            while (i > 0 && javaFrame(frames.get(i)).tier().equals("i") && javaFrame(frames.get(i - 1)) != null) {
                i--;
            }
            Frame unitFrame = javaFrame(frames.get(i));
            String tier = TIER.getOrDefault(unitFrame.tier(), "?");
            cu = tier.equals("INT") ? "Interpreter"
                    : unitFrame.name().replaceAll("(:\\d+)?(@\\d+)?$", "") + " [" + tier + "]";
            List<String> chainNames = new ArrayList<>();
            for (String f : frames.subList(i, lastJava + 1)) {
                chainNames.add(javaFrame(f).name());
            }
            chain = String.join(" > ", chainNames);
            List<String> cs = new ArrayList<>();
            for (String f : frames.subList(Math.max(0, i - ncallers), i)) {
                Frame jf = javaFrame(f);
                if (jf != null) {
                    cs.add(jf.name() + (jf.tier().equals("i") ? "(i)" : ""));
                }
            }
            callers = String.join(" < ", cs.reversed());
        }
        boolean array = cls.endsWith("[]");
        (array ? arrays : alloc).merge(new Alloc(ep, cls), n, Long::sum);
        if (!array) {
            unit.merge(new Unit(ep, cls, cu), n, Long::sum);
            site.merge(new SiteKey(ep, cls, cu, chain, callers), n, Long::sum);
        }
    }

    Map<String, Long> byEp = new LinkedHashMap<>();
    alloc.forEach((k, n) -> byEp.merge(k.entry(), n, Long::sum));
    long total = byEp.values().stream().mapToLong(Long::longValue).sum();
    System.out.println("Instance allocations by HotSpot entry point (async-profiler alloc, cstack=vmx; exact with --alloc 1 -XX:-UseTLAB)");
    for (var e : mostCommon(byEp, -1)) {
        System.out.printf("  %-52s %14d  %s%%%s%n", e.getKey(), e.getValue(), f(pct(e.getValue(), total), 1, 5), perReq(e.getValue()));
    }
    System.out.printf("  %-52s %14d%s%n", "total", total, perReq(total));
    System.out.printf("  (+ %d array allocations, not counted by the bpf profiler)%n", arrays.values().stream().mapToLong(Long::longValue).sum());
    if (requests != 0) {
        System.out.printf("  (%d requests)%n", requests);
    }

    System.out.println("\nBoxed primitive classes: allocations by entry point");
    for (String b : BOXES) {
        long bt = alloc.entrySet().stream().filter(e -> e.getKey().cls().equals(b)).mapToLong(Map.Entry::getValue).sum();
        if (bt == 0) {
            continue;
        }
        System.out.printf("  %-26s %10d  %s%% of all%s%n", b, bt, f(pct(bt, total), 1, 5), perReq(bt));
        for (var e : mostCommon(byEp, -1)) {
            long n = alloc.getOrDefault(new Alloc(e.getKey(), b), 0L);
            if (n != 0) {
                System.out.printf("      %-52s %10d  %s%%%n", e.getKey(), n, f(pct(n, bt), 1, 5));
            }
        }
    }

    units(unit, e -> e.startsWith(C2_NEW),
            "C2 allocation sites of boxed classes (OptoRuntime::new_instance_C) by compilation unit, % of that class's C2 allocations");
    units(unit, e -> e.contains("store_value_type_fields_to_buf"),
            "Callers of SharedRuntime::store_value_type_fields_to_buf for boxed classes (Interpreter or compiled method)");

    System.out.printf("%nBoxed classes: allocation stacks (compilation unit > inlined frames down to the allocating frame :line; "
            + "< up to %d callers of the compilation unit, (i) = inlined)%n", ncallers);
    for (String b : BOXES) {
        List<Map.Entry<SiteKey, Long>> rows = new ArrayList<>(site.entrySet().stream().filter(e -> e.getKey().cls().equals(b)).toList());
        long bt = rows.stream().mapToLong(Map.Entry::getValue).sum();
        if (bt == 0) {
            continue;
        }
        System.out.printf("  %s  (%d)%n", b, bt);
        // Python: sorted((n, e, cu, chain, callers), reverse=True)
        rows.sort(Comparator.<Map.Entry<SiteKey, Long>>comparingLong(Map.Entry::getValue)
                .thenComparing(e -> e.getKey().entry()).thenComparing(e -> e.getKey().unit())
                .thenComparing(e -> e.getKey().chain()).thenComparing(e -> e.getKey().callers()).reversed());
        for (var e : rows.subList(0, Math.min(top, rows.size()))) {
            long n = e.getValue();
            if (pct(n, bt) < 0.5) {
                break;
            }
            SiteKey k = e.getKey();
            System.out.printf("    %9d %s%%  %s   %s%n", n, f(pct(n, bt), 1, 5), k.entry(), k.unit());
            System.out.printf("        at   %s%n", k.chain().isEmpty() ? "-" : k.chain());
            if (!k.callers().isEmpty()) {
                System.out.printf("        from %s%n", k.callers());
            }
        }
    }

    System.out.println("\nConsistency: tier of the compilation unit vs the allocating entry point (a C2 runtime entry below a"
            + " frame labelled C1, or vice versa, means async-profiler mislabelled the frame or lost one)");
    Map<Alloc, Long> mism = new LinkedHashMap<>();
    unit.forEach((k, n) -> {
        String t = k.unit().endsWith("]") ? k.unit().substring(k.unit().lastIndexOf('[') + 1).replaceAll("\\]+$", "") : k.unit();
        if (k.entry().startsWith(C2_NEW) && !t.equals("C2")) {
            mism.merge(new Alloc(k.entry(), t), n, Long::sum);
        }
        if (k.entry().startsWith(C1_NEW) && !t.equals("C1")) {
            mism.merge(new Alloc(k.entry(), t), n, Long::sum);
        }
    });
    if (mism.isEmpty()) {
        System.out.println("  (consistent)");
    }
    for (var e : mostCommon(mism, -1)) {
        System.out.printf("  %-50s below a %-12s frame %10d  (%s%% of all)%n", e.getKey().entry(), e.getKey().cls(),
                e.getValue(), f(pct(e.getValue(), total), 3, 0));
    }

    System.out.println("\nTop (entry point, class)");
    for (var e : mostCommon(alloc, top)) {
        System.out.printf("  %-50s %-60s %10d%s%n", e.getKey().entry(), e.getKey().cls(), e.getValue(), perReq(e.getValue()));
    }

    System.out.println("\nTop C2 allocation sites, all classes (OptoRuntime::new_instance_C)");
    Map<String, Long> ctot = new LinkedHashMap<>();
    alloc.forEach((k, n) -> {
        if (k.entry().startsWith(C2_NEW)) {
            ctot.merge(k.cls(), n, Long::sum);
        }
    });
    List<Map.Entry<Unit, Long>> rows = new ArrayList<>(unit.entrySet().stream().filter(e -> e.getKey().entry().startsWith(C2_NEW)).toList());
    sortUnits(rows);
    for (var e : rows.subList(0, Math.min(top, rows.size()))) {
        System.out.printf("  %-40s %10d  %s%%  in  %s%n", e.getKey().cls(), e.getValue(),
                f(pct(e.getValue(), ctot.get(e.getKey().cls())), 1, 5), e.getKey().unit());
    }
}

long opt(List<String> args, String name, long def) {
    int i = args.indexOf(name);
    if (i < 0) {
        return def;
    }
    long v = Long.parseLong(args.get(i + 1));
    args.subList(i, i + 2).clear();
    return v;
}

Frame javaFrame(String f) {
    var m = JAVA.matcher(f);
    return m.matches() ? new Frame(m.group(1), m.group(2)) : null;
}

String entryPoint(List<String> nativeFrames) {
    for (String f : nativeFrames.reversed()) {   // nearest to the allocation, as the bpf probe does
        String n = f.split("\\(", -1)[0].strip();
        if (KNOWN.containsKey(n)) {
            return KNOWN.get(n);
        }
    }
    for (String f : nativeFrames) {              // outermost runtime entry
        for (String[] g : GENERIC) {
            if (f.startsWith(g[0])) {
                return g[1] + f;
            }
        }
    }
    return "VM  other runtime path";
}

// Python: sorted((n, class, unit), reverse=True)
void sortUnits(List<Map.Entry<Unit, Long>> rows) {
    rows.sort(Comparator.<Map.Entry<Unit, Long>>comparingLong(Map.Entry::getValue)
            .thenComparing(e -> e.getKey().cls()).thenComparing(e -> e.getKey().unit()).reversed());
}

void units(Map<Unit, Long> unit, java.util.function.Predicate<String> entry, String title) {
    System.out.println("\n" + title);
    List<Map.Entry<Unit, Long>> rows = new ArrayList<>(unit.entrySet().stream()
            .filter(e -> BOXES.contains(e.getKey().cls()) && entry.test(e.getKey().entry())).toList());
    Map<String, Long> tot = new HashMap<>();
    rows.forEach(e -> tot.merge(e.getKey().cls(), e.getValue(), Long::sum));
    sortUnits(rows);
    for (var e : rows.subList(0, Math.min(top * 2, rows.size()))) {
        System.out.printf("  %-20s %9d  %s%%  in  %s%n", e.getKey().cls(), e.getValue(),
                f(pct(e.getValue(), tot.get(e.getKey().cls())), 1, 5), e.getKey().unit());
    }
}

double pct(long n, long d) {
    return d != 0 ? 100.0 * n / d : 0.0;
}

String perReq(long n) {
    return requests != 0 ? "  " + f((double) n / requests, 3, 8) + "/req" : "";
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
