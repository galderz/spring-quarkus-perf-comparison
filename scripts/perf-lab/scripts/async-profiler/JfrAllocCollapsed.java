/*
 * Allocation stacks from an async-profiler JFR recording, as collapsed stacks with the exact frame type
 * of every frame. Usage (with async-profiler's converter on the class path):
 *
 *   java -cp <async-profiler>/jar/jfr-converter.jar JfrAllocCollapsed.java <in.jfr> <out.collapsed>
 *
 * Why not `jfrconv --alloc -o collapsed`: jfrconv builds a flame graph tree first, and merges the
 * interpreted, C1, C2 and inlined variants of a frame at the same tree position into one node whose
 * type is a majority vote (one.convert.Frame.getType). Stacks that differ only in the tier of a frame
 * are then printed with the same label, e.g. C1 frames above Runtime1::new_instance shown as _[j].
 * Here every (stack trace, class) is printed as recorded.
 *
 * Output line: root;...;frame;...;leaf;<allocated class>_[i] <count>
 *   Java frame: pkg.Class.method:<line>@<bci>_[t], t = 0 interpreted, 1 C1, j C2 (JIT), i inlined
 *   other frames (C++, stubs): as named by async-profiler
 */
import one.jfr.ClassRef;
import one.jfr.JfrReader;
import one.jfr.MethodRef;
import one.jfr.StackTrace;
import one.jfr.event.AllocationSample;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

public class JfrAllocCollapsed {
    static final String[] SUFFIX = {"_[0]", "_[j]", "_[i]", "", "", "_[k]", "_[1]"};

    public static void main(String[] args) throws Exception {
        Map<Long, long[]> counts = new HashMap<>();   // (stackTraceId << 32 | classId) -> {count, bytes}
        long events = 0;
        try (JfrReader jfr = new JfrReader(args[0])) {
            Map<Long, String> methodNames = new HashMap<>();
            Map<Long, String> classNames = new HashMap<>();
            for (AllocationSample e; (e = jfr.readEvent(AllocationSample.class)) != null; ) {
                long key = ((long) e.stackTraceId << 32) | (e.classId & 0xffffffffL);
                long[] c = counts.computeIfAbsent(key, k -> new long[2]);
                c[0]++;
                c[1] += e.allocationSize;
                events++;
            }
            // stack traces and classes are per chunk in general, but async-profiler writes one chunk
            // per recording unless it is restarted; resolve after reading
            try (BufferedWriter w = new BufferedWriter(new FileWriter(args[1]), 1 << 20)) {
                StringBuilder sb = new StringBuilder();
                for (Map.Entry<Long, long[]> en : counts.entrySet()) {
                    int stackId = (int) (en.getKey() >>> 32);
                    long classId = en.getKey() & 0xffffffffL;
                    StackTrace st = jfr.stackTraces.get(stackId);
                    sb.setLength(0);
                    if (st != null) {
                        for (int i = st.methods.length; --i >= 0; ) {
                            byte t = st.types[i];
                            sb.append(methodName(jfr, methodNames, st.methods[i], t));
                            if (t == 0 || t == 1 || t == 2 || t == 6) {
                                int line = st.locations[i] >>> 16, bci = st.locations[i] & 0xffff;
                                if (line != 0) sb.append(':').append(line);
                                sb.append('@').append(bci);
                            }
                            sb.append(t >= 0 && t < SUFFIX.length ? SUFFIX[t] : "").append(';');
                        }
                    }
                    sb.append(className(jfr, classNames, classId)).append("_[i] ").append(en.getValue()[0]).append('\n');
                    w.write(sb.toString());
                }
            }
        }
        System.err.println("JfrAllocCollapsed: " + events + " allocation events, " + counts.size() + " (stack, class) pairs");
    }

    static String methodName(JfrReader jfr, Map<Long, String> cache, long id, byte type) {
        return cache.computeIfAbsent(id, k -> {
            MethodRef m = jfr.methods.get(id);
            if (m == null) return "unknown";
            ClassRef cls = jfr.classes.get(m.cls);
            byte[] cn = cls == null ? null : jfr.symbols.get(cls.name);
            String mn = new String(jfr.symbols.get(m.name), StandardCharsets.UTF_8);
            if (cn == null || cn.length == 0 || type == 3 || type == 4 || type == 5) return mn;  // native: library name as class
            return new String(cn, StandardCharsets.UTF_8).replace('/', '.') + "." + mn;
        });
    }

    static String className(JfrReader jfr, Map<Long, String> cache, long id) {
        return cache.computeIfAbsent(id, k -> {
            ClassRef cls = jfr.classes.get(id);
            if (cls == null) return "unknown";
            String n = new String(jfr.symbols.get(cls.name), StandardCharsets.UTF_8);
            int dims = 0;
            while (dims < n.length() && n.charAt(dims) == '[') dims++;
            if (dims > 0) {
                String e = n.substring(dims);
                switch (e) {
                    case "B": e = "byte"; break; case "C": e = "char"; break; case "S": e = "short"; break;
                    case "I": e = "int"; break; case "J": e = "long"; break; case "F": e = "float"; break;
                    case "D": e = "double"; break; case "Z": e = "boolean"; break;
                    default: e = e.startsWith("L") && e.endsWith(";") ? e.substring(1, e.length() - 1) : e;
                }
                n = e + "[]".repeat(dims);
            }
            return n.replace('/', '.');
        });
    }
}
