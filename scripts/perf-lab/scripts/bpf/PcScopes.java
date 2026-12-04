/*
 * Resolves compiled-code pcs of a live HotSpot JVM to their debug-info scopes (inlined frames with bci and
 * source line), using the Serviceability Agent. bpf-alloc.sh uses it to add the inlined frames, bcis and
 * source lines to the C2 allocation sites (return pcs into nmethods) recorded by the bpf probes.
 *
 *   java --add-modules jdk.hotspot.agent --add-exports jdk.hotspot.agent/sun.jvm.hotspot=ALL-UNNAMED ... \
 *        --add-opens jdk.hotspot.agent/sun.jvm.hotspot.code=ALL-UNNAMED \
 *        PcScopes.java <pid> <file with one hex pc per line>      (see bpf-alloc.sh for the full command)
 *
 * Output, one line per pc:  <pc> <tier><level> <nmethod address> <scope> [< <scope>...]   innermost first,
 * each "Class.method@bci:line". The nmethod address matches address='...' of <nmethod> in a LogCompilation log
 * (-XX:+LogCompilation), which gives the compile id and with it the inlining decisions. "~" before the first scope: no exact PcDesc at that pc, nearest one used.
 * The target JVM is stopped (ptrace) while attached, typically for a few seconds.
 */
import sun.jvm.hotspot.HotSpotAgent;
import sun.jvm.hotspot.code.CodeBlob;
import sun.jvm.hotspot.code.NMethod;
import sun.jvm.hotspot.code.PCDesc;
import sun.jvm.hotspot.code.ScopeDesc;
import sun.jvm.hotspot.debugger.Address;
import sun.jvm.hotspot.oops.Method;
import sun.jvm.hotspot.runtime.VM;

import java.nio.file.Files;
import java.nio.file.Path;

public class PcScopes {
    public static void main(String[] args) throws Exception {
        int pid = Integer.parseInt(args[0]);
        var pcs = Files.readAllLines(Path.of(args[1]));
        HotSpotAgent agent = new HotSpotAgent();
        agent.attach(pid);
        try {
            var level = NMethod.class.getDeclaredMethod("getCompLevel");
            level.setAccessible(true);
            var cache = VM.getVM().getCodeCache();
            var dbg = VM.getVM().getDebugger();
            for (String s : pcs) {
                s = s.trim();
                if (s.isEmpty()) continue;
                StringBuilder out = new StringBuilder(s);
                try {
                    Address pc = dbg.parseAddress(s);
                    CodeBlob cb = cache.findBlobUnsafe(pc);
                    if (cb == null) {
                        out.append(" - - (not in the code cache)");
                    } else if (!cb.isNMethod()) {
                        out.append(" - - ").append(cb.getName());
                    } else {
                        NMethod nm = (NMethod) cb;
                        int lvl = (Integer) level.invoke(nm);
                        out.append(lvl == 4 ? " C2" : lvl >= 1 ? " C1" : " ?").append(lvl);
                        out.append(" ").append(nm.getAddress()).append(" ");
                        PCDesc pd = nm.getPCDescAt(pc);
                        if (pd == null) {
                            pd = nm.getPCDescNearDbg(pc);
                            out.append("~");
                        }
                        ScopeDesc sd = pd == null ? null
                                : new ScopeDesc(nm, pd.getScopeDecodeOffset(), pd.getObjDecodeOffset(), pd.getReexecute());
                        for (boolean first = true; sd != null; sd = sd.sender(), first = false) {
                            Method m = sd.getMethod();
                            if (!first) out.append(" < ");
                            out.append(m.getMethodHolder().getName().asString().replace('/', '.'))
                               .append('.').append(m.getName().asString())
                               .append('@').append(sd.getBCI());
                            int line = sd.getBCI() >= 0 ? m.getLineNumberFromBCI(sd.getBCI()) : -1;
                            if (line >= 0) out.append(':').append(line);
                        }
                    }
                } catch (Throwable t) {
                    out.append(" - - (error: ").append(t).append(")");
                }
                System.out.println(out);
            }
        } finally {
            agent.detach();
        }
    }
}
