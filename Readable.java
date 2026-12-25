// Prints the readable C of the functions that matter: main, what it calls, and whatever compares things. Run by ghidra.py.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.util.*;

public class Readable extends GhidraScript {
    static final Set<String> COMPARE = Set.of("strcmp", "strncmp", "memcmp", "strcasecmp", "bcmp", "strstr", "lstrcmpA", "strcoll");
    boolean own(Function f) { return f != null && !f.isExternal() && !f.isThunk() && !f.getName().matches("_start|_init|_fini|frame_dummy|register_tm_clones|deregister_tm_clones|__.*|entry|_dl_.*|_DT_.*|_FINI_.*|_INIT_.*") && f.getBody().getNumAddresses() > 12; }

    public void run() throws Exception {
        FunctionManager all = currentProgram.getFunctionManager(); LinkedHashSet<Function> todo = new LinkedHashSet<>(); DecompInterface d = new DecompInterface(); d.openProgram(currentProgram);
        for (Function f : all.getFunctions(true)) if (f.getName().equals("main") || f.getName().equals("_main") || f.getName().equals("WinMain")) todo.add(f);
        if (todo.isEmpty()) for (Function f : all.getFunctions(true)) if (f.getName().equals("entry") || f.getName().equals("_start")) {      // no names: main is the first thing the start code hands over
            DecompileResults r = d.decompileFunction(f, 20, monitor); if (r.getDecompiledFunction() == null) continue;
            var m = java.util.regex.Pattern.compile("__libc_start_main\\w*\\)?\\((?:\\(\\w[^()]*\\))?&?(\\w+)").matcher(r.getDecompiledFunction().getC());
            if (!m.find()) continue;
            Function g = null; for (Function h : all.getFunctions(true)) if (h.getName().equals(m.group(1))) g = h;
            if (g == null) { var h = java.util.regex.Pattern.compile("([0-9a-fA-F]{4,16})$").matcher(m.group(1)); if (h.find()) { var at = toAddr(h.group(1)); g = getFunctionAt(at); if (g == null) { disassemble(at); g = createFunction(at, "main"); analyzeChanges(currentProgram); } } }
            if (g != null) todo.add(g);
        }
        Set<Function> compares = new LinkedHashSet<>();
        for (Function f : all.getFunctions(true)) if (own(f)) for (Function g : f.getCalledFunctions(monitor)) if (COMPARE.contains(g.getName())) compares.add(f);
        List<Function> line = new ArrayList<>(todo); Set<Function> seen = new LinkedHashSet<>(todo);
        for (int i = 0; i < line.size() && seen.size() < 14; i++) for (Function g : line.get(i).getCalledFunctions(monitor)) if (own(g) && seen.add(g)) line.add(g);
        for (Function f : compares) if (seen.size() < 18 && seen.add(f)) line.add(f);
        if (line.isEmpty()) { List<Function> big = new ArrayList<>(); for (Function f : all.getFunctions(true)) if (own(f)) big.add(f); big.sort((a, b) -> Long.compare(b.getBody().getNumAddresses(), a.getBody().getNumAddresses())); line.addAll(big.subList(0, Math.min(8, big.size()))); }
        int sent = 0;
        for (Function f : line) { if (sent > 60000) break; DecompileResults r = d.decompileFunction(f, 20, monitor); if (r.getDecompiledFunction() == null) continue;
            String c = r.getDecompiledFunction().getC().strip(); sent += c.length(); println("@@" + Base64.getEncoder().encodeToString((f.getName() + "\n" + (compares.contains(f) ? "compares" : "") + "\n" + c).getBytes("UTF-8")) + "@@"); }
    }
}
