// DecompileAllMpc555.java - export Ghidra C decompilation, PPC disassembly,
// and resolved references for 100% of functions in an MPC555 program into a
// local analysis directory for offline/multi-agent reverse engineering.
//
// Usage: -postScript DecompileAllMpc555.java <out_dir>
//@category VQ
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

public class DecompileAllMpc555 extends GhidraScript {
    private static String jsonStr(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String jsonArr(Set<String> items) {
        StringBuilder sb = new StringBuilder();
        sb.append('[');
        boolean first = true;
        for (String item : items) {
            if (!first) sb.append(',');
            first = false;
            sb.append(jsonStr(item));
        }
        sb.append(']');
        return sb.toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            println("VQ_DECOMP need: <out_dir>");
            return;
        }
        File outDir = new File(args[0]);
        File decompDir = new File(outDir, "decomp");
        decompDir.mkdirs();

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        ifc.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        List<Function> funcs = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            if (!f.isExternal() && !f.getBody().isEmpty()) {
                funcs.add(f);
            }
        }
        funcs.sort(Comparator.comparing(Function::getEntryPoint));

        PrintWriter idx = new PrintWriter(new FileWriter(new File(outDir, "functions_index.jsonl")));
        int ok = 0, fail = 0;
        for (Function f : funcs) {
            if (monitor.isCancelled()) {
                break;
            }
            String addrHex = f.getEntryPoint().toString();
            long size = f.getBody().getNumAddresses();

            Set<String> callers = new TreeSet<>();
            for (Function c : f.getCallingFunctions(monitor)) {
                callers.add(c.getEntryPoint().toString());
            }
            Set<String> callees = new TreeSet<>();
            for (Function c : f.getCalledFunctions(monitor)) {
                callees.add(c.getEntryPoint().toString());
            }
            Set<String> ramRefs = new TreeSet<>();
            Set<String> ioRefs = new TreeSet<>();
            Set<String> calRefs = new TreeSet<>();
            Set<String> romDataRefs = new TreeSet<>();

            StringBuilder disasm = new StringBuilder();
            int insCount = 0;
            for (Instruction ins : listing.getInstructions(f.getBody(), true)) {
                insCount++;
                disasm.append(ins.getAddress().toString()).append("  ").append(ins.toString());
                StringBuilder refComment = new StringBuilder();
                for (Reference ref : ins.getReferencesFrom()) {
                    Address to = ref.getToAddress();
                    if (to == null || !to.isMemoryAddress()) continue;
                    long off = to.getOffset() & 0xFFFFFFFFL;
                    String h = String.format("%08x", off);
                    String rt = ref.getReferenceType().getName();
                    if (off >= 0x003F9800L && off < 0x00400000L) {
                        ramRefs.add(h);
                        refComment.append(" ; RAM:").append(h).append("(").append(rt).append(")");
                    } else if ((off >= 0x002FC000L && off < 0x00308000L)
                            || (off >= 0x00380000L && off < 0x00381000L)) {
                        ioRefs.add(h);
                        refComment.append(" ; IO:").append(h).append("(").append(rt).append(")");
                    } else if (off >= 0x00060000L && off < 0x00070000L) {
                        calRefs.add(h);
                        refComment.append(" ; CAL:").append(h).append("(").append(rt).append(")");
                    } else if (off < 0x00060000L && !ref.getReferenceType().isFlow()) {
                        romDataRefs.add(h);
                        refComment.append(" ; ROM:").append(h).append("(").append(rt).append(")");
                    }
                }
                disasm.append(refComment).append('\n');
            }

            String cCode = "";
            DecompileResults res = ifc.decompileFunction(f, 30, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                cCode = res.getDecompiledFunction().getC();
                ok++;
            } else {
                cCode = "// DECOMPILE_FAILED: " + (res != null ? res.getErrorMessage() : "null");
                fail++;
            }

            File fOut = new File(decompDir, addrHex + ".c");
            try (PrintWriter fw = new PrintWriter(new FileWriter(fOut))) {
                fw.println("// Function " + addrHex + " size=" + size + " insns=" + insCount);
                fw.println("// Callers: " + String.join(", ", callers));
                fw.println("// Callees: " + String.join(", ", callees));
                fw.println("// CAL refs: " + String.join(", ", calRefs));
                fw.println("// ROM data refs: " + String.join(", ", romDataRefs));
                fw.println("// RAM refs: " + String.join(", ", ramRefs));
                fw.println("// IO refs: " + String.join(", ", ioRefs));
                fw.println(cCode);
                fw.println("/* --- PPC DISASSEMBLY ---");
                fw.print(disasm.toString());
                fw.println("*/");
            }

            idx.printf(
                    "{\"addr\":%s,\"size\":%d,\"insns\":%d,\"callers\":%s,\"callees\":%s,\"cal_refs\":%s,\"rom_refs\":%s,\"ram_refs\":%s,\"io_refs\":%s}%n",
                    jsonStr(addrHex),
                    size,
                    insCount,
                    jsonArr(callers),
                    jsonArr(callees),
                    jsonArr(calRefs),
                    jsonArr(romDataRefs),
                    jsonArr(ramRefs),
                    jsonArr(ioRefs));
        }
        idx.close();
        ifc.dispose();
        println("VQ_DECOMP DONE total=" + funcs.size() + " ok=" + ok + " fail=" + fail);
    }
}
