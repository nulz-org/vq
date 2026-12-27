// ExportMpc555Xrefs.java - export function accesses to MPC555 SRAM and
// USIU/IMB3/CALRAM peripheral space in the same CSV schema as ExportXrefs.java.
//
// Usage: -postScript ExportMpc555Xrefs.java <outdir>
//@category VQ
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.PrintWriter;

public class ExportMpc555Xrefs extends GhidraScript {
    private boolean isRamOrIo(long v) {
        return (v >= 0x002FC000L && v < 0x00308000L)
                || (v >= 0x00380000L && v < 0x00381000L)
                || (v >= 0x003F9800L && v < 0x00400000L);
    }

    @Override
    public void run() throws Exception {
        String outdir = getScriptArgs().length > 0 ? getScriptArgs()[0] : "/tmp";
        new File(outdir).mkdirs();
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        PrintWriter xw = new PrintWriter(new File(outdir, "xrefs.csv"));
        xw.println("func_addr,periph_addr,kind");
        int nx = 0;
        for (Function f : fm.getFunctions(true)) {
            String faddr = f.getEntryPoint().toString();
            for (Instruction instr : listing.getInstructions(f.getBody(), true)) {
                for (Reference ref : instr.getReferencesFrom()) {
                    Address to = ref.getToAddress();
                    if (to == null || !to.isMemoryAddress()) {
                        continue;
                    }
                    long toOff = to.getOffset() & 0xFFFFFFFFL;
                    if (!isRamOrIo(toOff)) {
                        continue;
                    }
                    RefType rt = ref.getReferenceType();
                    String kind = rt.isWrite() ? "W" : (rt.isRead() ? "R" : "D");
                    xw.println(faddr + "," + String.format("%08x", toOff) + "," + kind);
                    nx++;
                }
            }
        }
        xw.close();
        println("VQ_MPC555_XREFS periph_refs=" + nx + " dir=" + outdir);
    }
}
