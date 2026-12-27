// PrepareMpc555.java - prepare a Bosch MPC555 (PowerPC 32-bit BE) TCM image
// in Ghidra for complete L0 extraction and full decompilation.
//
// Sets up MPC555 memory blocks (USIU/IMB3 I/O, CALRAM control, 26 KiB SRAM),
// marks 0x060000..0x06FFFF as non-executable calibration data, applies exact
// PowerPC EABI SDA/SDA2 register context (r13, r2) separately for Bootloader
// (0x000000..0x00FFFF) and Application (0x010000..0x05FFFF), seeds known
// entry/vector/dispatch points, runs full analysis, and iteratively recovers
// all remaining functions via pointer tables and PowerPC function prologues.
//
// Usage: -postScript PrepareMpc555.java
//@category VQ
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

public class PrepareMpc555 extends GhidraScript {
    static final long ROM_END = 0x070000L;
    static final long BOOT_END = 0x010000L;
    static final long CAL_START = 0x060000L;

    // Verified from reset/startup code in JK04C (0x0001b4, 0x0001bc, 0x0107f8, 0x010800).
    static final long BOOT_R13 = 0x004016F0L;
    static final long BOOT_R2 = 0x00016000L;
    static final long APP_R13 = 0x004017F0L;
    static final long APP_R2 = 0x000187DCL;

    private Address addr(long offset) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
    }

    private void ensureBlock(String name, long start, long size, boolean exec, boolean write, boolean vol)
            throws Exception {
        Memory mem = currentProgram.getMemory();
        Address startAddr = addr(start);
        if (mem.getBlock(startAddr) != null) {
            return;
        }
        MemoryBlock block = mem.createUninitializedBlock(name, startAddr, size, false);
        block.setRead(true);
        block.setWrite(write);
        block.setExecute(exec);
        block.setVolatile(vol);
        println("MPC555_PREP added block " + name + " " + String.format("0x%08x..0x%08x", start, start + size));
    }

    private void configureRomPermissions() throws Exception {
        Memory mem = currentProgram.getMemory();
        MemoryBlock rom = mem.getBlock(addr(0x0L));
        if (rom == null) {
            throw new IllegalStateException("ROM block at 0x0 missing");
        }
        // Split off 0x060000..0x06FFFF as non-executable calibration data.
        if (rom.getEnd().getOffset() >= CAL_START && mem.getBlock(addr(CAL_START)) == rom) {
            mem.split(rom, addr(CAL_START));
        }
        MemoryBlock codeBlock = mem.getBlock(addr(0x0L));
        codeBlock.setName("FLASH_CODE");
        codeBlock.setRead(true);
        codeBlock.setWrite(false);
        codeBlock.setExecute(true);

        MemoryBlock calBlock = mem.getBlock(addr(CAL_START));
        if (calBlock != null) {
            calBlock.setName("FLASH_CAL");
            calBlock.setRead(true);
            calBlock.setWrite(false);
            calBlock.setExecute(false);
        }
    }

    private void setRegisterContextRange(Register reg, long start, long endInclusive, long value)
            throws Exception {
        ProgramContext ctx = currentProgram.getProgramContext();
        ctx.setValue(reg, addr(start), addr(endInclusive), BigInteger.valueOf(value));
    }

    private boolean isLikelyPpcPrologue(Memory mem, long off) throws Exception {
        if ((off & 3L) != 0 || off < 0x00012CL || off >= CAL_START) {
            return false;
        }
        int w = mem.getInt(addr(off));
        if (w == 0 || w == -1) {
            return false;
        }
        // stwu r1, -N(r1)  (0x9421FFxx or 0x9421FExx or 0x9421FDxx)
        if ((w & 0xFFFF8000) == 0x94218000) {
            return true;
        }
        // mflr r0 (0x7c0802a6)
        if (w == 0x7C0802A6) {
            return true;
        }
        return false;
    }

    private boolean isValidCodePointerTarget(Memory mem, long target) throws Exception {
        if ((target & 3L) != 0 || target < 0x00012CL || target >= CAL_START) {
            return false;
        }
        // Exclude known data/header blocks
        if (target >= 0x00F000L && target < 0x010090L) {
            return false;
        }
        if (target >= 0x0107C8L && target < 0x0107ECL) {
            return false;
        }
        if (target >= 0x010820L && target < 0x012000L) {
            return false;
        }
        if (target >= 0x04F000L && target < 0x059000L) {
            return false;
        }
        if (target >= 0x05F000L) {
            return false;
        }
        int w = mem.getInt(addr(target));
        if (w == 0 || w == -1) {
            return false;
        }
        int op = (w >>> 26) & 0x3F;
        // Common valid PPC entry primary opcodes (stwu, addi/addis, lwz/lhz/lbz, stw/sth/stb,
        // cmpwi/cmplwi, b/bl, bc, rlwinm, ori/andi, ext/mflr/mr=31, li/lis)
        return op == 10 || op == 11 || op == 14 || op == 15 || op == 16 || op == 18
                || op == 20 || op == 21 || op == 24 || op == 25 || op == 28 || op == 31
                || (op >= 32 && op <= 47);
    }

    private void seedEntry(long off, boolean createFunc) {
        Address a = addr(off);
        Listing listing = currentProgram.getListing();
        if (listing.getInstructionAt(a) == null) {
            DisassembleCommand cmd = new DisassembleCommand(a, null, true);
            cmd.applyTo(currentProgram, monitor);
        }
        if (createFunc && listing.getInstructionAt(a) != null
                && currentProgram.getFunctionManager().getFunctionAt(a) == null) {
            CreateFunctionCmd fcmd = new CreateFunctionCmd(a);
            fcmd.applyTo(currentProgram, monitor);
        }
    }

    private int recoverFromPointerTables(Memory mem) throws Exception {
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        int created = 0;
        // Scan all 4-byte aligned words across ROM (0x000000..0x060000) for pointers into code
        for (long off = 0x000100L; off < CAL_START; off += 4L) {
            if (listing.getInstructionAt(addr(off)) != null) {
                continue;
            }
            long val = mem.getInt(addr(off)) & 0xFFFFFFFFL;
            if (!isValidCodePointerTarget(mem, val)) {
                continue;
            }
            // Require either a strong prologue OR being in a table of >=2 consecutive valid code pointers
            boolean strong = isLikelyPpcPrologue(mem, val);
            if (!strong) {
                int neighbors = 0;
                for (long d : new long[] { -16, -12, -8, -4, 4, 8, 12, 16 }) {
                    long noff = off + d;
                    if (noff >= 0x100L && noff < CAL_START && listing.getInstructionAt(addr(noff)) == null) {
                        long nval = mem.getInt(addr(noff)) & 0xFFFFFFFFL;
                        if (isValidCodePointerTarget(mem, nval) && isLikelyPpcPrologue(mem, nval)) {
                            neighbors++;
                        }
                    }
                }
                if (neighbors == 0) {
                    continue;
                }
            }
            Address target = addr(val);
            if (listing.getInstructionAt(target) == null) {
                DisassembleCommand cmd = new DisassembleCommand(target, null, true);
                cmd.applyTo(currentProgram, monitor);
            }
            if (listing.getInstructionAt(target) != null && fm.getFunctionContaining(target) == null) {
                CreateFunctionCmd fcmd = new CreateFunctionCmd(target);
                if (fcmd.applyTo(currentProgram, monitor)) {
                    created++;
                }
            }
        }
        return created;
    }

    private int recoverProloguesAndPostBlr(Memory mem) throws Exception {
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        int created = 0;
        // Pass A: every unowned stwu r1,-N(r1) in code regions
        for (long off = 0x00012CL; off < CAL_START; off += 4L) {
            if (!isValidCodePointerTarget(mem, off)) {
                continue;
            }
            int w = mem.getInt(addr(off));
            if ((w & 0xFFFF8000) == 0x94218000) {
                Address a = addr(off);
                if (fm.getFunctionContaining(a) == null) {
                    seedEntry(off, true);
                    if (fm.getFunctionAt(a) != null) {
                        created++;
                    }
                }
            }
        }
        // Pass B: unowned code immediately following blr (0x4e800020)
        for (long off = 0x00012CL; off < CAL_START - 4L; off += 4L) {
            Address a = addr(off);
            Instruction ins = listing.getInstructionAt(a);
            if (ins == null) {
                continue;
            }
            if (!ins.getMnemonicString().equals("blr")) {
                continue;
            }
            long nextOff = off + 4L;
            if (!isValidCodePointerTarget(mem, nextOff)) {
                continue;
            }
            Address nextAddr = addr(nextOff);
            if (fm.getFunctionContaining(nextAddr) == null) {
                seedEntry(nextOff, true);
                if (fm.getFunctionAt(nextAddr) != null) {
                    created++;
                }
            }
        }
        // Pass C: small leaf functions (ending in blr) in gaps between existing functions
        for (long off = 0x00012CL; off < CAL_START; off += 4L) {
            if (!isValidCodePointerTarget(mem, off)) {
                continue;
            }
            Address a = addr(off);
            if (fm.getFunctionContaining(a) != null) {
                continue;
            }
            // Check if a blr appears within 32 instructions without hitting an existing function or invalid word
            boolean hasBlr = false;
            for (long k = 0; k < 128L && off + k < CAL_START; k += 4L) {
                Address cur = addr(off + k);
                if (fm.getFunctionContaining(cur) != null) {
                    break;
                }
                int w = mem.getInt(cur);
                if (w == 0 || w == -1) {
                    break;
                }
                if (w == 0x4E800020) {
                    hasBlr = true;
                    break;
                }
            }
            if (hasBlr) {
                seedEntry(off, true);
                if (fm.getFunctionAt(a) != null) {
                    created++;
                }
            }
        }
        return created;
    }

    private int removeNonRomFunctions() {
        FunctionManager fm = currentProgram.getFunctionManager();
        List<Address> toRemove = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            long off = f.getEntryPoint().getOffset() & 0xFFFFFFFFL;
            if (off >= CAL_START || f.getBody().isEmpty()) {
                toRemove.add(f.getEntryPoint());
            }
        }
        for (Address a : toRemove) {
            fm.removeFunction(a);
        }
        return toRemove.size();
    }

    @Override
    public void run() throws Exception {
        configureRomPermissions();
        // MPC555 internal memory-mapped peripherals: USIU (0x2FC000) .. UIMB/TouCAN (0x307FFF)
        ensureBlock("USIU_IMB3_IO", 0x002FC000L, 0x0000C000L, false, true, true);
        // MPC555 CALRAM control registers
        ensureBlock("CALRAM_CTRL", 0x00380000L, 0x00001000L, false, true, true);
        // MPC555 26 KiB internal SRAM / CALRAM (0x3F9800..0x3FFFFF) - executable for RAM flash driver
        ensureBlock("SRAM", 0x003F9800L, 0x00006800L, true, true, false);

        Register r13 = currentProgram.getRegister("r13");
        Register r2 = currentProgram.getRegister("r2");
        if (r13 == null || r2 == null) {
            throw new IllegalStateException("PowerPC r13/r2 registers not found");
        }
        setRegisterContextRange(r13, 0x000000L, 0x00FFFFL, BOOT_R13);
        setRegisterContextRange(r2, 0x000000L, 0x00FFFFL, BOOT_R2);
        setRegisterContextRange(r13, 0x010000L, 0x05FFFFL, APP_R13);
        setRegisterContextRange(r2, 0x010000L, 0x05FFFFL, APP_R2);
        println("MPC555_PREP set r13/r2 context for boot and app regions");

        // Seed reset/exception vectors & jump tables
        for (long off = 0x0L; off <= 0x100L; off += 8L) {
            seedEntry(off, false);
        }
        for (long off : new long[] {
            0x000118L, 0x00011CL, 0x000120L, 0x000124L, 0x000128L, 0x00012CL,
            0x010090L, 0x010094L, 0x010098L, 0x01009CL, 0x0100E8L, 0x0107ECL
        }) {
            seedEntry(off, true);
        }

        // First full auto-analysis
        analyzeAll(currentProgram);

        // Iterative recovery until fixed point
        Memory mem = currentProgram.getMemory();
        for (int round = 1; round <= 6; round++) {
            int ptrCreated = recoverFromPointerTables(mem);
            int proCreated = recoverProloguesAndPostBlr(mem);
            println("MPC555_PREP round=" + round + " ptr_funcs=" + ptrCreated + " pro_funcs=" + proCreated);
            if (ptrCreated == 0 && proCreated == 0) {
                break;
            }
            analyzeAll(currentProgram);
        }

        // Convert any remaining disassembled instruction blocks outside functions into functions
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        int orphanFuncs = 0;
        for (long off = 0x00012CL; off < CAL_START; off += 4L) {
            Address a = addr(off);
            if (listing.getInstructionAt(a) != null && fm.getFunctionContaining(a) == null) {
                CreateFunctionCmd fcmd = new CreateFunctionCmd(a);
                if (fcmd.applyTo(currentProgram, monitor)) {
                    orphanFuncs++;
                }
            }
        }
        if (orphanFuncs > 0) {
            analyzeAll(currentProgram);
        }

        int removedNonRom = removeNonRomFunctions();

        int totalFuncs = fm.getFunctionCount();
        long totalInsns = 0;
        long totalBytes = 0;
        for (Function f : fm.getFunctions(true)) {
            totalBytes += f.getBody().getNumAddresses();
        }
        for (Instruction ins : listing.getInstructions(true)) {
            totalInsns++;
        }
        println("MPC555_PREP DONE funcs=" + totalFuncs + " orphan_funcs=" + orphanFuncs
                + " removed_non_rom=" + removedNonRom
                + " func_bytes=" + totalBytes + " total_insns=" + totalInsns);
    }
}
