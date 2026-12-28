// PrepareMpc555.java - prepare a Bosch MPC555 (PowerPC 32-bit BE) TCM image
// in Ghidra for complete L0 extraction and full decompilation.
//
// Reads per-layout memory boundaries, EABI SDA/SDA2 bases (r13, r2), excluded
// data ranges, and entry points from [mpc555.<layout>] in tools/kb/config.toml.
// Sets up MPC555 memory blocks (USIU/IMB3 I/O, CALRAM control, 26 KiB SRAM),
// splits FLASH_CAL as non-executable data, applies Bootloader vs Application
// register context, seeds configured entry points, runs full analysis, and
// iteratively recovers all remaining functions via pointer tables and PowerPC
// prologues.
//
// Usage: -postScript PrepareMpc555.java <tools/kb/config.toml> <layout>
//@category VQ
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class PrepareMpc555 extends GhidraScript {
    private static final Pattern STRING_LITERAL = Pattern.compile("\"([^\"]+)\"");
    private static final Pattern RANGE_PAIR = Pattern.compile("\\[\\s*\"([^\"]+)\"\\s*,\\s*\"([^\"]+)\"\\s*\\]");

    private long romEnd;
    private long bootEnd;
    private long calStart;
    private long bootR13;
    private long bootR2;
    private long appR13;
    private long appR2;
    private long codeMin;
    private List<long[]> excludedRanges;
    private List<Long> entryPoints;

    private static String stripComment(String line) {
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == '#' && !inQuotes) {
                return line.substring(0, i);
            }
        }
        return line;
    }

    private static int bracketDelta(String text) {
        boolean inQuotes = false;
        int delta = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (!inQuotes) {
                if (c == '[') {
                    delta++;
                } else if (c == ']') {
                    delta--;
                }
            }
        }
        return delta;
    }

    private static Map<String, String> readSection(Path configPath, String sectionName) throws IOException {
        List<String> lines = Files.readAllLines(configPath, StandardCharsets.UTF_8);
        String header = "[" + sectionName + "]";
        boolean inSection = false;
        boolean found = false;
        Map<String, String> values = new HashMap<>();
        String currentKey = null;
        StringBuilder currentValue = null;
        int bracketDepth = 0;

        for (String raw : lines) {
            String line = stripComment(raw).trim();
            if (line.isEmpty()) {
                continue;
            }
            if (currentKey != null) {
                currentValue.append(' ').append(line);
                bracketDepth += bracketDelta(line);
                if (bracketDepth <= 0) {
                    values.put(currentKey, currentValue.toString().trim());
                    currentKey = null;
                    currentValue = null;
                    bracketDepth = 0;
                }
                continue;
            }
            if (line.startsWith("[") && line.endsWith("]")) {
                if (inSection) {
                    break;
                }
                if (line.equals(header)) {
                    inSection = true;
                    found = true;
                }
                continue;
            }
            if (!inSection) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq < 0) {
                continue;
            }
            String key = line.substring(0, eq).trim();
            String val = line.substring(eq + 1).trim();
            int depth = bracketDelta(val);
            if (depth > 0) {
                currentKey = key;
                currentValue = new StringBuilder(val);
                bracketDepth = depth;
            } else {
                values.put(key, val);
            }
        }
        if (!found) {
            throw new IllegalArgumentException(
                    configPath + ": missing required section [" + sectionName + "]");
        }
        return values;
    }

    private static long parseRequiredHex(Map<String, String> section, String key, String where) {
        String raw = section.get(key);
        if (raw == null) {
            throw new IllegalArgumentException(where + ": missing required key '" + key + "'");
        }
        Matcher m = STRING_LITERAL.matcher(raw.trim());
        if (!m.matches()) {
            throw new IllegalArgumentException(where + "." + key + ": expected hex string, got " + raw);
        }
        return Long.parseUnsignedLong(m.group(1).trim(), 16);
    }

    private static List<long[]> parseRequiredRanges(Map<String, String> section, String key, String where) {
        String raw = section.get(key);
        if (raw == null) {
            throw new IllegalArgumentException(where + ": missing required key '" + key + "'");
        }
        List<long[]> ranges = new ArrayList<>();
        Matcher m = RANGE_PAIR.matcher(raw);
        while (m.find()) {
            long start = Long.parseUnsignedLong(m.group(1).trim(), 16);
            long end = Long.parseUnsignedLong(m.group(2).trim(), 16);
            if (end <= start) {
                throw new IllegalArgumentException(where + "." + key + ": invalid range " + m.group(0));
            }
            ranges.add(new long[] { start, end });
        }
        return ranges;
    }

    private static List<Long> parseRequiredList(Map<String, String> section, String key, String where) {
        String raw = section.get(key);
        if (raw == null) {
            throw new IllegalArgumentException(where + ": missing required key '" + key + "'");
        }
        List<Long> items = new ArrayList<>();
        Matcher m = STRING_LITERAL.matcher(raw);
        while (m.find()) {
            items.add(Long.parseUnsignedLong(m.group(1).trim(), 16));
        }
        if (items.isEmpty()) {
            throw new IllegalArgumentException(where + "." + key + ": must not be empty");
        }
        return items;
    }

    private void loadLayoutConfig() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException(
                    "Usage: PrepareMpc555.java <tools/kb/config.toml> <layout>");
        }
        Path configPath = Path.of(args[0]);
        String layoutId = args[1].trim();
        String sectionName = "mpc555." + layoutId;
        String where = configPath + " [" + sectionName + "]";
        Map<String, String> section = readSection(configPath, sectionName);
        this.romEnd = parseRequiredHex(section, "rom_end", where);
        this.bootEnd = parseRequiredHex(section, "boot_end", where);
        this.calStart = parseRequiredHex(section, "cal_start", where);
        this.bootR13 = parseRequiredHex(section, "boot_r13", where);
        this.bootR2 = parseRequiredHex(section, "boot_r2", where);
        this.appR13 = parseRequiredHex(section, "app_r13", where);
        this.appR2 = parseRequiredHex(section, "app_r2", where);
        this.codeMin = parseRequiredHex(section, "code_min", where);
        this.excludedRanges = parseRequiredRanges(section, "excluded_ranges", where);
        this.entryPoints = parseRequiredList(section, "entry_points", where);
        println("MPC555_PREP loaded [" + sectionName + "] rom_end=0x" + Long.toHexString(romEnd)
                + " boot_end=0x" + Long.toHexString(bootEnd)
                + " cal_start=0x" + Long.toHexString(calStart)
                + " excluded=" + excludedRanges.size()
                + " entries=" + entryPoints.size());
    }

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
        if (rom.getEnd().getOffset() >= calStart && mem.getBlock(addr(calStart)) == rom) {
            mem.split(rom, addr(calStart));
        }
        MemoryBlock codeBlock = mem.getBlock(addr(0x0L));
        codeBlock.setName("FLASH_CODE");
        codeBlock.setRead(true);
        codeBlock.setWrite(false);
        codeBlock.setExecute(true);

        MemoryBlock calBlock = mem.getBlock(addr(calStart));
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
        if ((off & 3L) != 0 || off < codeMin || off >= calStart) {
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
        return w == 0x7C0802A6;
    }

    private boolean isValidCodePointerTarget(Memory mem, long target) throws Exception {
        if ((target & 3L) != 0 || target < codeMin || target >= calStart) {
            return false;
        }
        for (long[] range : excludedRanges) {
            if (target >= range[0] && target < range[1]) {
                return false;
            }
        }
        int w = mem.getInt(addr(target));
        if (w == 0 || w == -1) {
            return false;
        }
        int op = (w >>> 26) & 0x3F;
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
        for (long off = 0x000100L; off < calStart; off += 4L) {
            if (listing.getInstructionAt(addr(off)) != null) {
                continue;
            }
            long val = mem.getInt(addr(off)) & 0xFFFFFFFFL;
            if (!isValidCodePointerTarget(mem, val)) {
                continue;
            }
            boolean strong = isLikelyPpcPrologue(mem, val);
            if (!strong) {
                int neighbors = 0;
                for (long d : new long[] { -16, -12, -8, -4, 4, 8, 12, 16 }) {
                    long noff = off + d;
                    if (noff >= 0x100L && noff < calStart && listing.getInstructionAt(addr(noff)) == null) {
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
        for (long off = codeMin; off < calStart; off += 4L) {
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
        for (long off = codeMin; off < calStart - 4L; off += 4L) {
            Address a = addr(off);
            Instruction ins = listing.getInstructionAt(a);
            if (ins == null || !ins.getMnemonicString().equals("blr")) {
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
        for (long off = codeMin; off < calStart; off += 4L) {
            if (!isValidCodePointerTarget(mem, off)) {
                continue;
            }
            Address a = addr(off);
            if (fm.getFunctionContaining(a) != null) {
                continue;
            }
            boolean hasBlr = false;
            for (long k = 0; k < 128L && off + k < calStart; k += 4L) {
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
            if (off >= calStart || f.getBody().isEmpty()) {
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
        loadLayoutConfig();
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
        setRegisterContextRange(r13, 0x000000L, bootEnd - 1L, bootR13);
        setRegisterContextRange(r2, 0x000000L, bootEnd - 1L, bootR2);
        setRegisterContextRange(r13, bootEnd, calStart - 1L, appR13);
        setRegisterContextRange(r2, bootEnd, calStart - 1L, appR2);
        println("MPC555_PREP set r13/r2 context for boot and app regions");

        // Seed compressed reset/exception vector slots & configured entry points
        for (long off = 0x0L; off <= 0x100L; off += 8L) {
            seedEntry(off, false);
        }
        for (long off : entryPoints) {
            seedEntry(off, true);
        }

        analyzeAll(currentProgram);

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

        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        int orphanFuncs = 0;
        for (long off = codeMin; off < calStart; off += 4L) {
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
