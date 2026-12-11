import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.PrettyPrinter;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.NameTransformer;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;

public class OliverDec extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("OLIVER_ERROR missing address or name");
            return;
        }
        Address addr = resolve(args[0]);
        if (addr == null) {
            println("OLIVER_ERROR unknown " + args[0]);
            return;
        }
        if (args.length >= 2) {
            applyFacts(args[1], addr);
        }
        Function func = getFunctionContaining(addr);
        if (func == null) {
            disassemble(addr);
            func = createFunction(addr, "sub_" + addr);
        }
        if (func == null) {
            println("OLIVER_ERROR no function at " + addr);
            return;
        }
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        DecompileResults result = decomp.decompileFunction(func, 30, monitor);
        if (!result.decompileCompleted()) {
            println("OLIVER_ERROR " + result.getErrorMessage());
            return;
        }
        PrettyPrinter printer = new PrettyPrinter(func, result.getCCodeMarkup(), new NameTransformer() {
            @Override
            public String simplify(String name) {
                return name;
            }
        });
        println("OLIVER_FUNC " + func.getName() + " " + func.getEntryPoint());
        for (ClangLine line : printer.getLines()) {
            Address min = null;
            for (ClangToken token : line.getAllTokens()) {
                Address tokenAddr = token.getMinAddress();
                if (tokenAddr == null) {
                    continue;
                }
                if (min == null || tokenAddr.compareTo(min) < 0) {
                    min = tokenAddr;
                }
            }
            String where = min == null ? "" : min.toString();
            println(where + "\t" + PrettyPrinter.getText(line));
        }
    }

    private void applyFacts(String path, Address origin) throws Exception {
        File file = new File(path);
        if (!file.isFile()) {
            return;
        }
        long delta = 0;
        int tx = currentProgram.startTransaction("oliver facts");
        boolean ok = false;
        try (BufferedReader in = new BufferedReader(new FileReader(file))) {
            String line;
            while ((line = in.readLine()) != null) {
                String[] part = line.trim().split("\\s+");
                if (part.length < 2) {
                    continue;
                }
                if (part[0].equals("B")) {
                    delta = origin.getOffset() - Long.parseUnsignedLong(part[1], 16);
                    continue;
                }
                Address start = shifted(part[1], delta);
                if (start == null) {
                    continue;
                }
                if (part[0].equals("S")) {
                    forceStart(start);
                } else if ((part[0].equals("C") || part[0].equals("J")) && part.length >= 3) {
                    Address dest = shifted(part[2], delta);
                    if (dest == null) {
                        continue;
                    }
                    RefType kind = part[0].equals("C") ? RefType.UNCONDITIONAL_CALL : RefType.UNCONDITIONAL_JUMP;
                    currentProgram.getReferenceManager().addMemoryReference(start, dest, kind, SourceType.USER_DEFINED, 0);
                    if (part[0].equals("J")) {
                        forceTakenJump(start, dest);
                    }
                } else if (part[0].equals("F") && getFunctionAt(start) == null) {
                    disassemble(start);
                    createFunction(start, null);
                }
            }
            ok = true;
        } finally {
            currentProgram.endTransaction(tx, ok);
        }
    }

    private void forceTakenJump(Address from, Address dest) throws Exception {
        Instruction insn = getInstructionAt(from);
        if (insn == null || insn.getFallThrough() == null || insn.getFallThrough().equals(dest)) {
            return;
        }
        int opcode = currentProgram.getMemory().getByte(from) & 0xff;
        if (opcode >= 0x70 && opcode <= 0x7f) {
            Address end = insn.getMaxAddress();
            clearListing(from, end);
            setByte(from, (byte) 0xeb);
            disassemble(from);
            return;
        }
        insn.setFlowOverride(FlowOverride.BRANCH);
    }

    private void forceStart(Address addr) throws Exception {
        Address look = addr.previous();
        if (look != null) {
            Instruction earlier = getInstructionContaining(look);
            if (earlier != null && earlier.getAddress().compareTo(addr) < 0 && earlier.getMaxAddress().compareTo(addr) >= 0) {
                Address skipped = earlier.getAddress();
                clearListing(skipped, earlier.getMaxAddress());
                while (skipped.compareTo(addr) < 0) {
                    if (getDataAt(skipped) == null && getInstructionAt(skipped) == null) {
                        createData(skipped, new ByteDataType());
                    }
                    skipped = skipped.add(1);
                }
            }
        }
        if (getInstructionAt(addr) == null) {
            disassemble(addr);
        }
    }

    private Address shifted(String hex, long delta) {
        try {
            long off = Long.parseUnsignedLong(hex, 16) + delta;
            return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(off);
        } catch (Exception ignored) {
            return null;
        }
    }

    private Address resolve(String text) {
        try {
            return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(text);
        } catch (Exception ignored) {
        }
        SymbolIterator symbols = currentProgram.getSymbolTable().getSymbols(text);
        while (symbols.hasNext()) {
            Symbol symbol = symbols.next();
            if (symbol.getAddress().isMemoryAddress()) {
                return symbol.getAddress();
            }
        }
        return null;
    }
}
