import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.PrettyPrinter;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.NameTransformer;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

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
