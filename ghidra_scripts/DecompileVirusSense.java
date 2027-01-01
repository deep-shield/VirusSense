// Static pseudocode export for VirusSense. The analyzed program is not executed.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public class DecompileVirusSense extends GhidraScript {
    private static final int MAX_OUTPUT_CHARS = 4 * 1024 * 1024;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("Usage: DecompileVirusSense.java <output.txt> [max-functions] [function-rva]");
            return;
        }

        int maxFunctions = 80;
        if (args.length > 1) {
            try {
                maxFunctions = Math.max(1, Math.min(500, Integer.parseInt(args[1])));
            } catch (NumberFormatException ignored) {
                maxFunctions = 80;
            }
        }

        StringBuilder output = new StringBuilder();
        output.append("VirusSense Ghidra pseudocode (static analysis only)\n");
        output.append("The analyzed program was imported as data and was not executed.\n\n");

        Function selectedFunction = null;
        String selectedRva = args.length > 2 ? args[2].trim() : "";
        if (!selectedRva.isEmpty()) {
            try {
                long rva = Long.decode(selectedRva);
                if (rva < 0) throw new NumberFormatException("negative RVA");
                final long imageBase = currentProgram.getImageBase().getOffset();
                selectedFunction = currentProgram.getFunctionManager().getFunctionAt(
                    currentProgram.getImageBase().add(rva));
                if (selectedFunction == null) {
                    selectedFunction = currentProgram.getFunctionManager().getFunctionContaining(
                        currentProgram.getImageBase().add(rva));
                    if (selectedFunction != null) {
                        long actualRva = selectedFunction.getEntryPoint().getOffset() - imageBase;
                        output.append("// Requested RVA is inside a containing function; using its actual entry.\n");
                        output.append("// Actual function entry RVA: 0x")
                              .append(Long.toHexString(actualRva)).append('\n');
                    }
                }
                if (selectedFunction != null) {
                    long actualRva = selectedFunction.getEntryPoint().getOffset() - imageBase;
                    output.append("// Requested function RVA: ").append(selectedRva).append('\n');
                    output.append("// Decompiled function entry RVA: 0x")
                          .append(Long.toHexString(actualRva)).append("\n\n");
                }
            } catch (NumberFormatException error) {
                output.append("Invalid function RVA: ").append(selectedRva).append('\n');
                writeOutput(args[0], output, false);
                return;
            }
            if (selectedFunction == null) {
                output.append("Function not found at RVA: ").append(selectedRva).append('\n');
                writeOutput(args[0], output, false);
                return;
            }
            maxFunctions = 1;
        }

        DecompInterface decompiler = new DecompInterface();
        int count = 0;
        int successful = 0;
        try {
            decompiler.setOptions(new ghidra.app.decompiler.DecompileOptions());
            decompiler.toggleCCode(true);
            decompiler.setSimplificationStyle("decompile");
            if (!decompiler.openProgram(currentProgram)) {
                output.append("Unable to initialize the Ghidra decompiler: ")
                      .append(decompiler.getLastMessage()).append('\n');
                writeOutput(args[0], output, false);
                return;
            }

            if (selectedFunction != null) {
                if (appendFunction(decompiler, selectedFunction, ++count, output)) successful = 1;
            } else {
                FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
                while (functions.hasNext() && count < maxFunctions &&
                       output.length() < MAX_OUTPUT_CHARS && !monitor.isCancelled()) {
                    Function function = functions.next();
                    if (function.isExternal() || function.getBody().getNumAddresses() == 0) {
                        continue;
                    }
                    if (appendFunction(decompiler, function, ++count, output)) ++successful;
                }
            }
            if (count == 0) {
                output.append("No decompilable functions were found.\n");
            } else if (output.length() >= MAX_OUTPUT_CHARS) {
                output.append("\n// Output limit reached; rerun with a narrower selection.\n");
            }
        } finally {
            decompiler.dispose();
        }
        writeOutput(args[0], output, successful > 0);
    }

    private boolean appendFunction(DecompInterface decompiler, Function function, int count,
                                StringBuilder output) {
        output.append("\n// Function ").append(count)
              .append(": ").append(function.getName())
              .append(" @ ").append(function.getEntryPoint().toString())
              .append('\n');
        DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
        if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
            String code = result.getDecompiledFunction().getC();
            if (code != null && !code.isEmpty()) {
                if (output.length() + code.length() > MAX_OUTPUT_CHARS) {
                    int remaining = Math.max(0, MAX_OUTPUT_CHARS - output.length());
                    output.append(code, 0, remaining);
                    output.append("\n// Output limit reached.\n");
                    return true;
                }
                output.append(code);
                return true;
            }
        }
        output.append("// Decompilation failed: ")
              .append(result.getErrorMessage()).append('\n');
        return false;
    }

    private void writeOutput(String path, StringBuilder output, boolean success) throws Exception {
        output.insert(0, success ? "VirusSense-Status: OK\n" : "VirusSense-Status: ERROR\n");
        BufferedWriter writer = Files.newBufferedWriter(Paths.get(path), StandardCharsets.UTF_8);
        try {
            writer.write(output.toString());
        } finally {
            writer.close();
        }
        println("VirusSense pseudocode written to " + path);
    }
}
