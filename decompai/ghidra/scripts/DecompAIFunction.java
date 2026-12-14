// Export one existing function by its exact entry RVA. Never execute sample code.
// @category DecompAI
import com.google.gson.*;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

public class DecompAIFunction extends HeadlessScript {
    private final JsonObject result = new JsonObject();
    private final JsonArray limits = new JsonArray();
    private Path output;

    private void save() throws Exception {
        Path tmp = output.resolveSibling(output.getFileName() + ".tmp");
        Files.writeString(tmp, new Gson().toJson(result), StandardCharsets.UTF_8);
        Files.move(tmp, output, StandardCopyOption.REPLACE_EXISTING);
    }

    @Override public void run() throws Exception {
        output = Path.of(getScriptArgs()[0]);
        long rva = Long.decode(getScriptArgs()[1]);
        result.addProperty("sample_sha256", currentProgram.getExecutableSHA256());
        result.addProperty("requested_rva", rva);
        result.addProperty("export_complete", false);
        result.add("limits", limits);
        JsonArray functions = new JsonArray();
        result.add("functions", functions);
        if (analysisTimeoutOccurred()) {
            result.addProperty("analysis_timed_out", true);
            limits.add("Автоанализ ограничен 50 секундами.");
        }
        Function fn = currentProgram.getFunctionManager().getFunctionAt(currentProgram.getImageBase().add(rva));
        if (fn == null || fn.isExternal()) {
            result.addProperty("error", "Внутренняя функция с указанным начальным RVA не найдена.");
            save();
            return;
        }
        JsonObject row = new JsonObject();
        row.addProperty("rva", rva);
        row.addProperty("name", fn.getName());
        JsonArray assembly = new JsonArray();
        row.add("assembly", assembly);
        functions.add(row);
        InstructionIterator instructions = currentProgram.getListing().getInstructions(fn.getBody(), true);
        while (instructions.hasNext() && assembly.size() < 4096) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            JsonObject line = new JsonObject();
            line.addProperty("rva", instruction.getAddress().subtract(currentProgram.getImageBase()));
            line.addProperty("asm", instruction.toString());
            assembly.add(line);
        }
        row.addProperty("assembly_truncated", instructions.hasNext());
        if (instructions.hasNext()) limits.add("ASM сокращён до 4096 инструкций.");
        save(); // Preserve ASM even if the native decompiler fails or times out.
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                row.addProperty("decompile_error", decompiler.getLastMessage());
                limits.add("Декомпилятор не открыл программу.");
            } else {
                DecompileResults decomp = decompiler.decompileFunction(fn, 15, monitor);
                if (decomp.decompileCompleted() && decomp.getDecompiledFunction() != null) {
                    String code = decomp.getDecompiledFunction().getC();
                    row.addProperty("decompiled", code.substring(0, Math.min(64000, code.length())));
                    row.addProperty("decompiled_truncated", code.length() > 64000);
                    if (code.length() > 64000) limits.add("C-псевдокод сокращён до 64000 символов.");
                } else {
                    row.addProperty("decompile_error", decomp.getErrorMessage());
                    limits.add("Декомпиляция функции не завершена за отведённое время (до 15 с).");
                }
            }
        } finally { decompiler.dispose(); }
        result.addProperty("export_complete", true);
        save();
    }
}
