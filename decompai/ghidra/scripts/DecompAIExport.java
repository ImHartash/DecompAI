// Bounded function metadata and call export. Code is exported only on request.
// @category DecompAI
import com.google.gson.*;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class DecompAIExport extends HeadlessScript {
    private final JsonObject result = new JsonObject();
    private final JsonArray limits = new JsonArray();
    private final JsonArray functions = new JsonArray();
    private Path output;
    private long rva(Address a) { return a.subtract(currentProgram.getImageBase()); }
    private String bounded(String s) { return s == null ? "" : s.substring(0, Math.min(s.length(), 512)); }

    private void save() throws Exception {
        Path tmp = output.resolveSibling(output.getFileName() + ".tmp");
        Files.writeString(tmp, new Gson().toJson(result), StandardCharsets.UTF_8);
        Files.move(tmp, output, StandardCopyOption.REPLACE_EXISTING);
    }
    @Override public void run() throws Exception {
        output = Path.of(getScriptArgs()[0]);
        result.addProperty("sample_sha256", currentProgram.getExecutableSHA256());
        result.addProperty("language", currentProgram.getLanguageID().toString());
        result.addProperty("image_base", currentProgram.getImageBase().getOffset());
        result.addProperty("function_count", currentProgram.getFunctionManager().getFunctionCount());
        result.addProperty("export_complete", false);
        result.add("functions", functions);
        result.add("limits", limits);
        if (analysisTimeoutOccurred()) {
            result.addProperty("analysis_timed_out", true);
            limits.add("Автоанализ ограничен 50 секундами.");
        }
        FunctionManager manager = currentProgram.getFunctionManager();
        FunctionIterator iterator = manager.getFunctions(true);
        int instructions = 0, calls = 0, unresolved = 0;
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            if (functions.size() >= 20000) {
                limits.add("Список имён функций сокращён до 20000 записей.");
                break;
            }
            Function f = iterator.next();
            JsonObject row = new JsonObject();
            row.addProperty("name", bounded(f.getName()));
            row.addProperty("rva", rva(f.getEntryPoint()));
            row.addProperty("size", f.getBody().getNumAddresses());
            JsonArray edges = new JsonArray();
            row.add("calls", edges);
            functions.add(row);
            int functionUnresolved = 0;
            InstructionIterator insns = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (insns.hasNext() && instructions < 100000 && calls < 20000) {
                monitor.checkCancelled();
                Instruction insn = insns.next();
                instructions++;
                if (!insn.getFlowType().isCall()) continue;
                boolean resolved = false;
                Set<String> seen = new HashSet<>();
                for (Reference ref : insn.getReferencesFrom()) {
                    if (calls >= 20000) break;
                    if (!ref.getReferenceType().isCall() && !ref.getReferenceType().isData()) continue;
                    Function target = manager.getReferencedFunction(ref.getToAddress());
                    if (target == null) continue;
                    if (target.isThunk()) target = target.getThunkedFunction(true);
                    if (target == null || !seen.add(target.getEntryPoint().toString())) continue;
                    JsonObject call = new JsonObject();
                    call.addProperty("rva", rva(insn.getAddress()));
                    call.addProperty("name", bounded(target.getName()));
                    call.addProperty("external", target.isExternal());
                    if (target.isExternal()) {
                        call.addProperty("library", bounded(target.getExternalLocation().getLibraryName()));
                    } else call.addProperty("target_rva", rva(target.getEntryPoint()));
                    edges.add(call);
                    calls++;
                    resolved = true;
                }
                if (!resolved) { unresolved++; functionUnresolved++; }
            }
            row.addProperty("unresolved_calls", functionUnresolved);
            row.addProperty("calls_truncated", insns.hasNext());
        }
        result.addProperty("exported_functions", functions.size());
        if (instructions >= 100000 || calls >= 20000) limits.add("Проверка кода достигла лимита инструкций или ссылок вызовов.");
        result.addProperty("instruction_count", instructions);
        result.addProperty("call_count", calls);
        result.addProperty("unresolved_calls", unresolved);
        if (functions.size() == 0) limits.add("Функции с кодом не восстановлены.");
        if (unresolved > 0) limits.add("Часть вызовов не разрешена статически: " + unresolved + ".");
        result.addProperty("export_complete", true);
        save();
    }
}
