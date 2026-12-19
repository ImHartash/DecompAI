// Run with: node --test tests/test_reanalysis.js
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

function harness(fetchImpl) {
  const elements = new Map();
  const element = () => ({});
  for (const id of ["sandbox-optin", "browse", "elapsed", "deep-label", "deep-analyze",
                    "sandbox-note", "reanalyze"]) {
    elements.set(id, element());
  }
  const context = vm.createContext({
    document: {
      getElementById: id => elements.get(id) || element(),
      querySelectorAll: () => [],
    },
    performance: {now: () => 0},
    setInterval: () => 1,
    clearInterval: () => {},
    fetch: fetchImpl,
  });
  const source = fs.readFileSync(path.join(__dirname, '../decompai/web/app.js'), 'utf8');
  vm.runInContext(source.slice(0, source.indexOf('byId("browse").onclick')), context);
  vm.runInContext('updateReport = () => {}; usePanel = () => {}; showError = () => {};', context);
  const run = code => vm.runInContext(code, context);
  return {elements, run};
}

test('reanalysis repeats the selected file in the last successful mode', async () => {
  const h = harness(async () => ({ok: true, json: async () => ({run_id: 'first'})}));
  await h.run('analyzeFiles([{name: "sample.exe", size: 10}], "quick")');
  assert.equal(h.run('reportMode'), 'quick');

  h.run('sandboxReady = true');
  h.elements.get('sandbox-optin').checked = true;
  await h.run('analyzeFiles([selectedFile], "deep")');
  assert.equal(h.run('reportMode'), 'deep');
  assert.equal(h.run('sandboxMode'), true);

  h.run('analyzeFiles = (files, mode) => { globalThis.sent = {files, mode}; }');
  h.run('reanalyze()');
  const sent = h.run('sent');
  assert.equal(sent.mode, 'deep');
  assert.equal(sent.files.length, 1);
  assert.equal(sent.files[0].name, 'sample.exe');
});

test('a saved deep report shows its original date and reanalysis requests fresh checks', async () => {
  const requests = [];
  const date = '2026-10-12T10:00:00+00:00';
  const h = harness(async (url, options) => {
    requests.push(options.headers);
    return {ok: true, headers: {get: name => name === 'X-Report-Created-At' && requests.length === 1 ? date : null},
            json: async () => ({run_id: String(requests.length), ghidra: {export_complete: true}})};
  });
  h.run('engine = {available: true}');
  await h.run('analyzeFiles([{name: "sample.exe", size: 10}])');
  assert.equal(requests[0]['X-Force-Reanalysis'], '0');
  assert.equal(h.run('savedReportDate'), date);
  assert.match(h.run('savedReportNotice()'), /PostgreSQL.*2026.*Реанализ/);
  await h.run('reanalyze()');
  assert.equal(requests[1]['X-Analysis-Mode'], 'deep');
  assert.equal(requests[1]['X-Force-Reanalysis'], '1');
  assert.equal(h.run('savedReportDate'), null);
});

test('a saved graph does not block fresh static checks without Ghidra', async () => {
  const h = harness(async () => ({ok: true, json: async () => ({run_id: 'fresh'})}));
  h.run('report = {}; selectedFile = {name: "sample.exe", size: 10}; reportMode = "deep"');
  h.run('savedReportDate = "2026-10-12T10:00:00Z"; engine = {available: false}; updateAnalyzeButton()');
  assert.equal(h.elements.get('reanalyze').disabled, false);
  await h.run('reanalyze()');
  assert.equal(h.run('reportMode'), 'quick');
});

test('reanalysis does nothing without a report, file, or while busy', () => {
  const h = harness(async () => ({ok: true, json: async () => ({})}));
  h.run('analyzeFiles = () => { globalThis.calls = (globalThis.calls || 0) + 1; }');
  h.run('selectedFile = {name: "sample.exe"}; busy = false');

  h.run('report = null');
  h.run('reanalyze()');
  h.run('report = {run_id: "report"}; busy = true');
  h.run('reanalyze()');
  assert.equal(h.run('globalThis.calls || 0'), 0);

  h.run('busy = false; reportMode = "quick"');
  h.run('reanalyze()');
  assert.equal(h.run('globalThis.calls'), 1);
});

test('failed reanalysis keeps the previous report and retry available', async () => {
  let calls = 0;
  const firstReport = {run_id: 'first', pe: {architecture: 'AMD64'}, findings: [],
                       stages: {}, classes: [], evidence: []};
  const h = harness(async () => {
    calls += 1;
    if (calls === 1) return {ok: true, json: async () => firstReport};
    return {ok: false, json: async () => ({error: 'сбой анализа'})};
  });
  h.run('engine = {available: true}');
  await h.run('analyzeFiles([{name: "sample.exe", size: 10}], "quick")');
  const first = h.run('report');
  assert.equal(h.run('reportMode'), 'quick');

  await h.run('analyzeFiles([selectedFile], "quick")');
  assert.equal(h.run('report'), first);
  assert.equal(h.run('reportMode'), 'quick');
  h.run('updateAnalyzeButton()');
  assert.equal(h.elements.get('reanalyze').disabled, false);
});

test('button stays disabled until a report and the original file are available', () => {
  const h = harness(async () => ({ok: true, json: async () => ({})}));
  h.run('report = null; selectedFile = null; busy = false; reportMode = "quick"; updateAnalyzeButton()');
  assert.equal(h.elements.get('reanalyze').disabled, true);

  h.run('report = {pe: {architecture: "AMD64"}}; selectedFile = {name: "sample.exe"}; updateAnalyzeButton()');
  assert.equal(h.elements.get('reanalyze').disabled, false);
});

test('report source distinguishes a server cache hit from local analysis', () => {
  const h = harness(async () => {});
  assert.match(h.run('analysisSource(null, false, false, false)'), /Подключение/);
  assert.match(h.run('analysisSource({server_run_id: "one", server_cache: "HIT"}, true)'), /HIT/);
  assert.match(h.run('analysisSource({server_run_id: "two", server_cache: "MISS"}, true)'), /MISS/);
  assert.match(h.run('analysisSource({}, true, false, true)'), /Новый локальный анализ/);
});

test('a local database lookup takes precedence over the original server cache metadata', async () => {
  const h = harness(async () => ({
    ok: true, headers: {get: name => name === "X-Report-Source" ? "local_db" : null},
    json: async () => ({server_run_id: "one", server_cache: "MISS"})
  }));
  await h.run('analyzeFiles([{name: "sample.exe", size: 10}])');
  assert.match(h.run('analysisSource(report)'), /Локальная база PostgreSQL/);
});

test('stage labels separate missing indicators, optional analysis and absent results', () => {
  const h = harness(async () => {});
  h.run('report = {server_run_id: "one", stages: {ghidra: "skipped", sandbox: "skipped"}, database: {status: "disabled"}, ghidra: {reason: "Не запрошено"}, sandbox: {}}');
  for (const stage of ["database_hash", "external_yara", "certificate_lookup"]) {
    const info = h.run('stageInfo(report, "' + stage + '")');
    assert.equal(info.status, "disabled");
    assert.match(info.reason, /PostgreSQL/);
  }
  assert.equal(h.run('stageInfo(report, "imports").status'), "missing");
  assert.equal(h.run('stageInfo(report, "ghidra").reason'), "Не запрошено");
  assert.match(h.run('stageInfo(report, "sandbox").reason'), /углублённым/);
  h.run('report.indicator_source = "local"; report.server_cache = "HIT"; report.stages.database_hash = "completed"');
  assert.match(h.run('analysisSource(report)'), /HIT.*локальная PostgreSQL/);
  assert.equal(h.run('stageInfo(report, "database_hash").status'), "completed");
});

test('partial stages explain the actual coverage limit and its downstream impact', () => {
  const {run} = harness(async () => {});
  run(`report = {
    stages: {context:"partial", strings:"partial", imports:"partial", disassembly:"partial",
             code_features:"partial", threat_classification:"partial", external_yara:"partial"},
    pe: {disassembly: {gaps: {indirect:3, undecodable:1}}},
    code_features: {limits:["decode_gaps","instructions"]},
    limits:["Достигнут общий лимит анализа строк (100)."],
    warnings:["Парсер сообщил о проблеме при обработке DIRECTORY_ENTRY_IMPORT", "Внешние YARA: предел совпадений."]
  }`);
  for (const [name, reason] of Object.entries({
    context:/лимит анализа строк/, strings:/лимит анализа строк/, imports:/DIRECTORY_ENTRY_IMPORT/,
    disassembly:/Косвенные.*3.*Нераспознанные.*1/, code_features:/пропуски декодирования.*лимит инструкций/,
    threat_classification:/импорты.*код/, external_yara:/предел совпадений/
  })) {
    const stage = run('stageInfo(report, "' + name + '")');
    assert.equal(stage.status, 'partial');
    assert.match(stage.reason, reason);
  }
});

test('published stages carry provenance without changing server coverage', () => {
  const {run} = harness(async () => {});
  run(`report = {stages:{ghidra:"skipped",sandbox:"skipped"}, shared_deep:{report:{
    ghidra:{status:"partial",limits:["Лимит экспорта"]},sandbox:{status:"completed"}
  }}}`);
  assert.equal(run('stageInfo(report, "ghidra").reason'), 'Лимит экспорта');
  assert.equal(run('stageInfo(report, "ghidra").status'), 'partial');
  assert.equal(run('stageInfo(report, "sandbox").shared'), true);
  assert.equal(run('stageInfo(report, "sandbox").status'), 'completed');
  assert.equal(run('report.stages.ghidra'), 'skipped');
});
