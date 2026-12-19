// Run with: node --test tests/test_sandbox_ui.js
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');

class Element {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.dataset = {};
    this.textContent = '';
    this.className = '';
  }

  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this[name] = value; }
}

function harness() {
  const context = vm.createContext({
    document: {
      createElement: tag => new Element(tag),
      getElementById: () => new Element('div'),
      querySelectorAll: () => [],
    },
  });
  const source = fs.readFileSync(path.join(__dirname, '../decompai/web/app.js'), 'utf8');
  vm.runInContext(source.slice(0, source.indexOf('byId("browse").onclick')), context);
  return context;
}

function textOf(node) {
  if (!node) return '';
  const children = Array.isArray(node.children) ? node.children.map(textOf).join(' ') : '';
  return [node.textContent || '', children].filter(Boolean).join(' ');
}

test('sandbox counters sum repeated calls with a fallback of one', () => {
  const context = harness();
  assert.equal(context.sandboxEventCalls({type: 'api'}), 1);
  assert.equal(context.sandboxEventCalls({details: {calls: 20}}), 20);
  assert.equal(context.sandboxEventCalls({details: {calls: '7'}}), 7);
  assert.equal(context.sandboxEventCalls({details: {calls: 0}}), 1);
  assert.equal(context.sandboxGroupCalls([
    {details: {calls: 20}}, {details: {calls: 2}}, {},
  ]), 23);
});

test('sandbox API summary and repeat badge use calls from details', () => {
  const context = harness();
  const slot = new Element('div');
  context.renderSandboxEvents([{
    seq: 7,
    type: 'api',
    action: 'call',
    subject: 'kernel32.GetKeyState',
    description: 'Вызвал kernel32.GetKeyState',
    notable: true,
    details: {calls: 20, args: []},
  }], slot);
  const text = textOf(slot);
  assert.match(text, /kernel32\.GetKeyState · 20/);
  assert.match(text, /× 20/);
  assert.doesNotMatch(text, /× 1(?:\s|$)/);
});

test('evidence distinguishes emulation, static analysis and telemetry at the same address', () => {
  const context = harness();
  const slot = new Element('div');
  context.document.getElementById = () => slot;
  context.result = {
    findings: [{id: 'F-1', rule: 'OBSERVED_WRITE_LAUNCH', kind: 'behavior', evidence_ids: ['s', 'a', 'b']}],
    evidence: [
      {id: 's', source: 'ghidra', provenance: 'static', type: 'instruction', rva: 0x1000},
      {id: 'a', type: 'event', provenance: 'emulation', source: 'speakeasy', record_id: 'SB-00002',
        subject: '<img src=x>', mode: 'write', pid: 42, run: 0, instruction_va: 0x401000,
        module_base: 0x400000, rva: 0x1000, module_name: 'sample.exe', static_evidence_ids: ['s']},
      {id: 'b', type: 'event', provenance: 'external_telemetry', source: 'sensor', record_id: 'record-4'},
    ],
  };
  vm.runInContext('report = result; showEvidence()', context);
  const text = textOf(slot);
  for (const field of ['Статический анализ', 'Эмуляция Speakeasy', 'Внешняя телеметрия', 'SB-00002',
    'PID · 42', 'Проход · 0', 'VA 0x401000', 'База 0x400000', 'sample.exe', 'RVA 0x1000',
    'Статические доказательства · s', '<img src=x>', 'record-4']) {
    assert.ok(text.includes(field), field);
  }
});

test('shared reports keep the published fifth finding and switch evidence by run', () => {
  const context = harness();
  const slots = new Map();
  const slot = id => {
    if (!slots.has(id)) {
      const node = new Element('div');
      node.lastElementChild = new Element('span');
      slots.set(id, node);
    }
    return slots.get(id);
  };
  context.document.getElementById = slot;
  function assessment(name, count) {
    return {
      verdict: name, reason: name, stages: {},
      heuristic: {score: count * 10, contributions: [], coverage: {gaps: [], constraints: []}},
      findings: Array.from({length: count}, (_, i) => ({
        id: 'F-' + i, rule: name + i, evidence_ids: ['E-' + i],
      })),
      evidence: Array.from({length: count}, (_, i) => ({id: 'E-' + i, fact: name + ' proof ' + i})),
    };
  }
  const quick = assessment('quick', 4);
  const deep = assessment('deep', 5);
  Object.assign(deep.findings[4], {rule: 'SANDBOX_EVENT', kind: 'observation'});
  quick.shared_deep = {info: {author: 7}, report: {assessment: deep, sandbox: {status: 'completed'}}};
  context.hit = quick;
  vm.runInContext(`
    report = hit;
    showStages = showDetails = showGhidra = showSandbox = showSharing = () => {};
    updateReport();
  `, context);
  assert.equal(slot('count').textContent, 5);
  assert.equal(slot('heuristic-score').textContent, 50);
  assert.match(textOf(slot('matches')), /Наблюдения Speakeasy · 1/);
  assert.match(textOf(slot('quick-verdict')), /quick/);
  assert.equal(slot('evidence-content').children.length, 5);
  assert.match(textOf(slot('evidence-content')), /deep proof 4/);
  assert.doesNotMatch(textOf(slot('evidence-content')), /quick proof/);

  slot('assessment-quick').onclick();
  assert.equal(slot('count').textContent, 4);
  assert.equal(slot('heuristic-score').textContent, 40);
  assert.equal(slot('evidence-content').children.length, 4);
  assert.match(textOf(slot('evidence-content')), /quick proof 0/);
  assert.doesNotMatch(textOf(slot('evidence-content')), /deep proof/);
  slot('assessment-deep').onclick();
  assert.equal(slot('count').textContent, 5);
  assert.equal(quick.findings.length, 4);

  // A published assessment can legitimately have fewer findings than a newer quick run.
  quick.shared_deep.report.assessment = assessment('empty', 0);
  context.updateReport();
  assert.equal(slot('count').textContent, 0);
  delete quick.shared_deep.report.assessment.evidence;
  context.updateReport();
  assert.equal(slot('count').textContent, 4);
  assert.equal(slot('assessment-switch').hidden, true);
});
