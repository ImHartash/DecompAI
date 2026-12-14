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
