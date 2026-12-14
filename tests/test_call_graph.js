// Run with: node --test tests/test_call_graph.js
const {test} = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const context = vm.createContext({});
vm.runInContext(fs.readFileSync(require('node:path').join(__dirname, '../decompai/web/call-graph.js'), 'utf8'), context);
const select = context.selectCallGraph;
const suspicious = context.selectSuspiciousCallGraph;
const graph = {nodes: ['a','b','c','d','unrelated','api'].map(id => ({id,kind:id==='api'?'api':'context'})),
  edges: [['a','b'],['b','c'],['c','a'],['b','b'],['c','d'],['a','api'],['unrelated','api']].map(([source,target]) => ({source,target,sites:[10]}))};
test('depth, cycles, recursion, and shared APIs preserve real call relationships', () => {
  const view = select(graph, 'a', 1, true);
  assert.deepEqual(new Set(view.nodes.map(n => n.id)), new Set(['a','b','c','api']));
  assert.ok(view.edges.some(e => e.source === 'b' && e.target === 'b'));
  assert.ok(!select(graph,'a',6,true).nodes.some(n => n.id === 'unrelated'));
  assert.equal(select(graph,'a',2,true).nodes.length,5);
});
test('whole graph includes disconnected components and API filtering removes dangling edges', () => {
  assert.equal(select(graph,'a',2,true,true).nodes.length,6);
  const view = select(graph,'a',2,false,true);
  assert.equal(view.nodes.length,5);
  assert.ok(view.edges.every(e => e.source !== 'api' && e.target !== 'api'));
});
test('display cap is explicit and never leaves edges to hidden nodes', () => {
  const view = select(graph,'a',2,true,true,2);
  assert.equal(view.nodes.length,2);
  assert.equal(view.totalNodes,6);
  const ids = new Set(view.nodes.map(n => n.id));
  assert.ok(view.edges.every(e => ids.has(e.source) && ids.has(e.target)));
});

const filteredGraph = {
  nodes: ['a', 'middle', 'b', 'separate', 'other', 'api'].map(id => ({id,
    kind: ['a', 'b', 'separate'].includes(id) ? 'suspicious' : id === 'api' ? 'api' : 'context'})),
  edges: [['a', 'middle'], ['middle', 'b'], ['a', 'a'], ['a', 'api'], ['other', 'api']]
    .map(([source, target]) => ({source, target, sites: [100], supports_match: source === 'a'})),
};
test('filter finds all suspicious components without inventing edges through hidden context', () => {
  const before = JSON.stringify(filteredGraph);
  const view = suspicious(filteredGraph, 'a', 2, true);
  assert.deepEqual(new Set(view.nodes.map(n => n.id)), new Set(['a', 'b', 'separate']));
  assert.equal(view.totalSuspicious, 3);
  assert.equal(view.edges.length, 1);
  assert.equal(view.edges[0].source, 'a');
  assert.equal(view.edges[0].target, 'a');
  assert.equal(view.edges[0].sites[0], 100);
  assert.equal(JSON.stringify(filteredGraph), before);
});
test('expansion respects depth and API leaves, collapse preserves other expansions', () => {
  const expanded = new Set(['a', 'b']);
  const view = suspicious(filteredGraph, 'a', 1, true, expanded);
  assert.deepEqual(new Set(view.nodes.map(n => n.id)), new Set(['a', 'b', 'separate', 'middle', 'api']));
  assert.ok(!suspicious(filteredGraph, 'a', 6, true, expanded).nodes.some(n => n.id === 'other'));
  expanded.delete('a');
  const collapsed = suspicious(filteredGraph, 'a', 1, true, expanded);
  assert.ok(collapsed.nodes.some(n => n.id === 'middle'));
  assert.ok(!collapsed.nodes.some(n => n.id === 'api'));
  const noApis = suspicious(filteredGraph, 'a', 6, false, new Set(['a']));
  assert.ok(noApis.edges.every(e => e.source !== 'api' && e.target !== 'api'));
  assert.deepEqual(new Set(suspicious(filteredGraph, 'a', 0, true, expanded).nodes.map(n => n.id)),
    new Set(['a', 'b', 'separate']));
});
test('filter prioritizes selected function and requested context before the node cap', () => {
  const many = {nodes: [...Array.from({length: 150}, (_, i) => ({id: 's' + i, kind: 'suspicious'})),
    {id: 'caller', kind: 'context'}], edges: [{source: 'caller', target: 's149', sites: [42]}]};
  const view = suspicious(many, 's149', 1, true, new Set(['s149']));
  assert.equal(view.nodes.length, 120);
  assert.equal(view.totalNodes, 151);
  assert.equal(view.totalSuspicious, 150);
  assert.equal(view.nodes[0].id, 's149');
  assert.ok(view.nodes.some(n => n.id === 'caller'));
  assert.equal(view.edges[0].sites[0], 42);
});
test('expanded neighborhoods include callers and respect the selected radius', () => {
  const chain = {nodes: ['s', 'caller', 'callee', 'second'].map(id => ({id, kind: id === 's' ? 'suspicious' : 'context'})),
    edges: [['caller', 's'], ['s', 'callee'], ['callee', 'second']].map(([source, target]) => ({source, target, sites: [5]}))};
  const near = suspicious(chain, 's', 1, true, new Set(['s']));
  assert.deepEqual(new Set(near.nodes.map(n => n.id)), new Set(['s', 'caller', 'callee']));
  const far = suspicious(chain, 's', 2, true, new Set(['s']));
  assert.equal(far.nodes.length, 4);
  assert.equal(far.levels.get('second'), 2);
  assert.equal(far.edges.length, 3);
});
test('edge cap and graphs with no suspicious functions have explicit results', () => {
  const nodes = Array.from({length: 25}, (_, i) => ({id: 's' + i, kind: 'suspicious'}));
  const edges = nodes.flatMap(a => nodes.map(b => ({source: a.id, target: b.id, sites: [1]})));
  const view = suspicious({nodes, edges}, 's0', 2, true);
  assert.equal(view.edges.length, 400);
  assert.equal(view.omittedEdges, true);
  const empty = suspicious(graph, 'a', 2, true, new Set(['a']));
  assert.equal(empty.nodes.length, 0);
  assert.equal(empty.totalSuspicious, 0);
  assert.equal(empty.edges.length, 0);
});
