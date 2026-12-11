import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');

function setup() {
  const calls = [];
  const logs = [];
  let rules = { routing_mode: 'rule', domains: ['one.test'], geo_rules: [], processes: [] };
  let fail = false;
  let failRead = false;
  const invoke = async (command, args) => {
    calls.push(command);
    if (command === 'get_routing_rules') {
      if (failRead) throw 'Ошибка чтения';
      return structuredClone(rules);
    }
    if (command === 'refresh_session') return;
    if (fail) throw 'Ошибка записи';
    if (command === 'set_all_routing_rules') rules = structuredClone(args.newRules);
    else if (command === 'add_domain_rule') {
      rules.domains.push(args.domain);
      return args.domain;
    } else if (command === 'import_routing_rules') {
      assert.equal(args.kind, 'domain');
      const { entries } = args;
      const added = entries.filter(entry => !rules.domains.includes(entry));
      rules.domains.push(...added);
      return { added: added.length, duplicates: entries.length - added.length, invalid: 0 };
    } else if (command === 'set_routing_mode') rules.routing_mode = args.mode;
    else throw new Error(command);
  };
  const handlers = {};
  const context = vm.createContext({
    document: { activeElement: { tagName: 'INPUT', type: 'radio' } },
    window: {
      __TAURI__: { core: { invoke }, event: {}, dialog: { ask: async () => true } },
      addEventListener(name, handler) { handlers[name] = handler; },
    },
    handlers,
    logs,
  });
  vm.runInContext(source + '\naddLog = (message, type) => logs.push({ message, type });', context);
  return {
    calls, logs,
    run: code => vm.runInContext(code, context),
    failWrites: value => { fail = value; },
    failReads: value => { failRead = value; },
    rules: () => rules,
  };
}

test('failed clear reports no success and leaves history untouched', async () => {
  const ui = setup();
  await ui.run('loadRoutingRules()');
  ui.failWrites(true);
  await ui.run("clearAllRules('domain')");
  assert.equal(ui.logs.filter(log => log.type === 'error').length, 1);
  assert.equal(ui.logs.some(log => log.type === 'success'), false);
  assert.equal(ui.run('undoStack.length'), 0);
  assert.equal(ui.calls.includes('refresh_session'), false);
});

test('undo can be retried after a failed write and redo survives a failed edit', async () => {
  const ui = setup();
  await ui.run('loadRoutingRules()');
  await ui.run("clearAllRules('domain')");
  ui.failWrites(true);
  await ui.run('handleUndo()');
  ui.failWrites(false);
  await ui.run('handleUndo()');
  assert.deepEqual(ui.rules().domains, ['one.test']);
  ui.failWrites(true);
  await ui.run("addRule({value:'two.test'}, 'add_domain_rule', 'domain')");
  ui.failWrites(false);
  await ui.run('handleRedo()');
  assert.deepEqual(ui.rules().domains, []);
});

test('overlapping edits have distinct undo steps, including the routing mode', async () => {
  const ui = setup();
  await ui.run('loadRoutingRules()');
  await ui.run("Promise.all(['two.test', 'three.test'].map(value => addRule({value}, 'add_domain_rule', 'domain')))");
  await ui.run("handleRoutingModeChange({target:{value:'global'}})");
  await ui.run('handleUndo()');
  assert.equal(ui.rules().routing_mode, 'rule');
  assert.deepEqual(ui.rules().domains, ['one.test', 'two.test', 'three.test']);
  await ui.run('handleUndo()');
  assert.deepEqual(ui.rules().domains, ['one.test', 'two.test']);
});

test('one import produces one refresh and undo step, duplicates produce neither', async () => {
  const ui = setup();
  await ui.run('loadRoutingRules()');
  await ui.run("addMultipleRules(' one.test \\r\\ntwo.test\\n\\nthree.test', 'domain')");
  assert.deepEqual(ui.rules().domains, ['one.test', 'two.test', 'three.test']);
  assert.equal(ui.calls.filter(cmd => cmd === 'import_routing_rules').length, 1);
  await ui.run("addMultipleRules('two.test', 'domain')");
  assert.equal(ui.calls.filter(cmd => cmd === 'refresh_session').length, 1);
  await ui.run('handleUndo()');
  assert.deepEqual(ui.rules().domains, ['one.test']);
  assert.equal(ui.run('undoStack.length'), 0);
});

test('failed reload prevents the next edit from using a stale snapshot', async () => {
  const ui = setup();
  await ui.run('loadRoutingRules()');
  ui.failReads(true);
  await ui.run("addRule({value:'two.test'}, 'add_domain_rule', 'domain')");
  await ui.run("clearAllRules('domain')");
  assert.deepEqual(ui.rules().domains, ['one.test', 'two.test']);
  ui.failReads(false);
  await ui.run("clearAllRules('domain')");
  await ui.run('handleUndo()');
  assert.deepEqual(ui.rules().domains, ['one.test', 'two.test']);
});

test('Ctrl+Shift+Z redoes a mode change without intercepting text edits', async () => {
  const ui = setup();
  await ui.run('loadRoutingRules()');
  await ui.run("handleRoutingModeChange({target:{value:'global'}})");
  await ui.run("handlers.keydown({ctrlKey:true, key:'z', preventDefault(){}}); ruleQueue");
  assert.equal(ui.rules().routing_mode, 'rule');
  await ui.run("handlers.keydown({ctrlKey:true, shiftKey:true, key:'Z', preventDefault(){}}); ruleQueue");
  assert.equal(ui.rules().routing_mode, 'global');
  await ui.run("document.activeElement.type='text'; handlers.keydown({ctrlKey:true, key:'z'}); ruleQueue");
  assert.equal(ui.rules().routing_mode, 'global');
});
