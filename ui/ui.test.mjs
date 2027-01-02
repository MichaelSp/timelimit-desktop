import { test } from 'node:test';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

class Element {
  hidden = false; disabled = false; textContent = ''; value = ''; dataset = {}; children = []; listeners = {};
  addEventListener(name, callback) { this.listeners[name] = callback; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  async fire(name) { await this.listeners[name]({ preventDefault() {} }); await settle(); }
}
const settle = () => new Promise(resolve => setImmediate(resolve));
let instance = 0;
async function mount(invoke) {
  const ids = ['setup', 'setup-fields', 'connection-message', 'dashboard', 'dashboard-message', 'category-list', 'refresh', 'server-url', 'register-token', 'device-name'];
  const elements = Object.fromEntries(ids.map(id => [id, new Element()]));
  elements.dashboard.hidden = true;
  globalThis.document = { getElementById: id => elements[id], createElement: () => new Element() };
  globalThis.window = { __TAURI__: { core: { invoke } } };
  const bundle = pathToFileURL(resolve('dist/main.js'));
  bundle.searchParams.set('test', String(instance++));
  await import(bundle.href);
  await settle();
  return elements;
}
const registered = { registered: true, credentialStorage: 'ready' };
const disconnected = { registered: false, credentialStorage: 'ready' };

test('enrollment and disconnected backend', async () => {
  const ui = await mount(async () => disconnected);
  assert.equal(ui.setup.hidden, false);
  assert.equal(ui.dashboard.hidden, true);
  assert.match(ui['connection-message'].textContent, /not registered/i);
  const offline = await mount(async () => { throw new Error('offline'); });
  assert.match(offline['connection-message'].textContent, /Could not check connection: offline/);
});

test('categories render and refresh reflects removal', async () => {
  const ui = await mount(async command => {
    if (command === 'get_connection_status') return registered;
    if (command === 'get_category_dashboard') return { categories: [{ id: '1', name: 'Games', used_millis: 120000, remaining_millis: 60001 }] };
    if (command === 'sync_server_status') return disconnected;
    throw new Error(`Unexpected command: ${command}`);
  });
  assert.equal(ui.setup.hidden, true);
  assert.equal(ui.dashboard.hidden, false);
  const [name, usage] = ui['category-list'].children[0].children;
  assert.equal(name.textContent, 'Games');
  assert.match(usage.textContent, /2 min used.*2 min remaining/);
  await ui.refresh.fire('click');
  assert.equal(ui.setup.hidden, false);
  assert.equal(ui.dashboard.hidden, true);
  assert.match(ui['connection-message'].textContent, /not registered/i);
});

test('missing registration reply clears the code and warns before retry', async () => {
  let submitted;
  const ui = await mount(async (command, args) => {
    if (command === 'get_connection_status') return disconnected;
    if (command === 'register_device') { submitted = args; throw new Error('reply missing'); }
    throw new Error(`Unexpected command: ${command}`);
  });
  ui['server-url'].value = ' https://example.test ';
  ui['register-token'].value = ' secret ';
  ui['device-name'].value = ' Computer ';
  await ui.setup.fire('submit');
  assert.deepEqual(submitted, { serverUrl: 'https://example.test', registerToken: 'secret', deviceName: 'Computer' });
  assert.equal(ui['register-token'].value, '');
  assert.equal(ui['setup-fields'].disabled, false);
  assert.match(ui['connection-message'].textContent, /Could not confirm registration: reply missing/);
  assert.match(ui['connection-message'].textContent, /code may have been consumed/i);
});
