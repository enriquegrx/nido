// Browser regressions for independent dashboard reads and hot layout switching.
// Pass --layouts to run only the layout suite.
// CHROME_BIN selects a browser. Only the test profile and mock RPC are used.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

function installRpcFixture() {
  const setup = window.fixture = {
    network: 'signet', locked: false, disk: 'error', peerCount: 11, event: '1',
    dir: 'disk-profile-signet', pending: [], diskTimeouts: 0, activityFails: false,
  };
  const layoutTest = location.pathname === '/layout-app';
  if (layoutTest) Object.assign(setup, {
    disk: 'ok', wallets: [
      { wallet: 'a', name: 'Ahorro', state: 'synced', balance_sat: 680000, txs: 2, tip: 501 },
      { wallet: 'b', name: 'Gastos', state: 'synced', balance_sat: 162500, txs: 1, tip: 501 },
    ],
    desktop: !sessionStorage.getItem('fixture.standalone'), saved: sessionStorage.getItem('fixture.layout') || 'original', writes: [],
  });
  window.addEventListener('error', (event) => { setup.browserError = event.message; });
  window.addEventListener('unhandledrejection', (event) => { setup.browserError = String(event.reason); });
  window.fetch = async (_url, { body, signal }) => {
    const { id, method, params } = JSON.parse(body);
    const { disk, dir, network, locked, peerCount, event } = setup;
    const txid = event.repeat(64);
    let result;
    switch (method) {
      case 'getappinfo':
        result = { network, locked, version: 'test', language: 'es', has_confirmation_watches: true };
        if (setup.clientInfo) result.electrum = setup.clientInfo;
        if (setup.torInfo) result.tor = setup.torInfo;
        if (layoutTest) Object.assign(result, { switchable: setup.desktop, networks: ['signet', 'mainnet'],
          ports: { signet: 38335, mainnet: 8335 },
          ...(setup.desktop && { layout: setup.saved }), electrum: { enabled: true, paired_accounts: 2, port: 60601,
            clients: { electrum: 0, sparrow: 0, other: 0 }, last_core_rpc_seconds: setup.rpcAge ?? null } });
        break;
      case 'setlayout':
        if (!setup.desktop) throw Error('Standalone browser tried to write a desktop preference');
        if (setup.failSave) return Response.json({ id, error: { code: -1, message: 'fixture storage failure' } });
        setup.writes.push(params[0]);
        setup.saved = params[0];
        sessionStorage.setItem('fixture.layout', setup.saved);
        result = true;
        break;
      case 'getblockchaininfo': result = { chain: network, blocks: 501, header_status: 'synced' }; break;
      case 'getscanstatus':
        if (setup.walletReadFails) return Response.json({ id, error: { code: -1, message: 'fixture wallet read failure' } });
        result = setup.wallets || [];
        break;
      case 'uptime': result = 42; break;
      case 'getpeerstatus': result = { connected: peerCount, known: peerCount, filter_peers: 1 }; break;
      case 'getfilterstoreinfo': result = { available: true, enabled: false }; break;
      case 'getdownloadinfo': result = { bytes: 50 }; break;
      case 'getdiskusage':
        if (disk === 'error') return Response.json({ id, error: { code: -1, message: 'fixture disk error' } });
        if (disk === 'timeout') {
          await new Promise((_, reject) => signal.addEventListener('abort', () => {
            setup.diskTimeouts++;
            reject(new DOMException('fixture timed out', 'AbortError'));
          }, { once: true }));
        }
        // Deliberately release even after an abort. A stale callback must never repaint a new session.
        if (disk === 'hold') await new Promise((resolve) => setup.pending.push(resolve));
        result = { bytes: 43000, data_dir: dir };
        break;
      case 'gettransactionactivity':
        if (setup.activityFails) return Response.json({ id, error: { code: -1, message: 'fixture activity error' } });
        result = { network, events: [{ txid, time: 100, state: 'confirmed', origin: 'electrum', confirmations: 3 }] };
        break;
      case 'getconfirmationwatches':
        result = { network, watches: [{ id: event, txid, target: 3, status: 'reached' }] };
        break;
      case 'getrpcauth': result = { user: 'test', password: 'fixture' }; break;
      default: throw Error('Unexpected fixture method ' + method);
    }
    return Response.json({ jsonrpc: '2.0', id, result, error: null });
  };
}

async function runChecks() {
  const fixture = window.fixture;
  const read = (selector) => document.querySelector(selector)?.textContent || '';
  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const diskNotice = () => {
    const notice = document.querySelector('#ws2 [data-panel-feedback~="disk"]');
    return notice && !notice.hidden ? notice.textContent : '';
  };
  const watchVisible = (event) => !!document.querySelector('#watch-list button[data-watch-key="open-' + event + '"]') &&
    !document.getElementById('watch-notice').hidden;
  const updated = (peers, event) => read('#tray-peers') === String(peers) &&
    document.querySelector('#activity-list button')?.value === event.repeat(64) && watchVisible(event);
  function assert(ok, message) {
    if (!ok) throw Error(message);
  }
  async function until(check, message) {
    const deadline = performance.now() + 18000;
    while (!check()) {
      assert(!fixture.browserError, fixture.browserError);
      assert(performance.now() < deadline, message + ' (disk notice: ' + diskNotice() + ')');
      await delay(50);
    }
  }
  function advance(peerCount, event) {
    Object.assign(fixture, { peerCount, event });
  }
  function release() {
    fixture.pending.splice(0).forEach((resolve) => resolve());
  }
  try {
    await until(() => updated(11, '1') && /sin datos disponibles/i.test(diskNotice()), 'initial disk failure blocked other panels');
    fixture.clientInfo = { enabled: true, clients: { electrum: 1, sparrow: 2, other: 0 }, last_core_rpc_seconds: 12 };
    const active = { onion: 1, unknown_exit: 1, exit_countries: { DE: 2, FR: 1 } };
    fixture.torInfo = { level: 'all', enabled: true, state: 'ready', transport: { source: 'arti', state: 'ready', active } };
    await until(() => read('#wallet-connections').includes('Sparrow conectado ×2') &&
      read('#connect-clients').includes('Última consulta RPC hace 12 s') &&
      document.querySelectorAll('#wallet-tor .exit-flag').length === 2, 'active wallet clients or Tor exits missing');
    assert(read('#wallet-tor').includes('Alemania') && read('#node-tor').includes('Francia') &&
      read('#wallet-tor').includes('.onion') && read('#wallet-tor').includes('sin país'), 'countries and onion routes mixed');
    document.getElementById('activity-privacy').click();
    assert(!read('#wallet-connections') && !read('#node-tor') && !document.querySelector('#tray-tor .exit-flag'), 'private view exposed connection details');
    document.getElementById('activity-privacy').click();
    fixture.clientInfo.clients = { electrum: 0, sparrow: 0, other: 0 };
    fixture.torInfo.transport = { source: 'arti', state: 'ready', active: { onion: 1, unknown_exit: 0, exit_countries: {} } };
    await until(() => read('#connect-clients').includes('Sin sesiones Electrum') &&
      read('#wallet-tor').includes('.onion') && !document.querySelector('.exit-flag'), 'closed session or exit was retained');
    fixture.torInfo.transport.active.onion = 0;
    await until(() => read('#wallet-tor').includes('sin conexiones activas'), 'bootstrap alone counted as active Tor');
    fixture.torInfo.transport = { source: 'external_proxy', state: 'unobservable', active: {} };
    await until(() => read('#wallet-tor').includes('Tor sin verificar'), 'external proxy shown as verified Tor');
    assert(!read('#system').includes('sin --data-dir'), 'failed first disk read appeared to mean storage is off');
    fixture.disk = 'ok';
    await until(() => read('#system').includes(fixture.dir) && !diskNotice(), 'disk panel did not recover');

    fixture.activityFails = true;
    advance(12, '7');
    await until(() => /no se pudo cargar/i.test(read('#activity-status')) && watchVisible('7'),
      'activity list failure hid or stalled a newly reached confirmation watch');
    fixture.activityFails = false;
    await until(() => updated(12, '7') && !read('#activity-status'), 'activity did not recover with its watch intact');

    fixture.disk = 'error';
    advance(22, '2');
    await until(() => updated(22, '2') && /última lectura válida/i.test(diskNotice()), 'cached disk failure blocked updates');
    assert(read('#system').includes(fixture.dir), 'same-network last valid disk read disappeared');

    fixture.disk = 'ok';
    await until(() => !diskNotice(), 'disk panel kept its warning after recovery');
    fixture.disk = 'timeout';
    advance(23, '6');
    await until(() => updated(23, '6'), 'timeout held up independent panels');
    await until(() => fixture.diskTimeouts > 0 && /última lectura válida/i.test(diskNotice()), 'timed-out disk read had no notice');
    Object.assign(fixture, { disk: 'ok', dir: 'disk-profile-signet-recovered' });
    await until(() => read('#system').includes(fixture.dir) && !diskNotice(), 'timed-out disk read did not retry');

    fixture.disk = 'hold';
    advance(33, '3');
    await until(() => fixture.pending.length && updated(33, '3'), 'pending disk read blocked activity or peers');
    advance(44, '4');
    await until(() => updated(44, '4'), 'a silent disk read stalled the following poll');

    Object.assign(fixture, { network: 'mainnet', disk: 'error' });
    advance(55, '5');
    await until(() => read('#activity-network').includes('mainnet') && updated(55, '5') &&
      /sin datos disponibles/i.test(diskNotice()), 'new network did not discard old data');
    assert(!read('#system').includes('disk-profile-signet'), 'previous network disk data leaked');
    release();
    await delay(100);
    assert(!read('#system').includes('disk-profile-signet') && updated(55, '5'), 'late response restored old network data');

    Object.assign(fixture, { disk: 'ok', dir: 'disk-profile-mainnet' });
    await until(() => read('#system').includes(fixture.dir) && !diskNotice(), 'new network disk recovery failed');
    fixture.disk = 'hold';
    await until(() => fixture.pending.length, 'no in-flight read before lock');
    fixture.locked = true;
    await until(() => document.getElementById('lock').classList.contains('on'), 'lock was blocked by a pending disk read');
    release();
    await delay(100);
    assert(!read('#system').includes('disk-profile-mainnet'), 'lock left previous disk data in the DOM');
    assert(!document.querySelector('#activity-list button, #watch-list button') &&
      document.getElementById('watch-notice').hidden, 'locked screen retained activity or watches');
    assert(!fixture.browserError, fixture.browserError);
    location.assign('/layouts');
  } catch (error) {
    navigator.sendBeacon('/result', 'FAIL ' + error.message);
  }
}

// Drive the real app and dialogs in a same-origin, resizable viewport.
// The parent document survives reloading the app, like restarting the webview.
async function runLayoutChecks() {
  const frame = document.querySelector('iframe');
  const app = () => frame.contentWindow;
  const doc = () => frame.contentDocument;
  const element = selector => doc().querySelector(selector);
  const root = () => doc().documentElement;
  const amount = () => element('#wallet-overview-amount')?.textContent;
  const labels = new Map([
    ['original', 'Actual'], ['wallets-first', 'Carteras primero'],
    ['classic-terminal', 'Terminal clásica'], ['node-monitor', 'Monitor de nodo'],
  ]);
  function assert(ok, message) { if (!ok) throw Error(message); }
  async function until(check, message) {
    const start = performance.now();
    let recentNotice = '';
    while (!check()) {
      assert(!app().fixture?.browserError, app().fixture?.browserError);
      recentNotice = element('#toasts')?.textContent || recentNotice;
      assert(performance.now() - start < 7000, message + ' (Nido: ' +
        (element('#tray-status')?.textContent || 'loading') + ', ' + (recentNotice || 'no notice') + ')');
      await new Promise(resolve => setTimeout(resolve, 25));
    }
  }
  function shortcut(key) {
    const win = app();
    doc().dispatchEvent(new win.KeyboardEvent('keydown', { key, bubbles: true }));
  }
  async function choose(layout, opener = '#layout-open') {
    const button = element(opener);
    button.focus();
    button.click();
    const options = [...doc().querySelectorAll('#pick-options button')];
    assert(options.length === labels.size, 'missing layout option');
    const option = options.find(item => item.textContent.replace(/^✓ /, '') === labels.get(layout));
    assert(option, 'unrecognized option for ' + layout);
    option.click();
    await until(() => root().dataset.layout === layout, 'layout not applied: ' + layout);
    assert(doc().activeElement === button, 'layout dialog lost the invoking control');
  }
  try {
    frame.src = '/layout-app#1';
    await until(() => amount()?.replace(/\D/g, '') === '842500', 'missing portfolio balance');
    assert(root().dataset.layout === 'original', 'an existing profile must start with the original layout');
    const edit = [...doc().querySelectorAll('#detail button')].find(button => button.textContent.includes('renombrar'));
    assert(edit, 'missing rename action');
    edit.focus();
    app().fixture.rpcAge = 33;
    await app().refresh();
    await until(() => element('#wallet-connections').textContent.includes('33 s'), 'RPC age was not refreshed');
    assert(doc().activeElement === edit && edit.isConnected, 'connection polling stole focus from wallet detail');
    element('#list tr:nth-child(2)').click();
    shortcut('t');
    const theme = root().dataset.theme;
    element('[data-ws="3"]').click();
    element('#choose-electrum').click();
    const key = element('#electrum-key');
    key.value = 'unfinished-example';
    for (const layout of ['wallets-first', 'classic-terminal', 'node-monitor', 'original']) {
      await choose(layout);
      assert(element('#ws3').classList.contains('on') && element('#choose-electrum').checked &&
        element('#electrum-key') === key && key.value === 'unfinished-example', 'layout lost the active form');
      assert(root().dataset.theme === theme && element('#list .sel')?.textContent.includes('Gastos'),
        'layout changed theme or selected wallet');
    }
    element('[data-ws="2"]').click();
    await choose('node-monitor', '#layout-settings');
    // Clear only the browser layout so that persistence here must come from the desktop setting.
    localStorage.removeItem('nido.layout');
    const previous = doc();
    app().location.reload();
    await until(() => doc() !== previous && root().dataset.layout === 'node-monitor' &&
      amount()?.replace(/\D/g, '') === '842500', 'desktop layout not restored after reload');
    assert(root().dataset.theme === theme, 'layout persistence overwrote the color theme');

    app().fixture.failSave = true;
    element('#layout-open').click();
    [...doc().querySelectorAll('#pick-options button')].find(b => b.textContent === 'Terminal clásica').click();
    await until(() => element('#toasts').textContent.includes('fixture storage failure'), 'layout save failure was hidden');
    assert(root().dataset.layout === 'node-monitor', 'failed save changed the live layout');
    app().fixture.failSave = false;

    element('[data-ws="1"]').click();
    shortcut('o');
    assert(amount() === '••••••', 'private mode exposed the aggregate balance');
    shortcut('o');
    assert(amount().replace(/\D/g, '') === '842500', 'unmasking lost the aggregate balance');
    app().fixture.walletReadFails = true;
    await until(() => amount() === '—', 'failed wallet read reported a current total');
    app().fixture.wallets = [];
    app().fixture.walletReadFails = false;
    await until(() => amount() === '0', 'confirmed empty portfolio did not show zero');

    // A standalone browser has its own layout preference, with no desktop RPC write.
    app().fixture.desktop = false;
    sessionStorage.setItem('fixture.standalone', '1');
    await until(() => app().document.querySelector('#tray-net').disabled, 'standalone response not applied');
    const writes = app().fixture.writes.length;
    for (const layout of labels.keys()) {
      await choose(layout);
      for (const width of [320, 760, 1200]) {
        frame.style.width = width + 'px';
        for (const space of [1, 2, 3, 4]) {
          element('[data-ws="' + space + '"]').click();
          assert(root().scrollWidth <= width + 1, 'horizontal page overflow in ' + layout + ' at ' + width);
          const panels = doc().querySelectorAll('#ws' + space + ' .win');
          for (const panel of panels) {
            const bounds = panel.getBoundingClientRect();
            assert(bounds.width > 0 && bounds.left >= -1 && bounds.right <= width + 1,
              'inaccessible panel in ' + layout + ' at ' + width);
          }
          const network = element('#tray-net').getBoundingClientRect();
          assert(network.width > 0 && network.right <= width + 1, 'network indicator is clipped');
        }
        if (layout === 'node-monitor') {
          const vertical = app().getComputedStyle(element('.bar')).flexDirection === 'column';
          assert(vertical === (width > 760), 'monitor navigation did not reflow');
        }
      }
    }
    assert(!app().fixture.browserError && app().fixture.writes.length === writes &&
      localStorage.getItem('nido.layout') === 'node-monitor', 'standalone layout failed to persist locally');
    const standalone = doc();
    app().location.reload();
    await until(() => doc() !== standalone && app().fixture?.desktop === false && root().dataset.layout === 'node-monitor' &&
      amount()?.replace(/\D/g, '') === '842500', 'standalone browser did not restore its saved layout');
    navigator.sendBeacon('/result', 'PASS');
  } catch (error) {
    navigator.sendBeacon('/result', 'FAIL ' + error.message + '\n' + (error.stack || ''));
  }
}

const browser = process.env.CHROME_BIN || [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
  join(process.env.ProgramFiles || '', 'Google/Chrome/Application/chrome.exe'),
].find(existsSync);
if (!browser) throw Error('Set CHROME_BIN to a Chrome or Chromium executable');
const dir = mkdtempSync(join(tmpdir(), 'nido-test-panels-'));
const original = readFileSync(new URL('../src/ui/index.html', import.meta.url), 'utf8');
const inject = (fn) => '<script>(' + fn.toString() + ')()</script>';
const fixturePage = original.replace('<head>', () => '<head>' + inject(installRpcFixture));
const page = fixturePage.replace('</body>', () => inject(runChecks) + '</body>');
let done;
const result = new Promise((resolve) => { done = resolve; });
const server = createServer(async (request, response) => {
  if (request.method === 'GET' && ['/', '/layout-app', '/layouts'].includes(request.url)) {
    response.setHeader('Content-Type', 'text/html; charset=utf-8');
    if (request.url === '/layouts') response.end('<!doctype html><iframe title="Nido" style="border:0;width:1200px;height:800px"></iframe>' + inject(runLayoutChecks));
    else response.end(request.url === '/layout-app' ? fixturePage : page);
  } else if (request.method === 'POST' && request.url === '/result') {
    let message = '';
    for await (const chunk of request) message += chunk;
    response.end();
    done(message);
  } else {
    response.writeHead(404).end();
  }
});
let chrome;
let timer;
try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  chrome = spawn(browser, ['--headless', '--disable-background-networking', '--disable-extensions',
    '--disable-component-update', '--no-first-run', '--disable-gpu', '--user-data-dir=' + dir,
    'http://127.0.0.1:' + server.address().port + (process.argv.includes('--layouts') ? '/layouts' : '/#4')], { stdio: 'ignore' });
  chrome.on('error', (error) => done(error.message));
  chrome.on('exit', (code) => done('Chrome exited early (' + code + ')'));
  timer = setTimeout(() => done('Timed out waiting for the page'), 90000);
  const message = await result;
  if (message !== 'PASS') throw Error(message);
  if (!process.argv.includes('--layouts')) console.log('PASS dashboard panel errors, slow reads, recovery, network switching, lock and late responses');
  console.log('PASS four hot layouts, persistence, focus, wallet state, balance privacy and responsive navigation');
} finally {
  clearTimeout(timer);
  if (chrome?.pid && chrome.exitCode === null && chrome.signalCode === null) {
    const exited = once(chrome, 'exit');
    chrome.kill();
    await exited;
  }
  server.closeAllConnections();
  server.close();
  rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
}
