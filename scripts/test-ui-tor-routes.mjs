// Run with Node and Chrome/Chromium. CHROME_BIN can select a different browser binary.
// Exercise the real page against a loopback RPC fixture; all external loads are blocked and reported.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

async function testInBrowser() {
  const node = id => document.getElementById(id);
  const status = () => node('wallet-tor').textContent;
  const count = id => node(id).querySelectorAll('.exit-flag').length;
  const trayLabel = () => [node('tray-tor').title, node('tray-tor').getAttribute('aria-label')].join(' ');
  function assert(ok, message) {
    if (!ok) throw Error(message + ' (wallet: ' + status() + ', tray: ' + trayLabel() + ')');
  }
  const route = (exit_countries = {}, onion = 0, unknown_exit = 0) =>
    ({ source: 'arti', state: 'ready', active: { exit_countries, onion, unknown_exit } });
  async function update(transport, options = {}) {
    await fetch('/fixture', { method: 'POST', body: JSON.stringify({ transport, ...options }) });
    await window.refresh();
  }
  try {
    await update(route({ DE: 2 }));
    assert(count('wallet-tor') === 1 && count('tray-tor') === 1 && status().includes('Alemania') &&
      trayLabel().includes('Alemania'), 'two streams in Germany should show one named flag');
    const flag = node('wallet-tor').querySelector('.exit-flag');
    assert(getComputedStyle(flag).backgroundImage.includes('/exit-flags.png'), 'country icon did not use the local atlas');
    await update(route({ DE: 1, FR: 1, BR: 1 }, 1, 1));
    assert(count('wallet-tor') === 3 && count('node-tor') === 3 && count('tray-tor') === 2 &&
      ['Alemania', 'Francia', 'Brasil'].every(name => status().includes(name) && trayLabel().includes(name)),
    'simultaneous exit countries were missing or truncated in accessible text');
    assert(status().includes('.onion') && status().includes('sin país'), 'mixed routes lost an onion or unidentified exit');

    node('activity-privacy').click();
    assert(!document.querySelector('.exit-flag') && !status() && !node('node-tor').textContent &&
      !/Alemania|Francia|Brasil/.test(trayLabel()), 'private view retained geography');
    node('activity-privacy').click();
    assert(count('wallet-tor') === 3, 'leaving private view did not restore the live routes');
    await update(route({}, 1));
    assert(!document.querySelector('.exit-flag') && status().includes('.onion') && status().includes('sin relé de salida'),
      'onion connections do not have exit relays');
    await update(route());
    assert(status().includes('sin conexiones activas'), 'a ready client without open streams appeared connected');
    await update({ source: 'external_proxy', state: 'unobservable', active: {} });
    assert(status().includes('sin verificar') && !document.querySelector('.exit-flag'), 'external proxy reported a known route');
    for (const [source, state, label] of [['arti', 'starting', 'Conectando a Tor'],
      ['arti', 'failed', 'Tor no disponible'], ['off', 'off', 'Tor desactivado']]) {
      await update({ source, state, active: {} });
      assert(status().includes(label) && !document.querySelector('.exit-flag'), 'incorrect Tor state ' + state);
    }

    await update(route({ FR: 1 }), { language: 'en' });
    assert(status().includes('France') && trayLabel().includes('France'), 'English country name unavailable');
    await update(route({ FR: 1 }), { locked: true });
    assert(!document.querySelector('.exit-flag') && !/France/.test(trayLabel()) && !status(), 'lock retained the route');
    await update(route({ DE: 1 }));
    assert(status().includes('Alemania'), 'unlock did not restore the current route');
    await update(null, { offline: true });
    assert(!document.querySelector('.exit-flag') && !trayLabel().includes('Alemania') && !status().includes('Alemania'),
      'loss of RPC left a previous country visible');
    await update(route({ DE: 1 }));
    assert(count('wallet-tor') === 1, 'reconnecting did not restore the live sampling');
    await fetch('/fixture', { method: 'POST', body: JSON.stringify({ stalled: true }) });
    void window.refresh();
    const deadline = performance.now() + 25_000;
    while (count('wallet-tor') && performance.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert(!document.querySelector('.exit-flag') && status().includes('sin verificar'), 'a stalled RPC kept old flags indefinitely');
    navigator.sendBeacon('/result', 'PASS');
  } catch (err) {
    navigator.sendBeacon('/result', String(err.message || err) + '\n' + (err.stack || ''));
  }
}

const assets = new URL('../src/ui/', import.meta.url);
const html = readFileSync(new URL('index.html', assets), 'utf8').replace('</body>',
  () => '<script>(' + testInBrowser.toString() + ')()</script></body>');
const images = new Set(['/logo.png', '/logo-vacio.png', '/favicon.png', '/exit-flags.png']);
const results = {
  getblockchaininfo: { chain: 'signet', blocks: 123, header_status: 'synced' }, getscanstatus: [], uptime: 4,
  getpeerstatus: { connected: 1, known: 1, filter_peers: 1 }, getfilterstoreinfo: { available: false },
  getdiskusage: { bytes: 0 }, getdownloadinfo: { bytes: 0 }, getrpcauth: { user: 'test', password: 'test' },
};
let fixture = {}, sawAtlas = false, finish;
const result = new Promise(resolve => { finish = resolve; });
const server = createServer(async (req, res) => {
  if (req.method === 'GET' && req.url === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy':
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; report-uri /blocked" }).end(html);
  } else if (req.method === 'GET' && images.has(req.url)) {
    if (req.url === '/exit-flags.png') sawAtlas = true;
    res.writeHead(200, { 'Content-Type': 'image/png' }).end(readFileSync(new URL(req.url.slice(1), assets)));
  } else if (req.method === 'POST') {
    let body = '';
    for await (const chunk of req) body += chunk;
    if (req.url === '/blocked') { res.end(); finish('Unexpected resource request: ' + body); return; }
    if (req.url === '/result') { res.end(); finish(body); return; }
    if (req.url === '/fixture') { fixture = JSON.parse(body); res.end(); return; }
    if (req.url !== '/') { res.writeHead(404).end(); finish('Unexpected request to ' + req.url); return; }
    const { method, id } = JSON.parse(body);
    if (fixture.stalled && method === 'getappinfo') return;
    if (fixture.offline) { res.writeHead(503).end(); return; }
    const transport = fixture.transport;
    const value = method === 'getappinfo' ? {
      version: 'test', network: 'signet', language: fixture.language || 'es', locked: !!fixture.locked,
      tor: { chosen: true, level: transport?.source === 'external_proxy' ? 'proxy' : 'all',
        enabled: transport?.source === 'arti', state: transport?.state, transport },
    } : results[method];
    if (value === undefined) { res.writeHead(400).end(); finish('Unexpected RPC: ' + method); return; }
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ id, result: value }));
  } else {
    res.writeHead(404).end();
    finish('Unexpected request to ' + req.url);
  }
});
const browser = process.env.CHROME_BIN || [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome',
  '/usr/bin/chromium', '/usr/bin/chromium-browser',
  join(process.env.ProgramFiles || '', 'Google/Chrome/Application/chrome.exe'),
].find(existsSync);
if (!browser) throw Error('Set CHROME_BIN to a Chrome or Chromium executable');
const profile = mkdtempSync(join(tmpdir(), 'nido-test-tor-ui-'));
let chrome, timer;
try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  chrome = spawn(browser, ['--headless', '--disable-background-networking', '--disable-extensions', '--no-first-run',
    '--disable-gpu', '--window-size=1250,800', '--user-data-dir=' + profile,
    'http://127.0.0.1:' + server.address().port + '/'], { stdio: 'ignore' });
  chrome.on('error', e => finish(e.message));
  chrome.on('exit', () => finish('Browser exited before reporting results'));
  timer = setTimeout(() => finish('Timed out waiting for the browser'), 45_000);
  const outcome = await result;
  if (outcome !== 'PASS' || !sawAtlas) throw Error(outcome !== 'PASS' ? outcome : 'Atlas was never requested');
  console.log('PASS active Tor exits, onion, external proxy, privacy, lock, RPC loss and same-origin resources');
} finally {
  clearTimeout(timer);
  if (chrome?.pid && chrome.exitCode === null && chrome.signalCode === null) {
    const exited = once(chrome, 'exit');
    chrome.kill();
    await exited;
  }
  server.closeAllConnections();
  server.close();
  rmSync(profile, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
}
