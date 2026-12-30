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
  const torFlags = () => count('wallet-tor') + count('node-tor') + count('tray-tor');
  const peerFlags = () => count('summary') + count('peers');
  const peerSprite = id => getComputedStyle(node(id).querySelector('.exit-flag')).backgroundPosition;
  const trayLabel = () => [node('tray-tor').title, node('tray-tor').getAttribute('aria-label')].join(' ');
  function assert(ok, message) {
    if (!ok) throw Error(message + ' (wallet: ' + status() + ', tray: ' + trayLabel() + ')');
  }
  function assertPeerCountry(country) {
    for (const id of ['summary', 'peers']) {
      const flags = node(id).querySelectorAll('.exit-flag');
      assert(flags.length === 1 && flags[0].getAttribute('aria-label') === country &&
        flags[0].getAttribute('aria-hidden') !== 'true', 'expected one accessible peer flag for ' + country + ' in #' + id);
    }
  }
  const route = (exit_countries = {}, onion = 0, unknown_exit = 0) =>
    ({ source: 'arti', state: 'ready', active: { exit_countries, onion, unknown_exit } });
  async function update(transport, options = {}) {
    await fetch('/fixture', { method: 'POST', body: JSON.stringify({ transport, ...options }) });
    await window.refresh();
  }
  try {
    await update(route({ DE: 2 }));
    const chain={blocks:100,header_status:'synced'};
    const filters={from:0,tip:null,progress:{phase:'headers',height:82,elapsed_secs:120,idle_secs:1,bytes_per_sec:0}};
    const progress=(blocked=false)=>filterProgress(filters,chain,blocked).textContent;
    assert(progress().includes('cabeceras de bloques · 82') && progress().includes('2 min') && !progress().includes('%'), 'header progress');
    filters.progress.phase='filter_headers';
    assert(progress().includes('cabeceras de filtros') && !progress().includes('B/s'), 'filter header phase');
    filters.progress.phase='writing';filters.progress.bytes_per_sec=2000;filters.tip=25;
    assert(progress().includes('génesis') && progress().includes('25 %') && progress().includes('2 KB/s'),'stored rate');
    assert(progress(true).includes('VPN') && !progress(true).includes('KB/s'),'paused activity');
    filters.tip=100;filters.progress.idle_secs=64;
    assert(!progress().includes('al día') && progress().includes('Sin avance'),'unverified tip');
    filters.progress.phase='synced';
    assert(progress().includes('al día') && !progress().includes('Sin avance'),'verified tip');
    const explorer = node('ws').querySelector('[data-ws="6"]');
    assert(!explorer.hidden && document.title.includes('NIDO ++'), 'Explorer missing by default');
    node('mode17').click();
    assert(explorer.hidden, 'explicit basic preference ignored');
    node('mode17').click();
    assert(!explorer.hidden, 'advanced tools unavailable');
    explorer.click();
    node('mode17').click();
    assert(explorer.hidden && node('screen-name').textContent === 'Resumen', 'return to basic failed');
    node('ws').querySelector('[data-ws="3"]').click();
    assert(node('screen-name').textContent === 'Conexiones' && node('bar-version').textContent === 'v1.8.2',
      'sidebar title or application version missing');
    assert(node('bar-date').textContent==='01/01/2026' && node('bar-build').textContent.includes('00:00:00 UTC · abc12345') &&
      document.querySelector('#welcome .build-info').textContent.includes('v1.8.2'), 'build metadata missing');
    assert(node('status-rpc').textContent.includes('RPC reciente') && node('status-rpc').textContent.includes('7 s') &&
      node('status-bolt').textContent.includes('1 sesión') && node('status-tor').querySelector('.ok') &&
      node('status-vpn').querySelector('.ok'), 'live application indicators missing');
    assert(!node('electrum-pair').open, 'a paired user was asked to pair again');
    const close = {at:Math.floor(Date.now()/1000), seconds:65, pending:3, scanning:true};
    await update(route({DE:2}),{close});
    assert(node('electrum-close').textContent.includes('Pendientes · 3') && node('electrum-close').textContent.includes('1 min'), 'missing close summary');
    window.togglePrivate();
    assert(node('electrum-close').hidden && !node('electrum-close').textContent, 'private close summary');
    window.togglePrivate();
    await update(route({DE:2}),{close:{...close,at:close.at-601}});
    assert(node('electrum-close').hidden, 'expired close summary');
    const accounts = () => [...node('electrum-accounts').querySelectorAll('article')];
    await update(route({ DE: 2 }), { multiple: true });
    assert(accounts().length === 2 && accounts()[0].textContent.includes('Personal') &&
      accounts()[1].textContent.includes('Ahorro') && accounts()[1].querySelector('progress').value === 32 &&
      node('electrum-pair-title').textContent === 'Añadir otra cartera', 'wrong paired wallets or scan');
    node('electrum-pair').open = true;
    await update(route({ DE: 2 }), { multiple: true, duplicate: true });
    node('electrum-key').value = 'tpub' + '1'.repeat(107);
    await node('electrum-form').onsubmit({ preventDefault() {} });
    assert(node('electrum-result').textContent.includes('ya está emparejada') && node('electrum-import').disabled && !node('electrum-key').value,'duplicate pairing');
    await update(route({ DE: 2 }), { multiple: true });
    await node('connect-start').onclick();
    assert(node('electrum-first').textContent === 'fixture-address' && node('electrum-import').disabled &&
      !node('connect-code').value && node('connect-help').hidden, 'Connect must clear the code and require confirmation');
    node('electrum-label').value = 'Viajes';
    node('electrum-key').value = 'xpub' + '1'.repeat(107);
    await node('electrum-form').onsubmit({ preventDefault() {} });
    assert(node('electrum-result').textContent.includes('Revisa la red') && !node('electrum-first').textContent, 'wrong network accepted');
    node('electrum-key').value = 'tpub'  + '1'.repeat(107);
    await node('electrum-form').onsubmit({ preventDefault() {} });
    assert(node('electrum-first').textContent === 'fixture-address' && node('electrum-import').disabled,
      'pairing enabled without confirmation');
    window.refresh.lastSample = Date.now()-16000;
    window.dispatchEvent(new Event('focus'));
    assert(node('electrum-first').textContent === 'fixture-address','focus lost pairing preview');
    await window.refresh();
    node('electrum-match').click();
    assert(!node('electrum-import').disabled, 'confirmation did not enable enrollment');
    await node('electrum-import').onclick();
    await window.refresh();
    assert(accounts().length === 3 && accounts()[2].textContent.includes('Viajes') &&
      !node('electrum-pair').open && !node('electrum-key').value && !node('electrum-match').checked,
      'additional pairing lost accounts, label or secure reset');
    window.togglePrivate();
    assert(!accounts().length && !node('electrum-panel').innerHTML.includes('Viajes') &&
      node('show-pass').disabled && !node('rpc-user').textContent.includes('test'),
      'private view exposed enrollment or RPC details');
    window.togglePrivate();
    accounts()[1].querySelector('button').click();
    assert(node('detail').textContent.includes('Ahorro'), 'clicked scan opened the wrong wallet');
    node('ws').querySelector('[data-ws="3"]').click();
    await update(route({ DE: 2 }), { multiple: true, language: 'en' });
    assert(node('electrum-pair-title').textContent === 'Add another wallet' &&
      accounts()[0].textContent.includes('View scan'), 'paired accounts not translated');
    node('electrum-pair').open = true;
    await update(route({ DE: 2 }), { clients: { rpc_age_secs: 60, electrum_pending: 1 } });
    assert(node('electrum-pair').open && node('status-bolt').textContent.includes('Consultas en espera') &&
      node('status-rpc').textContent.includes('RPC inactivo'), 'paused session or stale activity shown as current');
    await update(route({ DE: 2 }), { multiple: true, complete: true, clients: { electrum_pending: 30 } });
    assert(node('status-bolt').textContent.includes('cuentas emparejadas y sus rangos'), 'missing coverage warning');
    pendingSince = performance.now()-31000;
    renderElectrum();
    assert(node('status-bolt').textContent.includes('30') && node('status-bolt').textContent.includes('agotó el plazo'), 'extended wait missing');
    window.togglePrivate();
    assert(pendingSince === null && !node('status-bolt').textContent.includes('agotó el plazo'), 'pending duration leaked');
    window.togglePrivate();
    await update(route({ DE: 2 }), { multiple: true, clients: { electrum_pending: 30 } });
    assert(!node('status-bolt').textContent.includes('sus rangos'), 'normal scan misreported as unpaired');
    await update(route({ DE: 2 }), { clients: { rpc_age_secs: null, electrum_paired: false } });
    assert(node('status-rpc').textContent.includes('Sin actividad') && node('status-bolt').textContent.includes('Sin emparejar') &&
      node('electrum-pair').open, 'missing pairing was not clearly reported');
    await update(route({ DE: 2 }), { disabled: true });
    assert(node('status-bolt').textContent.includes('Desactivado') && node('electrum-details').hidden, 'disabled bridge shown as active');
    await update(route({ DE: 2 }), { clients: { electrum_sessions: 0 } });
    assert(node('status-bolt').textContent.includes('Sin sesiones'), 'a server port was counted as a session');
    assert(window.describe({state:'scanning', progress:.9986, height:9986, tip:10000, blocks_pending:1}).short === '99,86 %',
      'filter progress rounded to 100 before completion');
    node('ws').querySelector('[data-ws="2"]').click();
    assertPeerCountry('Francia');
    const chainPanel = node('ws2').querySelector('[data-win="chain"]');
    const peerPanel = node('ws2').querySelector('[data-win="peers"]');
    assert(chainPanel.clientWidth > peerPanel.clientWidth, 'blockchain panel must be wider than network peers on desktop');
    const firstFlag = node('peers').querySelector('.exit-flag');
    const bounds = firstFlag.getBoundingClientRect();
    assert(bounds.width > 0 && bounds.height > 0 &&
      document.elementFromPoint(bounds.left + 1, bounds.top + 1) === firstFlag &&
      document.elementFromPoint(bounds.right - 1, bounds.bottom - 1) === firstFlag,
      'first peer flag must be fully visible without scrolling the node panel');
    node('setting-disk').querySelector('summary').click();
    await update(route({ DE: 2 }), { wallet: true });
    assert(node('setting-disk').open, 'the refresh collapsed an open settings section');
    node('ws').querySelector('[data-ws="1"]').click();
    const rescan = node('detail').querySelector('button.rescan');
    assert(rescan && rescan.firstChild.textContent === 'Reescanear todo' &&
      rescan.querySelector('kbd').textContent === 'R' && rescan.getAttribute('aria-keyshortcuts') === 'R',
      'rescan shortcut is not a separate keycap');
    assert(node('tray-peers').textContent === '2', 'missing initial peer count');
    const frenchSprite = peerSprite('peers');
    assert(peerSprite('summary') === frenchSprite, 'summary and peer list show different flags');
    await update(route({ DE: 2 }), { peerCountry: 'JP' });
    assertPeerCountry('Japón');
    assert(peerSprite('peers') !== frenchSprite && peerSprite('summary') === peerSprite('peers'),
      'changing country must also update both flag images');
    assert(node('tray-peers').textContent === '2', 'changing country changed the connection count');
    assert(count('wallet-tor') === 1 && count('tray-tor') === 1 && status().includes('Alemania') &&
      trayLabel().includes('Alemania'), 'two streams in Germany should show one named flag');
    assert(node('node-vpn').textContent.includes('Proton VPN conectado') &&
      node('node-vpn').textContent.includes('Tor activo y tráfico TCP de NIDO ++ por Proton VPN') &&
      node('peers').textContent.includes('por Proton VPN'), 'verified Proton routes were not shown');
    await update(route({ DE: 2 }), { vpn: { state: 'connected', tunnel: 1, outside: 1, unknown: 0 } });
    assert(node('status-vpn').querySelector('.bad'), 'traffic outside tunnel did not raise an alert');
    assert(node('node-vpn').textContent.includes('fuera del túnel') &&
      node('node-vpn').textContent.includes('Ruta de Tor sin verificar'), 'mixed routes incorrectly confirmed Tor coverage');
    await update(route({ DE: 2 }), { vpn: { state: 'disconnected' } });
    assert(node('node-vpn').textContent.includes('Proton VPN desconectado') &&
      !node('peers').textContent.includes('por Proton VPN'), 'VPN disconnect kept a verified route visible');
    await update(route({ DE: 2 }));
    const flag = node('wallet-tor').querySelector('.exit-flag');
    assert(getComputedStyle(flag).backgroundImage.includes('/exit-flags.png'), 'country icon did not use the local atlas');
    await update(route({ DE: 1, FR: 1, BR: 1 }, 1, 1));
    assert(count('wallet-tor') === 3 && count('node-tor') === 3 && count('tray-tor') === 2 &&
      ['Alemania', 'Francia', 'Brasil'].every(name => status().includes(name) && trayLabel().includes(name)),
    'simultaneous exit countries were missing or truncated in accessible text');
    assert(status().includes('.onion') && status().includes('sin país'), 'mixed routes lost an onion or unidentified exit');

    node('activity-privacy').click();
    assert(!torFlags() && !peerFlags() && !status() && !node('node-tor').textContent &&
      !/Alemania|Francia|Brasil/.test(trayLabel()), 'private view retained geography');
    node('activity-privacy').click();
    assert(count('wallet-tor') === 3, 'leaving private view did not restore the flags');
    assertPeerCountry('Francia');
    await update(route({}, 1));
    assert(!torFlags() && status().includes('.onion') && status().includes('sin relé de salida'),
      'onion connections do not have exit relays');
    await update(route());
    assert(status().includes('sin conexiones activas'), 'a ready client without open streams appeared connected');
    await update({ source: 'external_proxy', state: 'unobservable', active: {} });
    assert(status().includes('sin verificar') && !torFlags(), 'external proxy reported a known route');
    for (const [source, state, label] of [['arti', 'starting', 'Conectando a Tor'],
      ['arti', 'failed', 'Tor no disponible'], ['off', 'off', 'Tor desactivado']]) {
      await update({ source, state, active: {} });
      assert(status().includes(label) && !torFlags(), 'incorrect Tor state ' + state);
      assertPeerCountry('Francia');
    }

    await update(route({ FR: 1 }), { language: 'en', peerCountry: 'JP' });
    assertPeerCountry('Japan');
    assert(node('status-bolt').textContent.includes('1 session') && node('status-rpc').textContent.includes('Recent RPC'),
      'English connection states unavailable');
    assert(status().includes('France') && trayLabel().includes('France'), 'English country name unavailable');
    await update(route({ FR: 1 }), { locked: true });
    assert(!torFlags() && !peerFlags() && !/France/.test(trayLabel()) && !status(), 'lock retained the route or peer countries');
    await update(route({ DE: 1 }));
    assert(status().includes('Alemania'), 'unlock did not restore the current route');
    assertPeerCountry('Francia');
    await update(route({ DE: 1 }), { disconnected: true });
    assert(node('tray-peers').textContent === '0' && !peerFlags() && count('wallet-tor') === 1,
      'disconnecting all peers must clear only peer countries');
    await update(route({ DE: 1 }));
    assertPeerCountry('Francia');
    await update(route({ DE: 1 }), { peerFailure: true });
    assert(!peerFlags(), 'getpeerstatus failure retained peer flags');
    await update(route({ DE: 1 }));
    assertPeerCountry('Francia');
    await update(null, { offline: true });
    assert(!node('connections').querySelector('.ok'), 'RPC loss left green connections');
    assert(!torFlags() && !peerFlags() && !trayLabel().includes('Alemania') && !status().includes('Alemania'),
      'loss of RPC left a previous country visible');
    await update(route({ DE: 1 }));
    assert(count('wallet-tor') === 1, 'reconnecting did not restore the live sampling');
    assertPeerCountry('Francia');
    await fetch('/fixture', { method: 'POST', body: JSON.stringify({ stalled: true }) });
    void window.refresh();
    const deadline = performance.now() + 25_000;
    while ((torFlags() || peerFlags() || node('connections').querySelector('.ok')) && performance.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert(!torFlags() && !peerFlags() && status().includes('sin verificar'), 'a stalled RPC kept old flags indefinitely');
    assert(!node('connections').querySelector('.ok') && node('tray-status').textContent === 'Sin respuesta', 'stalled RPC retained green indicators');
    await fetch('/fixture', {method:'POST', body:JSON.stringify({transport:route({DE:1})})});
    window.dispatchEvent(new Event('nido-resume'));
    const until = performance.now() + 2500;
    while (!peerFlags() && performance.now()<until) await new Promise(resolve=>setTimeout(resolve,50));
    assertPeerCountry('Francia');
    const box = document.createElement('div');
    view.app.switchable = view.app.supervised = true;
    node('config-save').open = true;
    offerDisplayImport(box, 'bad', 99, backupTicket12);
    assert(!box.childElementCount,'invalid preferences offered');
    offerDisplayImport(box, 'en', 1.2, backupTicket12);
    const buttons = box.querySelectorAll('button');
    assert(buttons.length === 2, 'missing display choices');
    const original = window.rpc, calls = [];
    window.rpc = async (method,params) => { calls.push([method,...params]); };
    await buttons[1].onclick();
    clearBackup12();
    await buttons[0].onclick();
    window.rpc = original;
    assert(JSON.stringify(calls) === '[["setzoom",1.2]]', 'stale or unrequested preference applied');
    const originalAsk=window.ask, exits=[];
    window.ask=async()=>true;
    window.rpc=async method=>{exits.push(method);};
    view.app.coordinated_quit=true;
    await stopNido();
    await stopNido(true);
    window.rpc=original;
    window.ask=originalAsk;
    assert(exits.join(',')==='nidoquit,stop','emergency and coordinated quit mixed');
    navigator.sendBeacon('/result', 'PASS');
  } catch (err) {
    navigator.sendBeacon('/result', String(err.message || err) + '\n' + (err.stack || ''));
  }
}

const assets = new URL('../src/ui/', import.meta.url);
const html = readFileSync(new URL('index.html', assets), 'utf8').replace('</body>',
  () => '<script>(' + testInBrowser.toString() + ')()</script></body>');
const images = new Set(['/logo.png', '/logo-vacio.png', '/favicon.png', '/exit-flags.png']);
const results = { gettransactionactivity: {events: []},
  getblockchaininfo: { chain: 'signet', blocks: 123, header_status: 'synced' }, getscanstatus: [], uptime: 4,
  getfilterstoreinfo: { available: false },
  getdiskusage: { bytes: 0 }, getdownloadinfo: { bytes: 0 }, getrpcauth: { user: 'test', password: 'test' },
};
function peerStatus({ peerCountry = 'FR', disconnected, vpn }) {
  const connections = disconnected ? [] : [
    { address: '203.0.113.1', country: peerCountry, filters: true, vpn_route: 'tunnel' },
    { address: '192.168.1.1', country: null },
  ];
  return {
    connected: connections.length, known: 2, filter_peers: connections.filter(peer => peer.filters).length, connections,
    vpn: vpn || { state: 'connected', tunnel: connections.length, outside: 0, unknown: 0 },
  };
}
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
    const { method, id, params } = JSON.parse(body);
    if (fixture.multiple) {
      const row = { type: 'p2wpkh', state: 'synced', tip: 123, balance_sat: 0, txs: 0, electrum: true };
      if (method === 'getscanstatus') {
        const result = [
          { ...row, wallet: 'personal', name: 'Personal', account: 0, first_address: fixture.duplicate ? 'fixture-address' : null },
          { ...row, wallet: 'core', name: 'Sparrow', electrum: false },
          { ...row, wallet: 'savings', name: 'Ahorro', account: 1, state: fixture.complete ? 'synced' : 'scanning', progress: 0.32, height: 40 },
        ];
        if (fixture.added) result.push({ ...row, wallet: 'third', name: fixture.added });
        res.end(JSON.stringify({ id, result }));
        return;
      }
      if (method === 'nidoconnect') {
        const result = params[0] === 'begin' ? [55555, 'synthetic'] : ['tpub' + '1'.repeat(107), 'p2pkh'];
        res.end(JSON.stringify({id, result}));
        return;
      }
      if (method === 'previewelectrumaccount') {
        res.end(JSON.stringify({ id, result: { network: 'signet', type: 'p2pkh', index: 0, address: 'fixture-address' } }));
        return;
      }
      if (method === 'importelectrumaccount') {
        fixture.added = 'New';
        res.end(JSON.stringify({ id, result: { id: 'third', can_name: true } }));
        return;
      }
      if (method === 'setwalletname' && params[0] === 'third') {
        fixture.added = params[1];
        res.end(JSON.stringify({ id, result: { name: params[1] } }));
        return;
      }
    }
    if (fixture.stalled && method === 'getappinfo') return;
    if (fixture.offline || (fixture.peerFailure && method === 'getpeerstatus')) { res.writeHead(503).end(); return; }
    const transport = fixture.transport;
    const value = method === 'getappinfo' ? {
      version: '1.8.2', built_at:'1767225600', revision:'abc12345', electrum_close: fixture.close, electrum: {enabled: !fixture.disabled, port: 60607},
      clients: {rpc_age_secs: 7, electrum_sessions: 1, electrum_pending: 0, electrum_paired: true, ...fixture.clients},
      network: 'signet', language: fixture.language || 'es', locked: !!fixture.locked,
      tor: { chosen: true, level: transport?.source === 'external_proxy' ? 'proxy' : 'all',
        enabled: transport?.source === 'arti', state: transport?.state, transport },
    } : method === 'getpeerstatus' ? peerStatus(fixture)
      : method === 'getscanstatus' && fixture.wallet ? [{
          wallet: 'demo', name: 'default_wallet', type: 'p2wpkh', state: 'synced', start: 5, full_from: 0,
          tip: 123, balance_sat: 0, txs: 0,
        }] : results[method];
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
  console.log('PASS connection panel, Electrum pairing, scan precision, peer countries, node layout, active Tor exits, onion, external proxy, privacy, lock, RPC loss and same-origin resources');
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
