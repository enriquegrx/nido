// Run with Node and Chrome/Chromium. RPC responses, addresses and time are synthetic.
// The real UI runs from a temporary file with network access blocked by CSP.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

function fixture() {
  const peer = { address: '203.0.113.8', country: 'FR', filters: true, filters_per_second: 650 };
  const data = window.fixtureData = {
    getappinfo: { network: 'signet', language: 'es', locked: false, version: 'test' },
    getpeerstatus: { connected: 1, known: 25, filter_peers: 5, connections: [peer] },
    getdownloadinfo: { bytes: 1000000, rate: 0 },
    getblockchaininfo: { chain: 'signet', blocks: 243840, header_status: 'synced' },
    uptime: 60, getfilterstoreinfo: { available: false }, getdiskusage: { bytes: 0 },
    getrpcauth: { user: 'test', password: 'test' }, getscanstatus: []
  };
  window.calls = [];
  window.fetch = async (_, options) => {
    const { method } = JSON.parse(options.body);
    calls.push(method);
    if (!(method in data)) throw Error('Unexpected RPC ' + method);
    return { ok: true, json: async () => ({ result: structuredClone(data[method]) }) };
  };
}

async function exercise() {
  const assert = (ok, message) => { if (!ok) throw Error(message); };
  const { getappinfo: app, getpeerstatus: peers, getdownloadinfo: downloads } = fixtureData;
  const peer = peers.connections[0];
  const panel = $('peers');
  const plots = () => panel.querySelectorAll('svg[role=img]');
  const rows = () => panel.querySelectorAll('.peer-row');
  let now = Date.now();
  Date.now = () => now;
  async function step(bytes, rate, ms = 3000) {
    now += ms;
    downloads.bytes += bytes;
    downloads.rate = rate;
    await refresh();
  }
  try {
    setWorkspace(5);
    app.controls={minutes:5,autosleep:true,notifications:false,provider:"mullvad",vpn:true};
    app.tor={level:"all",transport:{state:"ready",source:"arti",active:{exit_countries:{CA:2}}}};
    app.clients={rpc_age_secs:8,electrum_sessions:1,electrum_paired:true};
    app.electrum={enabled:true,port:60607};
    app.encrypted=true;
    peers.vpn={provider:"mullvad",state:"connected",required:true,vpn_dns:true,outside:0,unknown:0,tunnel:2,sample_age_ms:3210};
    fixtureData.nidohealth={apps:{rpc:["Client01"],electrum:["Test02"]},vaults:{sparrow:true,electrum:false},
      peers:{[peer.address]:{up_secs:50,latency_ms:25,reconnects:1}},storage:{filters:100,headers:15,blocks:0,wallets:3,other:0,total:118}};
    await refresh(); await new Promise(resolve=>setTimeout(resolve,1)); await checkHealth12(true);
    assert($("d-world").querySelectorAll('g > g').length===2,'peers and Tor not distinct');
    $("d-tabs").querySelector('[data-layer=tor]').click();
    assert($('d-marks').childElementCount===1 && !$('d-flags').textContent.includes('FR'),'Tor filter');
    $("d-flags").firstElementChild.click(); $("d-in").click();
    assert($('d-sub').textContent.includes('Canadá') && $("d-world").getAttribute('viewBox').endsWith('440 188'),'map selection/zoom');
    assert($('d-quality').textContent.includes('25 ms') && $('d-total').textContent==='118 B', 'missing local diagnostics '+$('d-quality').textContent+' '+$('d-total').textContent+' '+dash.busy);
    await $('d-test').onclick();
    assert($('d-report').textContent.includes('Test02') && $('d-report').textContent.includes('Client01'),'named client sample');
    assert($('d-report').textContent.includes('No montada') && $('d-route').textContent.includes('DNS del túnel'),'missing vault or DNS');
    assert(!$("vpn-actions").hidden && $("vpn-enforce").hidden && $("vpn-sample").textContent.includes("3 s"),"missing VPN actions or sample age");
    peers.vpn.outside=1; await refresh();
    assert($('d-flow').textContent.includes('Fuera del túnel')&&$('d-report').textContent.includes('fuera del túnel'),'unreported external route');
    peers.vpn={state:'connected',required:false};
    await refresh();
    assert($('d-route').textContent.includes('sin verificar'),'unknown dns must not show verified');
    $('private-toggle').click();
    assert($("vpn-actions").hidden && !$("vpn-sample").textContent,"private vpn data retained");
    assert(!$('d-marks').childElementCount && !$('d-flags').childElementCount && $('d-diagnosis').hidden && !$('d-report').textContent && !dash.sample && !dash.events.length,'private data retained');
    $('private-toggle').click();
    fixtureData.getscanstatus=[{wallet:'example1',name:'test',state:'synced',start:5,full_from:0,tip:243840,balance_sat:0,txs:0}];
    setWorkspace(1); await refresh();
    document.querySelector('.d-wallet-help button').click();
    assert($('detail').textContent.includes('anteriores')&&$('detail').textContent.includes('Historial parcial'),'missing older payment guidance');
    fixtureData.getscanstatus[0].start=0; await refresh();
    assert($('detail').textContent.includes('Historial completo en los rangos'),'bounded history');
    fixtureData.getscanstatus=[]; app.controls=undefined;app.tor=undefined;app.clients=undefined;app.electrum=undefined;app.encrypted=false;
    delete peers.vpn;
    clearSession12();clearPeerMonitor();
    setWorkspace(2);
    await refresh();
    assert(plots().length === 2 && panel.textContent.includes('Recogiendo muestras'), 'missing baseline');
    await step(9000, 1000);
    assert(panel.querySelector('.trace').getAttribute('d').includes('L') &&
      panel.querySelector('.bars').getAttribute('d').includes('V'), 'missing data paths');
    assert(panel.textContent.includes('1 KB/s') && panel.textContent.includes('9 KB') &&
      panel.textContent.includes('650 filtros/s'), 'rate, received bytes and filter throughput confused');
    assert(!/NaN|Infinity/.test(panel.innerHTML), 'invalid SVG geometry');
    $('peer-history').click();
    assert(panel.textContent.includes('Francia') && panel.textContent.includes('3 s') &&
      !panel.innerHTML.includes(peer.address), 'incorrect active record');
    peers.connections = [];
    peers.connected = 0;
    await step(0, 0);
    assert(rows().length === 1 && !panel.textContent.includes('En curso') &&
      panel.textContent.includes('3 s') && !JSON.stringify(peerMonitor.past).includes(peer.address), 'ended session');
    app.language = 'en';
    peers.connections = [peer];
    peers.connected = 1;
    await step(0, 0);
    assert(rows().length === 2 && panel.textContent.includes('France') &&
      panel.textContent.includes('Ongoing') && panel.textContent.includes('Time observed'), 'reconnect or English');
    $('peer-clear').click();
    assert(!rows().length && panel.textContent.includes('No connections observed'), 'clear history');
    await step(200, 300);
    togglePrivate();
    assert(!panel.querySelector('.exit-flag') && !plots().length && !panel.innerHTML.includes(peer.address) &&
      !peerMonitor.live.size && !peerMonitor.past.length, 'private mode exposed or retained geography');
    togglePrivate();
    await step(0, 0);
    await step(600000, 900, 60000);
    assert(peerMonitor.samples.length === 1 && peerMonitor.live.get(peer.address).first === now, 'sample gap');
    app.network = 'regtest';
    await step(0, 0);
    assert(!peerMonitor.past.length && peerMonitor.samples.length === 1, 'network separation');
    peers.connections = Array.from({length: 105}, (_, i) => ({...peer, address: '192.0.2.' + (i + 1)}));
    peers.connected = peers.connections.length;
    await step(0, 0);
    peers.connections = [peer];
    peers.connected = 1;
    await step(0, 0);
    assert(peerMonitor.past.length === 100 && !JSON.stringify(peerMonitor.past).includes('192.0.2.'), 'history cap');
    app.locked = true;
    await step(0, 0);
    assert(!plots().length && !peerMonitor.live.size && !peerMonitor.samples.length, 'wallet lock');
    app.locked = false;
    await step(0, 0);
    assert(!JSON.stringify(localStorage).includes(peer.address), 'address persisted');

    let hidden = false;
    Object.defineProperty(document, 'hidden', { get: () => hidden });
    app.controls = { economy: true, minutes: 0 };
    const timeout = window.setTimeout;
    let delay;
    window.setTimeout = (fn, ms, ...args) => {
      if (fn === refresh) delay = ms;
      return timeout(fn, ms, ...args);
    };
    calls.length = 0;
    const pending = refresh();
    hidden = true;
    document.dispatchEvent(new Event('visibilitychange'));
    await pending;
    assert(calls.join() === 'getappinfo' && delay === 30000, 'late foreground poll');
    calls.length = 0;
    await refresh();
    assert(calls.join() === 'getappinfo' && delay === 30000, 'hidden window made full RPC calls');
    app.locked = true;
    await refresh();
    assert(view.locked && !peerMonitor.live.size, 'hidden service lock was ignored');
    app.locked = false;
    app.controls.economy = false;
    await refresh();
    assert(calls.includes('getpeerstatus') && delay === 3000, 'opt out');
    calls.length = 0;
    hidden = false;
    app.controls.economy = true;
    document.dispatchEvent(new Event('visibilitychange'));
    assert(calls.includes('getappinfo'), 'foreground did not refresh immediately');
    app.language = 'es';
    await refresh();
    for (let i = 0; i < 45; i++) {
      const rate = Math.round(120000 + 72000 * Math.sin(i / 3) + 15000 * Math.cos(i * 5));
      await step(3 * rate, rate);
    }
    assert(peerMonitor.samples.length <= 41 && panel.scrollWidth <= panel.clientWidth, 'time window or panel width');
    setTheme('flexoki-light');
    $('peer-history').click();
    assert(panel.scrollWidth <= panel.clientWidth, 'history width');
    assert(document.documentElement.scrollWidth <= innerWidth, 'document width');
    // A real desktop exposes these controls only after the wallet unlock.
    app.encrypted = true;
    Object.assign(app.controls,{minutes:5, touch:true, touch_available:true, vpn:true});
    await refresh();
    assert(!$("session-settings").hidden && $("pref-minutes").value === '5', 'desktop controls');
    assert($("pref-touch").checked && !$("pref-touch").disabled && $("pref-vpn").checked, 'switch states');
    app.controls.provider = 'mullvad';
    peers.vpn = {state:'connected', required:true, provider:'mullvad', tunnel:1, outside:0, unknown:0};
    await refresh();
    renderVpn(peers.vpn);
    assert($("pref-provider").value === 'mullvad' && $("node-vpn").textContent.includes('Mullvad VPN'), 'provider not reflected');
    assert(!vpnStatus({...peers.vpn,blocked:true}).join(' ').includes('Proton'), 'wrong provider for paused status');
    fixtureData.desktopsettings = {installed:true,login:true,loaded:true};
    await editDesktop('readlogin');
    assert($("pref-login").checked && !$("pref-login").disabled, 'login registration');
    fixtureData.desktopsettings = {state:'ready',channel:'local',automatic:true,install_available:false,version:'1.2.0'};
    await editDesktop('updates');
    assert($("pref-automatic").checked && $("pref-install").disabled && !$("update-show").hidden, 'staged update');
    fixtureData.desktopsettings = {state:'error',error:'invalid',automatic:true,channel:'local'};
    await editDesktop('updates');
    assert($("update-show").hidden && $("update-detail").classList.contains('bad'), 'unverified update');
    const realFetch = window.fetch;
    let finishLock;
    window.fetch = () => new Promise(resolve => {finishLock = resolve;});
    const inFlightLock = requestScreenLock();
    assert(document.documentElement.classList.contains('screen-secure'), 'visible during a slow lock');
    view.app=null;
    finishLock({ok:true,json:async()=>({result:{screen_locked:true,controls:app.controls}})});
    await inFlightLock;
    assert(!$("cover-touch").hidden && !$("screen-cover").hidden, 'Touch ID unavailable on lock');
    window.fetch = realFetch;
    assert(window.nidoScreenLocked() && !peerMonitor.live.size && !plots().length, 'desktop lock');
    calls.length = 0;
    await refresh();
    assert(!calls.length, 'screen lock did not suspend polling');
    window.parent.postMessage('PASS ' + innerWidth, '*');
  } catch (error) {
    window.parent.postMessage('FAIL ' + error.message, '*');
  }
}

const chrome = process.env.CHROME_BIN || [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome',
  '/usr/bin/chromium', '/usr/bin/chromium-browser', join(process.env.ProgramFiles || '', 'Google/Chrome/Application/chrome.exe')
].find(existsSync);
if (!chrome) throw Error('Set CHROME_BIN to a Chrome or Chromium executable');
const profile = mkdtempSync(join(tmpdir(), 'nido-test-peers-'));
try {
  const ui = new URL('../src/ui/', import.meta.url);
  const html = readFileSync(new URL('index.html', ui), 'utf8')
    .replace('<head>', `<head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src file:">`)
    .replace(/"\/(logo(?:-vacio)?|favicon|exit-flags)\.png"/g, (_, file) => '"' + new URL(file + '.png', ui).href + '"')
    .replace('<script>', () => '<script>(' + fixture + ')();</script><script>')
    .replace('</body>', () => '<script>(' + exercise + ')();</script></body>');
  const page = join(profile, 'viewport.html');
  writeFileSync(join(profile, 'fixture.html'), html);
  for (const size of ['1250,800', '800,600', '390,870', '320,640']) {
    // Headless Chrome clamps the top-level viewport to 500 px on macOS.
    const [width, height] = size.split(',');
    writeFileSync(page, `<!doctype html><body style="margin:0;overflow:hidden">
      <script>onmessage = e => document.documentElement.dataset.peerTest = e.data</script>
      <iframe width="${width}" height="${height}" style="border:0" src="fixture.html#2"></iframe>`);
    const run = spawnSync(chrome, ['--headless', '--disable-background-networking', '--disable-extensions', '--no-first-run',
      '--disable-gpu', '--window-size=' + size, '--user-data-dir=' + profile, '--dump-dom', '--virtual-time-budget=500', pathToFileURL(page).href],
      { timeout: 30000, encoding: 'utf8', maxBuffer: 4000000 });
    if (run.error) throw run.error;
    const result = run.stdout.match(/data-peer-test="([^"]+)"/)?.[1];
    if (result !== 'PASS ' + width) throw Error(size + ': ' + (result || run.stderr.slice(-500) || 'fixture did not run'));
    console.log('PASS', size, 'peer rates, session boundaries, privacy, lock, background polling, layout');
  }
} finally {
  rmSync(profile, { recursive: true, force: true });
}
