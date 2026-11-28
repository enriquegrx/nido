// Regression test for independent dashboard reads. Run with Node and Chrome/Chromium.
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
  window.addEventListener('error', (event) => { setup.browserError = event.message; });
  window.addEventListener('unhandledrejection', (event) => { setup.browserError = String(event.reason); });
  window.fetch = async (_url, { body, signal }) => {
    const { id, method } = JSON.parse(body);
    const { disk, dir, network, locked, peerCount, event } = setup;
    const txid = event.repeat(64);
    let result;
    switch (method) {
      case 'getappinfo':
        result = { network, locked, version: 'test', language: 'es', has_confirmation_watches: true };
        break;
      case 'getblockchaininfo': result = { chain: network, blocks: 501, header_status: 'synced' }; break;
      case 'getscanstatus': result = []; break;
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
    navigator.sendBeacon('/result', 'PASS');
  } catch (error) {
    navigator.sendBeacon('/result', 'FAIL ' + error.message);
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
const page = original.replace('<head>', () => '<head>' + inject(installRpcFixture))
  .replace('</body>', () => inject(runChecks) + '</body>');
let done;
const result = new Promise((resolve) => { done = resolve; });
const server = createServer(async (request, response) => {
  if (request.method === 'GET' && request.url === '/') {
    response.setHeader('Content-Type', 'text/html; charset=utf-8');
    response.end(page);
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
    'http://127.0.0.1:' + server.address().port + '/#4'], { stdio: 'ignore' });
  chrome.on('error', (error) => done(error.message));
  chrome.on('exit', (code) => done('Chrome exited early (' + code + ')'));
  timer = setTimeout(() => done('Timed out waiting for the page'), 90000);
  const message = await result;
  if (message !== 'PASS') throw Error(message);
  console.log('PASS dashboard panel errors, slow reads, recovery, network switching, lock and late responses');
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
