// Run with Node and Chrome/Chromium. CHROME_BIN can select a different browser binary.
// Exercise the real page against a loopback RPC fixture; all external loads are blocked and reported.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const assets=new URL('../src/ui/',import.meta.url);
const html=readFileSync(new URL("index.html",assets),"utf8");
const images = new Set(['/logo.png', '/logo-vacio.png', '/favicon.png', '/exit-flags.png']);
const results = {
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
let failure;finish = message => {failure=message;};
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
    if(method==='desktopsettings') results.desktopsettings=params[0]==='readlogin'?{login:true,loaded:true,installed:true}:{state:'current',automatic:true,install_available:false,channel:'local'};
    if (fixture.stalled && method === 'getappinfo') return;
    if (fixture.offline || (fixture.peerFailure && method === 'getpeerstatus')) { res.writeHead(503).end(); return; }
    const transport = fixture.transport;
    if(method==='getblockheader' && params[0]===tx){res.writeHead(200).end(JSON.stringify({id, error:{code:-5,message:"unknown"}}));return;}
    const value = method === 'getappinfo' ? fixtures : method === 'getpeerstatus' ? peerStatus(fixture)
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
import { writeFileSync } from 'node:fs';

import { setTimeout as delay } from 'node:timers/promises';
const cases = [[1,1350,970,'wallets'],[2,1360,1080,'node'],[5,1280,820,'pending'],[5,1340,945,""],[5,1280,920,'expanded'],[5,390,844,'mobile'],[5,320,670,'en'],[5,1200,820,'private'],[6,1250,900,'transaction'],[6,390,850,'block'],[7,1300,950,''],[7,390,844,'mobile'],[8,1340,1430,''],[8,320,670,'en'],[8,1000,800,'light']];
const fixtures = {
 version:'1.8.3',boot:{ms:[10,350,1200,50,53],wallet_ms:120,filters:890000,last_filters:889000,headers:892000,accounts:2},encrypted:true,controls:{minutes:5,touch:true,notifications:true,autosleep:true,touch_available:true,vpn:true,economy:true}, network:'signet', language:'es',locked:false, supervised:true, node_editable:true,encryptable:true,networks:['mainnet','signet','testnet4'],ports:{mainnet:8337,signet:38337,testnet4:48337}, switchable:true,
 clients: {rpc_age_secs:8, electrum_sessions:1, electrum_pending:0, electrum_paired:true},
 electrum:{enabled:true,port:60607},tor:{ chosen:true, level:'all',enabled:true,state:'ready',transport:{source:'arti',state:'ready',active:{exit_countries:{DE:2,FR:1}}}}
};
const demo = (wallet,name) => ({wallet, name, state:'synced', start:481824, full_from:481824, tip:912345, type:'Native SegWit', balance_sat:1234567, txs:6, first_address:'tb1qdirecciondepruebas000000000000000000000', fingerprint:'00000000', synced_ago:20});
const demoWallets = [demo('1','Wallet de prueba'),{...demo('2','Electrum'),state:'scanning',progress:.9986,height:911068,blocks_pending:2},{...demo('3','Ahorro'),balance_sat:5300300}];
Object.assign(results, {getfilterstoreinfo:{available:true,enabled:true,start:0,tip:912345,filter_bytes:13300998000},getblockchaininfo:{bestblockhash:'0000000000000000000388319fcc2a20ff8448e8ad11e971c4402d0905e1903e',chain:'signet',blocks:912345,headers:912345,header_status:'synced',time:Date.now()/1000-180}, getscanstatus:demoWallets,uptime:5502,gettransactionactivity:{network:'signet',events:[]},getdiskusage:{data_dir:'~/Nido',bytes:15100000000},getdownloadinfo:{rate:1856748,bytes:864500000},getrpcauth:{user:'nido',password:'test'}});
peerStatus = ()=>({connected:6,known:917,filter_peers:232,vpn:{vpn_dns:true,provider:fixtures.controls.provider,state:'connected',required:true,tunnel:6,outside:0,unknown:0},connections:['DE','FR','US','JP','NL','CA'].map((country,i)=>({country,address:['192.0.2.18','198.51.100.96','203.0.113.72','192.0.2.60','198.51.100.53','203.0.113.45'][i],headers:i%3===0,filters:i%3!==0,filters_per_second:i%3===0?null:4300-i*174,vpn_route:'tunnel'}))});
results.nidohealth={storage:{filters:13300998000,headers:84450000,blocks:381130112,other:731714,wallets:213000,total:13767522826},apps:{rpc:["Sparrow"],electrum:["run_electrum"]},vaults:{sparrow:true,electrum:true},scan:{stalled:false,retries:0},peers:Object.fromEntries(peerStatus().connections.map((c,i)=>[c.address,{latency_ms:25+i*6,up_secs:748+i*41,reconnects:0}]))};
demoWallets[1].electrum=demoWallets[2].electrum=true;

fixtures.client_policy={enabled:true,rpc:true,electrum:true};
fixtures.controls.battery=true;fixtures.controls.fortress=false;
fixtures.fortress_compatible=true;
results.nidodiscreet=true;
results.nidohealth.loopback_only=true;
results.nidomonitor={resources:{cpu_pct:4.7,ram_bytes:137852042,battery_pct:86,thermal:'nominal'},usage:{day:967853000,month:6300500000,growth:14567000,saved:true,changes:[[Date.now()/1000-3444,'blocked'],[Date.now()/1000-1153,'connected']]},login:{installed:true,login:true,loaded:true},protected:true,private_dir:true,private_data:true,updates:'current',vaults:{agent:true,mounted:{sparrow:true,electrum:false},sparrow:{installed:true,open:true,linked:true},electrum:{installed:true,open:false,linked:false}}};
results.nidomonitor.usage.days=Object.fromEntries(Array.from({length:14},(_,i)=>[String(20261210+i),{bytes:(i%4+1)*131000000,filter_height:850000+i*2000}]));
Object.assign(fixtures.controls,{travel_hours:[1380,360],travel_battery:true,require_vaults:true,startup_crypto:true,startup:{crypto:"running"}});
results.nidomonitor.audit={phase:"running",checked:43000,total:912345};
const day=Math.floor(Date.now()/86400000);
const amounts=[350000,700000,1250000,990000,2450000,4250000,3750000,4660000,4520000,7024345,7769434];
results.nidoportfolio={sat:7769434,pending:0,encrypted:true,partial:false,uncertain:false,duplicate:[],shared:[],wallets:demoWallets.map((w,i)=>({id:w.wallet,synced:true,sat:w.balance_sat,profile:{label:['Ahorro','Cuenta de prueba','Reserva'][i],device:['Coldcard','Electrum','Coldcard'][i],icon:i,color:i,notify:i===0}})), days:amounts.map((sat,i)=>({day:day-30+i*3,sat,delta:sat-(amounts[i-1]||0),count:1}))};
const tx='b'.repeat(64), block='0'.repeat(12)+'a'.repeat(52);
results.gettransactionactivity={events:[{txid:tx,confirmations:15}]};
results.gettransactionactivitydetail={txid:tx,confirmations:15,height:912331,fee_sat:430,fee_rate_sat_vb:2.55,vsize:169,vin:[{txid:'c'.repeat(64),vout:1,value_sat:180430}],vout:[{address:'tb1qdirecciondepruebas000000000000000000000',value_sat:180000,n:0}]};
results.getblockhash=block;
results.getblockheader={hash:block,height:912345,confirmations:1,time:Date.now()/1000-30,merkleroot:'d'.repeat(64),difficulty:125023777,nonce:12345,previousblockhash:'a'.repeat(64),bits:'17023124'};
results.nidoblock=[tx];
results.nidoqr={side:21,bits:'10'.repeat(220)+'1'};

const profile = mkdtempSync(join(tmpdir(), 'nido-test-visual-'));
let chrome;
try {
  server.listen(0, '127.0.0.1');
  await once(server,'listening');
  chrome = spawn(browser, ['--headless','--disable-background-networking','--disable-extensions','--no-first-run','--disable-gpu','--remote-debugging-port=0','--user-data-dir='+profile,'about:blank'],{stdio:'ignore'});
  const file=join(profile,'DevToolsActivePort');
  for(let i=0;i<100&&!existsSync(file);i++) await delay(80);
  const local="http://127.0.0.1:"+readFileSync(file,"utf8").split("\n")[0];
  const pages=await (await fetch(local+"/json/list")).json();
  const ws=new WebSocket(pages.find(t=>t.type==='page').webSocketDebuggerUrl);
  await once(ws,'open');
  let id=0;
  const waiters=new Map();
  const cmd=(method,params={})=>new Promise((resolve,reject)=>{waiters.set(++id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
  ws.onmessage=e=>{const r=JSON.parse(e.data);if(r.method==='Runtime.exceptionThrown')failure=r.params.exceptionDetails.exception?.description||'uncaught error';
    if(!r.id)return;const w=waiters.get(r.id);waiters.delete(r.id);if(r.error)w.reject(r.error);else w.resolve(r.result);};
  await cmd("Page.enable"); await cmd("Runtime.enable");
  for (const [tab,width,height,mode=''] of cases) {
    fixtures.controls.provider=mode==='mullvad'?'mullvad':'proton';
    fixtures.clients.electrum_paired=mode!=="pair";fixtures.locked=mode==='locked';fixtures.language=mode==='en'?'en':'es';results.getscanstatus=mode==='empty'?[]:demoWallets;
    await cmd("Page.navigate",{url:"about:blank"});
    await delay(80);
    await cmd('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
    await cmd("Page.navigate",{url:"http://127.0.0.1:"+server.address().port+"/#"+tab});
    await delay(380);
    await cmd("Runtime.evaluate",{expression:(mode==='light'?'setTheme("flexoki-light");':'')+'setWorkspace('+tab+');refresh() ',awaitPromise:true});
    const extra = "(()=>{if(view.private)togglePrivate(); if(!"+String(mode==='light')+")setTheme('nido');clearPeerMonitor();for(let j=40;j>=0;j--){let rate=Math.floor(1200000+700000*Math.cos(j/4.2)+250000*Math.sin(j/1.6)+90000*Math.cos(j*2.7));view.download.bytes+=rate*3;view.download.rate=rate;recordPeerSample(Date.now()-3000*j);}renderNode();" +
      "renderOverview12();" + (mode==='wallet' ? 'document.querySelector(".d-wallet-help button").click();' : mode==='private'?'togglePrivate();':mode==='checks'?'$("d-test").click();$("d-diagnosis").scrollIntoView();':mode==='settings'?'$("session-settings").open=true;':mode==='pairlist'?'renderElectrum();':"") + "})()";
    const response=await cmd('Runtime.evaluate',{expression:extra});
    if (response.exceptionDetails) throw Error(response.exceptionDetails.exception.description);
    await delay(260);
    const evaluate=async(expression)=>{const a=await cmd('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(a.exceptionDetails)throw Error(a.exceptionDetails.exception.description);return a.result.value;};
    if(tab===6)await evaluate(mode==='block'?'search15("912345")':'search15("b".repeat(64))');
    if(mode==='expanded')await evaluate('$("expand15").click();document.querySelector("#d-flags button[data-country=DE]").click()');
    await delay(155);
    const fine=await evaluate('view.ws==='+tab+' && !!document.querySelector("'+(['','#list > *','#chain .chain-health','','','#d-marks g','#e-data .d-card','#p15 .p15-chart','#s-body .stat15'][tab])+'")');
    if(!fine&&mode!=="private")throw Error("workspace "+tab);
    const r=await cmd('Runtime.evaluate',{expression:'JSON.stringify([...document.querySelectorAll("body,.desk.on,.desk.on .d-card,.desk.on .win,.desk.on .win>div,.top,.float.on .win,.setup section,.bar")].filter(e=>e.clientWidth>0&&e.scrollWidth>e.clientWidth+2).map(e=>[e.id||e.className,e.scrollWidth-e.clientWidth]))',returnByValue:true});
    const label='nido-'+tab+'-'+width+mode;
    if(r.result.value!=='[]')throw Error('overflow '+label+' '+r.result.value);
    if(tab===2) await evaluate(`(()=>{
      view.filters={available:true,enabled:true,from:0,start:1,tip:428000,free_bytes:123456789,filter_bytes:1478600000,
        progress:{phase:"writing",height:428000,elapsed_secs:415,bytes_per_sec:3900000,idle_secs:1,retries:0}};
      renderNido();
      const f=$("setting-filters");
      f.open=true;
      f.scrollIntoView({block:"center"});
      if(!f.textContent.includes("desde génesis")||!f.textContent.includes("MB/s"))throw Error("filter panel");
      if(!f.textContent.includes("Pausar sin borrar")||!f.textContent.includes("Poco espacio")||$("filter-delete").open) throw Error("unsafe controls");
      const paused=filterProgress({...view.filters,paused:true},view.chain,false).textContent;
      if(!paused.includes("pausada")||paused.includes("MB/s")) throw Error("paused rate");
      const auto=filterProgress({...view.filters,paused:true,manual_paused:false,pause_reason:"network"},view.chain,false).textContent;
      if(!auto.includes("Red limitada")||auto.includes("MB/s"))throw Error("network pause");
    })()`);
    if(process.env.NIDO_SCREENSHOTS){
      const snap=await cmd("Page.captureScreenshot",{format:"png"});
      writeFileSync(join(process.env.NIDO_SCREENSHOTS,label+'.png'),Buffer.from(snap.data,'base64'));
    }
    if(tab===2){
      const issues=await evaluate(`(() => {
        const original=view.chain;
        try {
          return ["offline","stale"].map(header_status=>{
            view.chain={...original,header_status,initialblockdownload:true};
            renderNode();
            return [overall().label,document.querySelector("#chain .chain-health").textContent];
          });
        } finally { view.chain=original;renderNode(); }
      })()`);
      if(issues[0][0]!=="desconectado" || issues[1][0]!=="atrasado" ||
          issues.some(([,message])=>!message||message==="Al día"))throw Error("chain status "+JSON.stringify(issues));
    }
    if(mode==='expanded'){
      if(!await evaluate('document.elementFromPoint(45,50)?.closest(".atlas")!=null'))throw Error("map is behind navigation");
      await evaluate('$("time15").value=0;$("time15").dispatchEvent(new Event("input"));');
      if(await evaluate('$("geo15").textContent.includes("192.0.2.")'))throw Error("IP address in map history");
    }
    if(tab===8 && !await evaluate('(()=>{if(!document.querySelector("#quick18"))return false; const button=document.querySelector("#history18 button");button.click();const n=document.querySelectorAll(".chart18 button").length;document.querySelector("#history18 button").click();return n>0&&n<14})()'))throw Error("weekly history");
    if(tab===8&&!await evaluate('document.querySelectorAll(".chart18 button").length===14 && !!document.querySelector("[data-setting=widget]") && !!document.querySelector("[data-setting=travel_battery]") && !!document.querySelector("[data-setting=startup_sparrow]")'))throw Error("missing system controls");
    if(tab===8&&await evaluate('!!Array.from($("s-body").querySelectorAll("button")).find(b=>/Abrir Electrum|Open Electrum/.test(b.textContent)&&!b.disabled)'))throw Error("unmounted wallet allowed");
    if(mode==="pending")await evaluate(`(()=>{
      const check=(v,m)=>{if(!v)throw Error(m)};
      const count=()=>document.querySelectorAll("#ws button:not([hidden])").length;
      localStorage.removeItem("nidoplusplus.advanced"); renderMode17();
      check(count()===8,"desktop default");
      $("mode17").click();renderMode17();check(count()===5,"basic choice");
      $("mode17").click();renderMode17();check(count()===8,"advanced choice");
      check(!$("pending16").hidden&&$("reason16").textContent.includes("99,86"),"scan progress");
      $("pending16").click();
      check(view.ws===1&&view.selected==="2","wallet link");
      const wallet=view.wallets.find(w=>w.wallet===view.selected);
      wallet.idle_secs=350;wallet.recovery={stalled:true,last_retry_secs:80};renderDetail();
      check($("detail").textContent.includes("Último reintento"),"scan retry");
      wallet.recovery.waiting_for_vpn=true;renderDetail();
      check($("detail").textContent.includes("Esperando la VPN")&&!$("detail").textContent.includes("Último reintento"),"VPN pause");
      delete wallet.recovery;delete wallet.idle_secs;
      setWorkspace(5);
      view.wallets[0].state="queued";renderOverview12();$("status16").click();
      check(!$("all16").hidden&&$("list").querySelectorAll("tr").length===2,"filter");
      $("all16").click();check($("list").querySelectorAll("tr").length===3,"clear filter");
      setWorkspace(5);view.wallets.forEach(w=>w.state="synced");renderOverview12();
      check($("pending16").hidden,"clear progress");
    })()`);
    if(tab===5&&mode==="private"&&!await evaluate('$("pending16").hidden && !$("reason16").textContent'))throw Error("private scan");
    if(tab===8&&width===1340)await evaluate(`(()=>{
      $("clients16").click();if(!$("access16").contains(document.activeElement))throw Error("clients shortcut");
      $("vpn16").click();if(view.ws!==2||!$("session-settings").open)throw Error("VPN shortcut");
      setWorkspace(8);$("disk16").click();if(!$("setting-disk").open)throw Error("storage shortcut");
      setWorkspace(8);
    })()`);
    console.log('PASS',label);
    if(tab>=6) {
      if(tab===6&&mode==="transaction"){
        if(!await evaluate('document.querySelector("#e-data .qr15")===null && !!document.querySelector("#e-data button")'))throw Error("explorer");
        await evaluate('Array.from($("e-data").querySelectorAll("button")).find(x=>x.textContent.includes("QR")).click()');
        await delay(80);
        if(!await evaluate('!!document.querySelector("#e-data .qr15 svg")'))throw Error("QR");
      }
      if(!await evaluate('togglePrivate(); !document.querySelector("#p15 .p15-chart,#e-data .d-card,#s-body .stat15") && !$("e-query").value'))throw Error("privacy");
    }
  }
  if(failure)throw Error(failure);
  ws.close();
} finally {
  if(chrome?.pid && chrome.exitCode===null){const exited=once(chrome,'exit');chrome.kill();await exited;}
  server.closeAllConnections();server.close();rmSync(profile,{recursive:true,force:true,maxRetries:3,retryDelay:100});
}
