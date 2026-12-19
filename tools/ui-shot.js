// Screenshot the GUI's index.html in a plain headless Chrome against a mock
// backend, so UI work can be reviewed without building the Tauri app.
// Usage: node tools/ui-shot.js <out-dir> [--html path]
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const http = require('http');
const { WS, Cdp } = require('./cdp');

const root = path.resolve(__dirname, '..');
const outDir = path.resolve(process.argv[2] || path.join(root, 'target', 'ui-shots'));
const htmlIdx = process.argv.indexOf('--html');
const htmlPath = htmlIdx > 0
  ? path.resolve(process.argv[htmlIdx + 1])
  : path.join(root, 'crates', 'gui', 'ui', 'index.html');
fs.mkdirSync(outDir, { recursive: true });

function findChrome() {
  for (const p of [
    process.env.ANTIDETECT_CHROME,
    path.join(root, '.data', 'bin', 'chrome-win64', 'chrome.exe'),
    path.join(root, 'bin', 'chrome-win64', 'chrome.exe'),
  ].filter(Boolean)) if (fs.existsSync(p)) return p;
  throw new Error('Chrome not found; set ANTIDETECT_CHROME');
}

const MOCK = `
<script>
const P = (o) => Object.assign({
  group:'', tags:[], proxy_id:'', proxy:null, timezone:'America/New_York', languages:['en-US','en'],
  screen:{width:1920,height:1080,pixel_ratio:1}, hardware_concurrency:8, device_memory:8,
  webgl:{vendor:'Google Inc. (Intel)',renderer:'ANGLE (Intel)'}, user_agent:'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  platform:'Win32', ua_platform_version:'10.0.0', fonts:['Arial','Segoe UI'], created_at:1733000000, updated_at:1733000000,
  noise:{canvas:true,audio:true,webgl:true,fonts:true}, start_url:'about:blank', extra_urls:[], note:'', totp:''
}, o);
const MOCK = {
  profiles:[
    P({id:'a1b2c3d4',name:'Facebook account 1',group:'Marketing',tags:['facebook','cold'],start_url:'https://facebook.com'}),
    P({id:'e5f6a7b8',name:'Amazon seller 2',group:'Sales',tags:['amazon'],proxy_id:'px1',timezone:'Europe/Berlin'}),
    P({id:'99aa00bb',name:'TikTok farm 3',group:'Marketing',tags:['tiktok','warm']}),
  ],
  live:[], launching:[], broken:[],
  proxies:[{id:'px1',label:'US residential 1',host:'198.51.100.7',port:63488,user:'u',scheme:'http',group:'US',
    check:{status:'ok',ip:'203.0.113.9',country:'US',city:'Ashburn',latency_ms:142}}],
  settings:{headless_default:false,keep_logs:true,api_enabled:false,api_port:3001,api_token:'tok_123',
    max_concurrent:25,backup_keep:10,encrypt_profile_data:true,master_password:false,vault_locked:false},
  audit:{events:[{at:1733000000,kind:'launch',detail:'profile a1b2c3d4 launched on :53321',status:'ok',profile:'a1b2c3d4'},
    {at:1732999000,kind:'proxy',detail:'exit 203.0.113.9 US',status:'fail',profile:''}]},
  engine:{found:true,version:'131.0.6778.85',path:'C:/Chrome/chrome.exe'}, root:'C:/data', templates:[],
  presets:{
    timezones:[
      {tz:'Europe/Moscow',language:'ru-RU'},{tz:'Europe/Berlin',language:'de-DE'},{tz:'Europe/London',language:'en-GB'},
      {tz:'America/New_York',language:'en-US'},{tz:'Asia/Tokyo',language:'ja-JP'},{tz:'Europe/Paris',language:'fr-FR'},
      {tz:'Asia/Almaty',language:'ru-KZ'}
    ],
    devices:[
      {screen:'1920x1080',hw:'8',mem:'16',webgl:'Google Inc. (NVIDIA)|ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER Direct3D11)',label:'1920x1080 · 8 cores · 16 GB · GTX 1660 SUPER'},
      {screen:'1920x1080',hw:'4',mem:'8',webgl:'Google Inc. (Intel)|ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11)',label:'1920x1080 · 4 cores · 8 GB · UHD 630'},
      {screen:'2560x1440',hw:'8',mem:'32',webgl:'Google Inc. (NVIDIA)|ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Direct3D11)',label:'2560x1440 · 8 cores · 32 GB · RTX 3070'},
      {screen:'1366x768',hw:'4',mem:'8',webgl:'Google Inc. (Intel)|ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11)',label:'1366x768 · 4 cores · 8 GB · UHD 620'},
      {screen:'1920x1080',hw:'16',mem:'16',webgl:'Google Inc. (AMD)|ANGLE (AMD, AMD Radeon RX 6600 Direct3D11)',label:'1920x1080 · 16 cores · 16 GB · RX 6600'}
    ]
  }
};
window.__TAURI__ = { core: { invoke: (cmd) => {
  if (cmd === 'bootstrap') return Promise.resolve(MOCK);
  if (cmd === 'templates_list') return Promise.resolve({ templates: [] });
  if (cmd === 'schedule_list') return Promise.resolve({ tasks: [] });
  if (cmd === 'extensions_list') return Promise.resolve([]);
  if (cmd === 'poll') return Promise.resolve({ sig: '', live: [], launching: [] });
  return Promise.resolve({});
}}};
</script>`;

const html = fs.readFileSync(htmlPath, 'utf8').replace('<script>', MOCK + '<script>');
fs.writeFileSync(path.join(outDir, 'index.mock.html'), html);
// Mirror the real UI's static assets next to the mock page so relative URLs work.
const uiDir = path.dirname(htmlPath);
for (const a of ['logo.png', 'icons', 'flags', 'i18n.js', 'dolphin-editor.js']) {
  const src = path.join(uiDir, a);
  if (!fs.existsSync(src)) continue;
  const dst = path.join(outDir, a);
  if (fs.statSync(src).isDirectory()) fs.cpSync(src, dst, { recursive: true }); else fs.copyFileSync(src, dst);
}

(async () => {
  const viewW = Number(process.env.UI_WIDTH) || 1300;
  const viewH = Number(process.env.UI_HEIGHT) || 840;
  const port = 9333 + Math.floor(Math.random() * 400);
  const prof = path.join(root, 'target', 'ui-shot-profile-' + process.pid);
  fs.rmSync(prof, { recursive: true, force: true });
  const ch = spawn(findChrome(), [
    '--headless=new', '--disable-gpu', '--no-sandbox', '--disable-crash-reporter', '--no-first-run',
    `--lang=${process.env.UI_LANG || 'en-US'}`,
    '--hide-scrollbars', `--remote-debugging-port=${port}`,
    `--user-data-dir=${prof}`, `--window-size=${viewW},${viewH}`, 'about:blank',
  ], { stdio: 'ignore' });
  try {
    let ver;
    for (let i = 0; i < 60; i++) {
      try { ver = await new Promise((res, rej) => http.get(`http://127.0.0.1:${port}/json/version`, r => { let b = ''; r.on('data', d => b += d); r.on('end', () => res(JSON.parse(b))); }).on('error', rej)); break; }
      catch { await new Promise(r => setTimeout(r, 250)); }
    }
    if (!ver) throw new Error('devtools port did not open');
    const cdp = await new Cdp(new WS()).attach(port);
    await cdp.call('Emulation.setDeviceMetricsOverride', { width: viewW, height: viewH, deviceScaleFactor: 1, mobile: false });
    // Serve over http:// — file:// blocks CSS mask-image (opaque origin), while the
    // packaged Tauri app loads from its own origin where masks work.
    const srv = http.createServer((req, res) => {
      const u = decodeURIComponent((req.url || '/').split('?')[0]);
      const f = path.join(outDir, path.normalize(u).replace(/^([/\\])+/, ''));
      if (!f.startsWith(outDir) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.statusCode = 404; res.end('nf'); return; }
      const ext = path.extname(f).toLowerCase();
      res.setHeader('Content-Type', ({'.html':'text/html','.png':'image/png','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml'})[ext] || 'application/octet-stream');
      fs.createReadStream(f).pipe(res);
    });
    await new Promise(r => srv.listen(0, '127.0.0.1', r));
    const httpPort = srv.address().port;
    await cdp.call('Page.navigate', { url: `http://127.0.0.1:${httpPort}/index.mock.html` });
    await new Promise(r => setTimeout(r, 2000));
    if (process.env.UI_THEME) { await cdp.eval(`applyTheme(${JSON.stringify(process.env.UI_THEME)})`); await new Promise(r => setTimeout(r, 200)); }
    const shot = async (name) => {
      const r = await cdp.call('Page.captureScreenshot', { format: 'png' });
      fs.writeFileSync(path.join(outDir, name + '.png'), Buffer.from(r.data, 'base64'));
      console.log('shot', name);
    };
    const evalJs = (expr) => cdp.eval(expr);
    const views = [
      ['01-profiles', ''],
      ['02-new-profile-modal', 'document.getElementById("new").click()'],
      ['02b-new-profile-presets', 'document.querySelector("#modal .mb").scrollTop = 9999'],
      ['03-settings', 'closeModal(); deClose(); go("settings"); document.querySelectorAll("#page-settings details.sec").forEach(d => d.open = true)'],
      ['03b-settings-backup', 'document.getElementById("s-bkeep").scrollIntoView({block:"center"})'],
      ['04-activity', 'go("activity")'],
      ['05-proxies', 'go("proxies")'],
      ['06-drawer-overview', 'closeModal(); deClose(); go("profiles"); openDrawer("a1b2c3d4"); setTab("overview"); document.querySelectorAll("#tab-overview details.sec").forEach(d => d.open = true)'],
      ['06b-drawer-noise', 'document.querySelector("#tab-overview details.sec:last-of-type")?.scrollIntoView({block:"end"})'],
      ['07-drawer-fingerprint', 'setTab("fingerprint")'],
      ['08-drawer-privacy', 'setTab("privacy")'],
      ['09-drawer-data', 'setTab("data")'],
      ['10-proxy-modal', 'closeDrawer(); closeModal(); deClose(); go("proxies"); document.getElementById("p-new").click()'],
      ['11-sidebar-collapsed', 'closeModal(); deClose(); go("profiles"); document.getElementById("side-toggle").click()'],
      ['12-drawer-fp-collapsed', 'openDrawer("a1b2c3d4"); setTab("fingerprint"); document.querySelector("#tab-fingerprint details.sec")?.setAttribute("open","")'],
    ];
    for (const [name, js] of views) {
      if (js) await evalJs(js + '; new Promise(r=>setTimeout(r,350))');
      await shot(name);
    }
    console.log('done ->', outDir);
    srv.close();
  } finally {
    ch.kill();
  }
})().then(() => process.exit(0)).catch(e => { console.error(e); process.exit(1); });
