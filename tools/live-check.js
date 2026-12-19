#!/usr/bin/env node
// Live end-to-end verification for the antidetect browser.
// Launches real Chrome through the project's own CLI, attaches over CDP with a
// hand-rolled WebSocket (no ws package, shared via tools/cdp.js), and compares what the page reports
// against the profile JSON. The probe is written from scratch here: it shares
// no code with crates/core/js/stealth.js or privacy.rs, so a bug in those
// cannot hide a bug in the browser.
//
//   node tools/live-check.js [--headed] [--keep]
//
// Zero npm deps. Node 18+. CDP + launcher plumbing lives in tools/cdp.js.

const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const {
  sleep, findCli, makeCli, httpJson, killTree, WS, Cdp, SHA_JS, launchProfile: launchRaw,
  expectedOffsetMinutes,
} = require('./cdp');

const ROOT = path.resolve(__dirname, '..');
const HOME = process.env.ANTIDETECT_HOME || path.join(ROOT, '.data');
const CLI = findCli(ROOT);
const { cli, cliJson } = makeCli(CLI, HOME);
const HEADED = process.argv.includes('--headed');
const KEEP = process.argv.includes('--keep');
const QUIET = process.argv.includes('--quiet');

const launchProfile = (id) => launchRaw(id, { cliPath: CLI, home: HOME, headed: HEADED });

// --------------------------------------------------------------- echo server
// Serves a fixed document and records the headers of every request, so we can
// compare the wire (sec-ch-ua / user-agent) against what JS reported.
function startEcho() {
  return new Promise((res) => {
    const seen = new Map();
    const server = http.createServer((req, rsp) => {
      const key = req.url.split('?')[0];
      seen.set(key, { headers: req.headers, at: Date.now() });
      if (key === '/page' || key === '/reload' || key === '/') {
        rsp.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        rsp.end('<!doctype html><meta charset=utf-8><title>qa</title><body>qa echo</body>');
      } else {
        rsp.writeHead(204, { 'cache-control': 'no-store' });
        rsp.end();
      }
    });
    server.listen(0, '127.0.0.1', () => res({ server, seen, port: server.address().port }));
  });
}
// --------------------------------------------------------------- page probe
// Independent implementation. No import of stealth.js / privacy.rs.
// Injected into both probes: crypto.subtle is not reachable on this origin, so
// SHA-256 is done in plain JS (this is also why the harness cannot accidentally
// share the product's own hashing).

const PROBE = String.raw`(async () => {` + SHA_JS + String.raw`
  const out = {};

  const grab = (o, k) => { try { return o[k]; } catch (e) { return 'THREW:' + e.message; } };

  out.webdriver = grab(navigator, 'webdriver');
  out.platform = grab(navigator, 'platform');
  out.hardwareConcurrency = grab(navigator, 'hardwareConcurrency');
  out.deviceMemory = grab(navigator, 'deviceMemory');
  out.languages = grab(navigator, 'languages');
  out.language = grab(navigator, 'language');
  out.userAgent = grab(navigator, 'userAgent');
  out.plugins = (() => { try { return navigator.plugins.length; } catch (e) { return -1; } })();
  out.touchPoints = navigator.maxTouchPoints;
  out.doNotTrack = navigator.doNotTrack;
  out.pdfViewerEnabled = navigator.pdfViewerEnabled;
  out.connectionType = navigator.connection ? navigator.connection.effectiveType : null;
  out.mediaDevices = await (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices
    ? navigator.mediaDevices.enumerateDevices().then((d) => d.length).catch(() => -1) : -1);
  out.speechVoices = (typeof speechSynthesis !== 'undefined' && speechSynthesis.getVoices) ? speechSynthesis.getVoices().length : -1;

  out.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  out.locale = Intl.DateTimeFormat().resolvedOptions().locale;
  out.tzOffset = new Date().getTimezoneOffset();

  out.screen = [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth];
  out.devicePixelRatio = window.devicePixelRatio;
  out.viewport = [window.innerWidth, window.innerHeight, window.outerWidth, window.outerHeight];

  if (navigator.userAgentData) {
    out.brands = navigator.userAgentData.brands;
    out.uaPlatform = navigator.userAgentData.platform;
    try {
      const hv = await navigator.userAgentData.getHighEntropyValues(
        ['platformVersion', 'architecture', 'bitness', 'uaFullVersion', 'fullVersionList', 'model']);
      out.highEntropy = hv;
    } catch (e) { out.highEntropyError = String(e); }
  }

  // canvas: fixed scene, three read-backs in one page load (stability check)
  const drawScene = () => {
    const c = document.createElement('canvas');
    c.width = 220; c.height = 70;
    const g = c.getContext('2d');
    g.textBaseline = 'top';
    g.font = '16px Arial';
    g.fillStyle = '#0a0';
    g.fillRect(2, 2, 40, 40);
    g.fillStyle = '#a00';
    g.fillRect(20, 20, 50, 30);
    g.fillStyle = 'rgba(20,60,200,0.77)';
    g.font = '17px "Times New Roman"';
    g.fillText('QA canvas \u{1F600} 0123456789', 8, 44);
    g.strokeStyle = '#333';
    g.lineWidth = 1.7;
    g.beginPath(); g.arc(150, 35, 25, 0, Math.PI * 1.7); g.stroke();
    return c;
  };
  const canvasOnce = async () => {
    const url = drawScene().toDataURL('image/png');
    return { hash: await sha(new TextEncoder().encode(url)), len: url.length };
  };
  const c1 = await canvasOnce();
  const c2 = await canvasOnce();
  const c3 = await canvasOnce();
  out.canvas = { hash: c1.hash, len: c1.len, sameTwice: c1.hash === c2.hash && c2.hash === c3.hash };

  // audio: fixed offline render, hash of the rendered samples
  try {
    const ctx = new OfflineAudioContext(1, 5000, 44100);
    const osc = ctx.createOscillator();
    osc.type = 'sawtooth';
    osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50; comp.knee.value = 40; comp.ratio.value = 12;
    comp.attack.value = 0; comp.release.value = 0.25;
    osc.connect(comp); comp.connect(ctx.destination);
    osc.start(0);
    const buf = await ctx.startRendering();
    const data = buf.getChannelData(0);
    // Hash the raw float32 bit patterns: the per-profile audio noise is ~1e-7,
    // which rounds away completely in Int16 and would hide a broken noise layer.
    out.audio = { hash: await sha(new Uint8Array(data.buffer.slice(0, data.length * 4))), n: data.length };

    const ctx2 = new OfflineAudioContext(1, 5000, 44100);
    const osc2 = ctx2.createOscillator();
    osc2.type = 'sawtooth'; osc2.frequency.value = 10000;
    const comp2 = ctx2.createDynamicsCompressor();
    comp2.threshold.value = -50; comp2.knee.value = 40; comp2.ratio.value = 12;
    comp2.attack.value = 0; comp2.release.value = 0.25;
    osc2.connect(comp2); comp2.connect(ctx2.destination);
    osc2.start(0);
    const buf2 = await ctx2.startRendering();
    const d2 = buf2.getChannelData(0);
    out.audio.sameTwice = out.audio.hash === (await sha(new Uint8Array(d2.buffer.slice(0, d2.length * 4))));
  } catch (e) { out.audio = { error: String(e) }; }

  // webgl
  try {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl');
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    out.webgl = {
      vendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
      renderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
    };
  } catch (e) { out.webgl = { error: String(e) }; }

  // spoof-detection: spoofed accessors must still print as native
  const toStr = (fn) => { try { return Function.prototype.toString.call(fn); } catch (e) { return 'THREW'; } };
  const desc = (proto, p) => {
    try { const d = Object.getOwnPropertyDescriptor(proto, p); return d && d.get ? toStr(d.get) : null; }
    catch (e) { return 'THREW'; }
  };
  out.native = {
    webdriverGetter: desc(Object.getPrototypeOf(navigator), 'webdriver'),
    platformGetter: desc(Object.getPrototypeOf(navigator), 'platform'),
    languagesGetter: desc(Object.getPrototypeOf(navigator), 'languages'),
    rtc: toStr(window.RTCPeerConnection),
    toStringSelf: toStr(Function.prototype.toString),
  };

  // global leak scan: the injected config must not survive in any global.
  const seedish = [];
  const cfgNames = [];
  for (const k of Object.keys(window)) {
    if (/AD_CONFIG|antidetect|__AD|stealth/i.test(k)) cfgNames.push(k);
    let v;
    try { v = window[k]; } catch (e) { continue; }
    if (typeof v === 'string' && v.length < 4096 && /"seed"\s*:|AD_CONFIG/.test(v)) seedish.push(k + '=string');
    if (v && typeof v === 'object') {
      try {
        const s = JSON.stringify(v);
        if (s && s.length < 20000 && /"seed"\s*:/.test(s)) seedish.push(k + '=object');
      } catch (e) {}
    }
  }
  out.leak = {
    configGlobals: cfgNames,
    seedLike: seedish,
    hasADConfig: typeof window.__AD_CONFIG__,
    // the seed number itself must not be reachable through globals
    seedProbe: typeof window.__AD_SEED__,
  };

  // webrtc: no STUN, so only host candidates appear. A private IP here is a leak.
  out.webrtc = await new Promise((resolve) => {
    const found = [];
    let pc;
    try { pc = new RTCPeerConnection({ iceServers: [] }); } catch (e) { return resolve({ error: String(e), candidates: [] }); }
    try { pc.createDataChannel('qa'); } catch (e) {}
    pc.onicecandidate = (e) => {
      if (e.candidate && e.candidate.candidate) found.push(e.candidate.candidate);
    };
    pc.createOffer().then((o) => pc.setLocalDescription(o)).catch(() => {});
    setTimeout(() => {
      const ips = [...new Set(found.map((c) => (c.split(' ') || [])[4]).filter(Boolean))];
      try { pc.close(); } catch (e) {}
      resolve({ candidates: found, ips, types: [...new Set(found.map((c) => c.split(' ')[7]).filter(Boolean))] });
    }, 1800);
  });

  out.href = location.href;

  // cross-surface consistency: two APIs that describe one fact must agree.
  out.notifPermission = (() => { try { return Notification.permission; } catch (e) { return 'ERR:' + e; } })();
  try {
    out.permQuery = (await navigator.permissions.query({ name: 'notifications' })).state;
  } catch (e) { out.permQuery = 'ERR'; }
  out.chromeRuntime = !!(window.chrome && window.chrome.runtime);

  return out;
})()`;

const PROBE_AFTER_RELOAD = String.raw`(async () => {` + SHA_JS + String.raw`
  const drawScene = () => {
    const c = document.createElement('canvas');
    c.width = 220; c.height = 70;
    const g = c.getContext('2d');
    g.textBaseline = 'top';
    g.font = '16px Arial';
    g.fillStyle = '#0a0';
    g.fillRect(2, 2, 40, 40);
    g.fillStyle = '#a00';
    g.fillRect(20, 20, 50, 30);
    g.fillStyle = 'rgba(20,60,200,0.77)';
    g.font = '17px "Times New Roman"';
    g.fillText('QA canvas \u{1F600} 0123456789', 8, 44);
    g.strokeStyle = '#333';
    g.lineWidth = 1.7;
    g.beginPath(); g.arc(150, 35, 25, 0, Math.PI * 1.7); g.stroke();
    return c;
  };
  const url = drawScene().toDataURL('image/png');
  const out = { canvas: await sha(new TextEncoder().encode(url)), href: location.href };
  try {
    const ctx = new OfflineAudioContext(1, 5000, 44100);
    const osc = ctx.createOscillator();
    osc.type = 'sawtooth'; osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50; comp.knee.value = 40; comp.ratio.value = 12;
    comp.attack.value = 0; comp.release.value = 0.25;
    osc.connect(comp); comp.connect(ctx.destination);
    osc.start(0);
    const buf = await ctx.startRendering();
    const data = buf.getChannelData(0);
    out.audio = await sha(new Uint8Array(data.buffer.slice(0, data.length * 4)));
  } catch (e) { out.audio = 'ERR:' + e; }
  return out;
})()`;

// ------------------------------------------------------------------ assertions
const rows = [];
function assert(section, name, expected, actual, ok, note) {
  const row = { section, name, expected, actual, ok, note };
  rows.push(row);
  const mark = ok ? 'PASS' : 'FAIL';
  if (!QUIET) {
    const e = fmt(expected);
    const a = fmt(actual);
    console.log(`${mark}  ${section.padEnd(10)} ${name.padEnd(26)} expected=${e} actual=${a}${note ? '   // ' + note : ''}`);
  }
  return ok;
}
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function fmt(v) {
  if (typeof v === 'string' && v.length > 96) return JSON.stringify(v.slice(0, 93) + '...');
  if (v === undefined) return 'undefined';
  return JSON.stringify(v);
}


// -------------------------------------------------------------------- one profile
async function checkProfile(prof, echo, opts = {}) {
  const p = cliJson('show', prof);
  const id = p.id;
  const tag = opts.label || id;
  if (!QUIET) console.log(`\n=== ${tag}: ${id} (${p.platform}, ${p.timezone}, ${p.screen.width}x${p.screen.height}) ===`);

  const launched = await launchProfile(id);
  const ws = new WS();
  const cdp = new Cdp(ws);
  try {
    await cdp.attach(launched.port);
    if (!QUIET) console.log(`cdp attached on ${launched.port}`);

    const base = `http://127.0.0.1:${echo.port}`;
    await cdp.goto(base + '/page');
    const r = await cdp.eval(PROBE);
    const hdr = echo.seen.get('/page')?.headers || {};

    // --- profile agreement
    assert(tag, 'userAgent', p.user_agent, r.userAgent, r.userAgent === p.user_agent);
    assert(tag, 'platform', p.platform, r.platform, r.platform === p.platform);
    assert(tag, 'languages', p.languages, r.languages, eq(p.languages, r.languages));
    assert(tag, 'timezone', p.timezone, r.timezone, r.timezone === p.timezone);
    const wantOff = expectedOffsetMinutes(p.timezone); // minutes east of UTC, from Intl
    assert(tag, 'tz offset (min east)', wantOff, -r.tzOffset, wantOff !== null && r.tzOffset === -wantOff,
      'Date.getTimezoneOffset is inverted by spec; compared in minutes-east');
    assert(tag, 'screen tuple', [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth], r.screen,
      eq([p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth], r.screen));
    assert(tag, 'devicePixelRatio', p.screen.pixel_ratio, r.devicePixelRatio, Number(r.devicePixelRatio) === Number(p.screen.pixel_ratio));
    assert(tag, 'hardwareConcurrency', p.hardware_concurrency, r.hardwareConcurrency, r.hardwareConcurrency === p.hardware_concurrency);
    // Chrome reports deviceMemory in buckets capped at 8; a 16/32 GB profile
    // must answer 8, like the real browser does.
    assert(tag, 'deviceMemory', Math.min(p.device_memory, 8), r.deviceMemory, r.deviceMemory === Math.min(p.device_memory, 8));
    assert(tag, 'webgl vendor', p.webgl.vendor, r.webgl && r.webgl.vendor, !!r.webgl && r.webgl.vendor === p.webgl.vendor);
    assert(tag, 'webgl renderer', p.webgl.renderer, r.webgl && r.webgl.renderer, !!r.webgl && r.webgl.renderer === p.webgl.renderer);
    assert(tag, 'viewport fits screen', `<${p.screen.avail_height}px tall`, r.viewport && r.viewport[1],
      !!r.viewport && r.viewport[1] < p.screen.avail_height && r.viewport[1] >= 400);

    // --- privacy negatives
    assert(tag, 'navigator.webdriver', 'undefined', r.webdriver, r.webdriver === undefined || r.webdriver === false);
    assert(tag, 'no __AD_CONFIG__ global', 'undefined', r.leak && r.leak.hasADConfig, !!r.leak && r.leak.hasADConfig === 'undefined');
    assert(tag, 'no config-name globals', '[]', r.leak && r.leak.configGlobals, !!r.leak && r.leak.configGlobals.length === 0);
    assert(tag, 'no seed in any global', '[]', r.leak && r.leak.seedLike, !!r.leak && r.leak.seedLike.length === 0);
    assert(tag, 'webdriver getter native', 'true', /native code/.test((r.native || {}).webdriverGetter || ''),
      /native code/.test((r.native || {}).webdriverGetter || ''));
    assert(tag, 'platform getter native', 'true', /native code/.test((r.native || {}).platformGetter || ''),
      /native code/.test((r.native || {}).platformGetter || ''));
    assert(tag, 'RTCPeerConnection native', 'true', /native code/.test((r.native || {}).rtc || ''),
      /native code/.test((r.native || {}).rtc || ''), (r.native || {}).rtc);
    assert(tag, 'toString not self-hosted leak', 'true', !/nativeCache|markNative|CFG/.test((r.native || {}).toStringSelf || ''),
      !/nativeCache|markNative|CFG/.test((r.native || {}).toStringSelf || ''));
    assert(tag, 'canvas stable x3 same page', 'true', r.canvas && r.canvas.sameTwice, !!(r.canvas && r.canvas.sameTwice));
    assert(tag, 'audio stable x2 same page', 'true', r.audio && r.audio.sameTwice, !!(r.audio && r.audio.sameTwice), (r.audio || {}).error);
    assert(tag, 'plugins > 0', '5', r.plugins, r.plugins > 0);
    // Per spec a PermissionStatus of 'prompt' is exposed as Notification.permission
    // 'default' (the three names are prompt/granted/denied vs default/granted/denied).
    // Headless Chrome says 'denied' in both, which is the real tell.
    const permMap = { prompt: 'default', granted: 'granted', denied: 'denied' };
    assert(tag, 'Notification.permission', permMap[r.permQuery], r.notifPermission,
      permMap[r.permQuery] === r.notifPermission,
      'headless says "denied" in both surfaces; a prompt state must read "default"');
    assert(tag, 'window.chrome.runtime', 'true', r.chromeRuntime, r.chromeRuntime === true,
      'headless exposes chrome without runtime; detectors grep for it');

    // WebRTC: no non-proxied address may reach ICE.
    const ips = (r.webrtc && r.webrtc.ips) || [];
    const privateIps = ips.filter((ip) => /^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip));
    const publicIps = ips.filter((ip) => !privateIps.includes(ip) && /^\d+\.\d+\.\d+\.\d+$/.test(ip));
    assert(tag, 'webrtc: no private ip', '[]', privateIps, privateIps.length === 0, 'candidates=' + JSON.stringify(ips));
    if (p.proxy) {
      assert(tag, 'webrtc: no public ip (proxied)', '[]', publicIps, publicIps.length === 0);
    }

    // --- JS vs request headers
    const chUa = hdr['sec-ch-ua'] || '';
    const chPlat = hdr['sec-ch-ua-platform'] || '';
    const uaHdr = hdr['user-agent'] || '';
    const acceptLang = hdr['accept-language'] || '';
    const jsPrimary = (p.languages && p.languages[0]) || '';
    assert(tag, 'header accept-language primary == JS language', jsPrimary,
      acceptLang.split(',')[0].split(';')[0].trim(),
      acceptLang.split(',')[0].split(';')[0].trim().toLowerCase() === jsPrimary.toLowerCase(),
      'wire accept-language vs navigator.languages[0]');
    assert(tag, 'mediaDevices non-empty', '>0', r.mediaDevices, r.mediaDevices > 0);
    assert(tag, 'speechSynthesis voices', '>0', r.speechVoices, r.speechVoices > 0);
    assert(tag, 'doNotTrack null', null, r.doNotTrack, r.doNotTrack === null);
    assert(tag, 'pdfViewerEnabled', true, r.pdfViewerEnabled, r.pdfViewerEnabled === true);
    const jsBrands = (r.brands || []).map((b) => `${b.brand};v="${b.version}"`);
    const hdrBrands = chUa.replace(/"/g, '').split(',').map((s) => s.trim()).filter(Boolean);
    const norm = (s) => s.replace(/"/g, '').replace(/\s+/g, '');
    assert(tag, 'header user-agent == JS', p.user_agent, uaHdr, uaHdr === r.userAgent,
      'wire user-agent header');
    assert(tag, 'header sec-ch-ua brands', jsBrands.map(norm), hdrBrands.map(norm),
      hdrBrands.length > 0 && eq(jsBrands.map(norm), hdrBrands.map(norm)),
      'wire sec-ch-ua vs navigator.userAgentData.brands');
    assert(tag, 'header sec-ch-ua-platform', '"Windows"', chPlat, norm(chPlat) === norm('"Windows"') || norm(chPlat) === 'Windows',
      'uaData.platform=' + r.uaPlatform);
    const major = (p.user_agent.match(/Chrome\/(\d+)/) || [])[1];
    assert(tag, 'uaData major == UA major', major, ((r.brands || []).find((b) => b.brand === 'Chromium') || {}).version,
      ((r.brands || []).find((b) => b.brand === 'Chromium') || {}).version === major);

    // --- engine identity: the binary that actually ran vs the story we tell.
    // crates/core/src/launch.rs `discover_chrome` prefers a *system* Edge over the
    // bundled Chrome, so a Chrome-profile may be served by msedge.exe.
    assert(tag, 'engine is Chrome (not Edge)', 'Chrome', cdp.engineName,
      cdp.engineName === 'Chrome',
      'CDP /json/version Browser=' + (cdp.info.Browser || '?') +
      '; spawn order in launch.rs:42-55 prefers Program Files Edge over bin/chrome-win64');
    assert(tag, 'engine major == profile UA major', major,
      ((cdp.info.Browser || '').split('/')[1] || '').split('.')[0],
      ((cdp.info.Browser || '').split('/')[1] || '').split('.')[0] === major,
      'a version lie is detectable via CDP /json/version and JS engine internals');
    // NOTE: cdp.engineUa (CDP's own User-Agent) is the browser's pre-emulation
    // string, so it legitimately reads HeadlessChrome/Edg in headless mode and is
    // NOT asserted here. Only page-visible values are.
    if (r.highEntropy && r.highEntropy.fullVersionList) {
      const full = (p.user_agent.match(/Chrome\/([\d.]+)/) || [])[1];
      const got = (r.highEntropy.fullVersionList.find((b) => b.brand === 'Chromium') || {}).version;
      assert(tag, 'uaData full build == UA build', full, got, got === full,
        'uaData.fullVersionList is page-visible; a synthesised x.y.0.0 build names no real Chrome release');
      assert(tag, 'UA build is a real release', 'true', !/\.0\.0\.0$/.test(full || ''),
        !/\.0\.0\.0$/.test(full || ''),
        'chrome_version_hint reads <root>/bin/chrome-version.txt; .data/bin has none, so profiles get the 159.0.0.0 fallback');
    }

    // --- stability across a reload (new document, same profile)
    await cdp.goto(base + '/reload');
    const r2 = await cdp.eval(PROBE_AFTER_RELOAD);
    assert(tag, 'canvas survives reload', r.canvas && r.canvas.hash, r2.canvas, !!(r.canvas && r2.canvas === r.canvas.hash),
      'same profile must hash identically on a new document');
    assert(tag, 'audio survives reload', r.audio && r.audio.hash, r2.audio, !!(r.audio && r2.audio === r.audio.hash));

    const hdr2 = echo.seen.get('/reload')?.headers || {};
    assert(tag, 'reload header sec-ch-ua stable', chUa, hdr2['sec-ch-ua'], hdr2['sec-ch-ua'] === chUa);

    return { id, r, p, canvas: r.canvas && r.canvas.hash, audio: r.audio && r.audio.hash };
  } finally {
    ws.close();
    killTree(launched.child.pid);
    // give Chrome a moment to release file handles before remove deletes them
    await sleep(300);
  }
}

// ------------------------------------------------------- negative control
// A green matrix is only evidence if the matrix can go red. This launches the
// same Chrome *without* the launcher (no CDP overrides, no stealth.js) and
// requires the headline checks to FAIL. If they pass on a naked browser, the
// harness is broken and every PASS above is meaningless.
async function nakedControl(echo, profA) {
  const exe = [
    path.join(ROOT, 'bin', 'chrome-win64', 'chrome.exe'),
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  ].find((p) => fs.existsSync(p));
  if (!exe) { console.log('SKIP  negative control: no chrome binary found'); return; }

  const dir = path.join(ROOT, '.data', 'qa-naked');
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  const child = spawn(exe, [
    `--user-data-dir=${dir}`, '--remote-debugging-port=0', '--headless=new',
    '--no-sandbox', '--disable-gpu', '--use-angle=swiftshader', '--no-first-run',
    'about:blank',
  ], { stdio: 'ignore' });

  const portFile = path.join(dir, 'DevToolsActivePort');
  let port = 0;
  try {
    const t0 = Date.now();
    while (Date.now() - t0 < 30000) {
      if (fs.existsSync(portFile)) {
        const p = parseInt(fs.readFileSync(portFile, 'utf8').trim(), 10);
        if (p > 0) { try { await httpJson(`http://127.0.0.1:${p}/json/version`); port = p; break; } catch {} }
      }
      await sleep(150);
    }
    if (!port) throw new Error('naked chrome never opened CDP');

    const ws = new WS();
    const cdp = new Cdp(ws);
    try {
      await cdp.attach(port);
      await cdp.goto(`http://127.0.0.1:${echo.port}/page`);
      const r = await cdp.eval(PROBE);
      const hdr = echo.seen.get('/page')?.headers || {};
      const p = profA;
      console.log('\n--- negative control: naked Chrome (each of these MUST fail the spoof) ---');
      const brand = hdr['sec-ch-ua'] || '';
      assert('naked', 'webdriver NOT hidden', 'true', String(r.webdriver), r.webdriver === true,
        'raw Chrome reports navigator.webdriver=true');
      assert('naked', 'UA is HeadlessChrome', 'true', /HeadlessChrome/.test(hdr['user-agent'] || ''),
        /HeadlessChrome/.test(hdr['user-agent'] || ''));
      assert('naked', 'UA != profile UA', 'false', r.userAgent === p.user_agent, r.userAgent !== p.user_agent);
      assert('naked', 'sec-ch-ua != profile brands', 'false', brand === chUaFor(p), brand !== chUaFor(p), brand);
      // hardwareConcurrency is deliberately not asserted here: on a host whose
      // core count happens to equal the profile's it is a false failure.
      assert('naked', 'tz != profile tz', 'false', r.timezone === p.timezone, r.timezone !== p.timezone,
        `${r.timezone} vs ${p.timezone}`);
      assert('naked', 'screen != profile screen', 'false', eq(r.screen, [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth]),
        !eq(r.screen, [p.screen.width, p.screen.height, p.screen.avail_width, p.screen.avail_height, p.screen.color_depth]), JSON.stringify(r.screen));
      assert('naked', 'WebGL renderer not spoofed', 'false', r.webgl && r.webgl.renderer === p.webgl.renderer,
        !!(r.webgl && r.webgl.renderer !== p.webgl.renderer), (r.webgl || {}).renderer);
    } finally {
      ws.close();
    }
  } finally {
    killTree(child.pid);
    await sleep(400);
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}

function chUaFor(p) {
  // What the wire sec-ch-ua would have to be for this profile: derived from the
  // profile UA, independent of ua_metadata() in fingerprint.rs.
  const major = (p.user_agent.match(/Chrome\/(\d+)/) || [, '0'])[1];
  const grease = ['Not_A Brand', 'Not.A/Brand', 'Not A Brand', 'Not_A Brand/1'][major % 4];
  return `"${grease}";v="${major % 7}", "Chromium";v="${major}", "Google Chrome";v="${major}"`;
}

async function main() {
  if (!QUIET) {
    console.log(`cli   ${CLI}`);
    console.log(`home  ${HOME}`);
    console.log(`mode  ${HEADED ? 'headed' : 'headless-new'}`);
  }

  const proxyUrl = pickProxy();
  if (!QUIET) console.log(`proxy ${proxyUrl || 'none reachable -> direct'}`);

  const echo = await startEcho();
  const created = [];
  const started = Date.now();
  let failed = 0;
  try {
    // profile A: direct
    idempotentRemove('qa-live-a');
    cli('create', 'qa-live-a');
    created.push('qa-live-a');

    // profile B: proxy if one is reachable (also proves different seeds -> different noise)
    idempotentRemove('qa-live-b');
    if (proxyUrl) cli('create', 'qa-live-b', '--proxy', proxyUrl);
    else cli('create', 'qa-live-b');
    created.push('qa-live-b');

    const a = await checkProfile('qa-live-a', echo, { label: 'A(direct)' });
    const b = await checkProfile('qa-live-b', echo, { label: 'B(' + (proxyUrl ? 'proxy' : 'direct') + ')' });

    console.log('');
    assert('noise', 'canvas differs A vs B', 'different', [a.canvas.slice(0, 12), b.canvas.slice(0, 12)],
      !!a.canvas && !!b.canvas && a.canvas !== b.canvas, 'same content, different seeds');
    assert('noise', 'audio differs A vs B', 'different', [a.audio.slice(0, 12), b.audio.slice(0, 12)],
      !!a.audio && !!b.audio && a.audio !== b.audio);

    await nakedControl(echo, a.p);
  } catch (e) {
    failed++;
    console.log('FAIL  harness            error                     ' + (e && e.stack ? e.stack.split('\n').slice(0, 4).join(' | ') : e));
  } finally {
    echo.server.close();
    for (const id of created) {
      if (KEEP) { console.log(`kept profile ${id} (--keep)`); continue; }
      // Chrome releases file handles lazily on Windows; retry briefly.
      let ok = false;
      for (let i = 0; i < 12 && !ok; i++) {
        try { cli('remove', id); ok = true; }
        catch (e) { if (i === 11) console.log(`cleanup: remove ${id}: ${e.message}`); else await sleep(400); }
      }
    }
  }

  const pass = rows.filter((r) => r.ok).length;
  const fail = rows.length - pass;
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  console.log(`\n${pass} pass / ${fail} fail / ${rows.length} checks in ${secs}s${failed ? ` · harness errors: ${failed}` : ''}`);
  if (fail || failed) {
    console.log('\nfailed checks:');
    for (const r of rows.filter((x) => !x.ok)) {
      console.log(`  ${r.section} / ${r.name}: expected ${fmt(r.expected)} got ${fmt(r.actual)}${r.note ? ' // ' + r.note : ''}`);
    }
    process.exitCode = 1;
  }
  return { pass, fail, rows };
}

function idempotentRemove(id) {
  if (fs.existsSync(path.join(HOME, 'profiles', id))) {
    try { cli('remove', id); } catch (e) { console.log('pre-clean: ' + e.message); }
  }
}

function pickProxy() {
  try {
    const list = JSON.parse(fs.readFileSync(path.join(HOME, 'proxies.json'), 'utf8'));
    for (const x of list) {
      if (!x || !x.host || !x.port) continue;
      const url = x.user
        ? `${x.scheme || 'http'}://${encodeURIComponent(x.user)}:${encodeURIComponent(x.pass || '')}@${x.host}:${x.port}`
        : `${x.scheme || 'http'}://${x.host}:${x.port}`;
      return url; // ponytail: first entry, no latency probing; the launch path dials it anyway
    }
  } catch {}
  return null;
}

main().then((r) => {
  if (process.env.LIVE_CHECK_JSON) console.log(JSON.stringify(r, null, 2));
}).catch((e) => {
  console.error(e && e.stack ? e.stack : e);
  process.exit(2);
});
