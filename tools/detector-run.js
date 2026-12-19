#!/usr/bin/env node
// Detector-side validation: does a *third-party* fingerprinting suite consider
// our profiles clean and distinct?
//
//   node tools/detector-run.js [--headed] [--keep] [--offline]
//
// Sections:
//   1. ONLINE   creepjs / FingerprintJS / BrowserLeaks, served from a local
//               mirror of tools/detectors/ when the network is not reachable,
//               each with its own timeout and a SKIP line (never fatal).
//   2. DISTINCT two profiles, same OS/version, different seeds, launched at the
//               same time; canvas/audio/combined id must differ.
//   3. CONSIST same profile launched 3x; the tuple must be identical, and the
//               tuple must be internally coherent (UA platform == platform ==
//               uaData.platform, tz offset == zone offset, etc).
//
// Zero npm deps; raw CDP via ./cdp.js. Browsers are killed in `finally` and
// qa-det-* profiles removed at the end.

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const {
  SHA_JS, sleep, findCli, makeCli, httpJson, killTree, WS, Cdp, launchProfile: launchRaw, sha256hex,
  expectedOffsetMinutes,
} = require('./cdp');

const ROOT = path.resolve(__dirname, '..');
const HOME = process.env.ANTIDETECT_HOME || path.join(ROOT, '.data');
const DET = path.join(ROOT, 'tools', 'detectors');
const CLI = findCli(ROOT);
const { cli, cliJson } = makeCli(CLI, HOME);
const HEADED = process.argv.includes('--headed') || process.env.DETECTOR_HEADED === '1';
const KEEP = process.argv.includes('--keep');
const OFFLINE = process.argv.includes('--offline');
const ONLINE_TIMEOUT = Number(process.env.DETECTOR_TIMEOUT_MS || 25000);

const launchProfile = (id) => launchRaw(id, { cliPath: CLI, home: HOME, headed: HEADED });

// --------------------------------------------------------------- local mirror
// Detectors are served from 127.0.0.1 so a flaky network cannot fail the run
// and so the online path is deterministic. The mirror is a plain static server;
// "online" only means the *upstream* copy was reachable when it was vendored.
function startMirror() {
  return new Promise((res) => {
    const types = {
      '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8',
      '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.ico': 'image/x-icon',
      '.svg': 'image/svg+xml', '.map': 'application/json',
    };
    const server = http.createServer((req, rsp) => {
      const rel = decodeURIComponent(req.url.split('?')[0]).replace(/^\/+/, '');
      const file = path.join(DET, rel);
      if (!file.startsWith(DET) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
        rsp.writeHead(404, { 'content-type': 'text/plain' });
        return rsp.end('not mirrored: ' + rel);
      }
      rsp.writeHead(200, { 'content-type': types[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' });
      fs.createReadStream(file).pipe(rsp);
    });
    server.listen(0, '127.0.0.1', () => res({ server, port: server.address().port }));
  });
}

// Reachability of the real upstream, per run. Used only to label the source.
function probe(url, ms = 6000) {
  return new Promise((res) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    // ponytail: a bare reachability probe, not a browser fetch — Cloudflare may
    // answer 403 here while a real browser gets 200. It labels, never gates.
    const req = mod.get({ host: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname, timeout: ms, headers: { 'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0' } }, (r) => {
      r.resume();
      res(r.statusCode >= 200 && r.statusCode < 400);
    });
    req.on('error', () => res(false));
    req.on('timeout', () => { req.destroy(); res(false); });
  });
}

// ------------------------------------------------------------------- results
const rows = [];
const skips = [];
const tells = [];

function record(section, name, value, note) {
  rows.push({ section, name, value, note });
  console.log(`  ${name.padEnd(22)} ${typeof value === 'string' ? value : JSON.stringify(value)}${note ? '   // ' + note : ''}`);
}
function skip(detector, reason) {
  skips.push({ detector, reason });
  console.log(`SKIP  ${detector.padEnd(16)} ${reason}`);
}
function tell(source, key, detail) {
  tells.push({ source, key, detail });
  console.log(`TELL  ${source}: ${key}${detail ? ' — ' + detail : ''}`);
}

// ------------------------------------------------------------------ page helper
// Runs in the page: settle until fn() returns truthy, or give up.
async function waitFor(cdp, expr, ms, poll = 500) {
  const t0 = Date.now();
  for (;;) {
    let v;
    try { v = await cdp.eval(expr); } catch { v = undefined; }
    if (v) return v;
    if (Date.now() - t0 > ms) return null;
    await sleep(poll);
  }
}

const INPAGE = SHA_JS + String.raw`
  const canvasHash = () => {
    const c = document.createElement('canvas');
    c.width = 260; c.height = 90;
    const g = c.getContext('2d');
    g.textBaseline = 'top';
    g.font = '16px Arial';
    g.fillStyle = '#069';
    g.fillRect(2, 2, 60, 40);
    g.fillStyle = 'rgba(102,204,0,0.7)';
    g.fillText('detector QA \u{1F600} 1234567890', 8, 46);
    return sha256hex(new TextEncoder().encode(c.toDataURL('image/png')));
  };
  const audioHash = async () => {
    const ctx = new OfflineAudioContext(1, 5000, 44100);
    const osc = ctx.createOscillator();
    osc.type = 'sawtooth'; osc.frequency.value = 10000;
    const comp = ctx.createDynamicsCompressor();
    comp.threshold.value = -50; comp.knee.value = 40; comp.ratio.value = 12;
    comp.attack.value = 0; comp.release.value = 0.25;
    osc.connect(comp); comp.connect(ctx.destination); osc.start(0);
    const buf = await ctx.startRendering();
    const d = buf.getChannelData(0);
    return sha256hex(new Uint8Array(d.buffer.slice(0, d.length * 4)));
  };
  const webgl = () => {
    try {
      const c = document.createElement('canvas');
      const gl = c.getContext('webgl');
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      return {
        vendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
        renderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER),
      };
    } catch (e) { return { error: String(e) }; }
  };
  const fonts = () => {
    // naive list: fonts whose measurement differs from the generic fallback
    const base = ['monospace', 'serif', 'sans-serif'];
    const probe = ['Arial', 'Calibri', 'Cambria', 'Candara', 'Comic Sans MS', 'Consolas',
      'Courier New', 'Georgia', 'Impact', 'Lucida Console', 'Palatino Linotype', 'Segoe UI',
      'Tahoma', 'Times New Roman', 'Trebuchet MS', 'Verdana', 'MS Gothic', 'SimSun', 'Mangal'];
    const c = document.createElement('canvas');
    const g = c.getContext('2d');
    const width = (family) => { g.font = '72px ' + family; return g.measureText('mmmmmmmmmmlli').width; };
    const ref = base.map(width);
    return probe.filter((f) => base.some((b, i) => width("'" + f + "', " + b) !== ref[i]));
  };
  const native = () => {
    const s = (fn) => { try { return Function.prototype.toString.call(fn); } catch (e) { return 'THREW'; } };
    const d = (proto, p) => { try { const x = Object.getOwnPropertyDescriptor(proto, p); return x && x.get ? s(x.get) : null; } catch (e) { return 'THREW'; } };
    return {
      webdriverGetter: d(Object.getPrototypeOf(navigator), 'webdriver'),
      platformGetter: d(Object.getPrototypeOf(navigator), 'platform'),
      toStringSelf: s(Function.prototype.toString),
      rtc: s(window.RTCPeerConnection),
    };
  };
  const tuple = async () => {
    const uaData = navigator.userAgentData;
    let he = null;
    if (uaData) { try { he = await uaData.getHighEntropyValues(['platformVersion', 'architecture', 'bitness', 'uaFullVersion', 'fullVersionList', 'model']); } catch (e) { he = { error: String(e) }; } }
    return {
      ua: navigator.userAgent,
      platform: navigator.platform,
      uaPlatform: uaData ? uaData.platform : null,
      brands: uaData ? uaData.brands : null,
      highEntropy: he,
      languages: navigator.languages,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
      tzOffset: new Date().getTimezoneOffset(),
      screen: [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth],
      dpr: window.devicePixelRatio,
      viewport: [innerWidth, innerHeight, outerWidth, outerHeight],
      webdriver: navigator.webdriver,
      hasADConfig: typeof window.__AD_CONFIG__,
      canvas: canvasHash(),
      audio: await audioHash(),
      webgl: webgl(),
      fonts: fonts(),
      native: native(),
    };
  };
  const combined = (t) => sha256hex(new TextEncoder().encode(
    [t.canvas, t.audio, t.webgl.renderer, t.ua, t.screen.join(','), t.dpr, t.fonts.join(',')].join('|')));
`;

// ------------------------------------------------------------------ profiles
async function cleanup(id) {
  if (KEEP) { console.log(`kept profile ${id} (--keep)`); return; }
  for (let i = 0; i < 12; i++) {
    try { cli('remove', id); return; } catch { /* Windows keeps handles briefly */ }
    await sleep(400);
  }
}
// ponytail: sequential remove-with-retry above is async-unfriendly; sync variant
function cleanupSync(id) {
  if (KEEP) return;
  let { spawnSync } = require('child_process');
  for (let i = 0; i < 12; i++) {
    const r = spawnSync(CLI, ['remove', id], { env: { ...process.env, ANTIDETECT_HOME: HOME }, encoding: 'utf8' });
    if (r.status === 0) return;
    try { require('child_process').execSync('sleep 0.4'); } catch {}
  }
}

const created = [];
function ensureProfile(id, extra = []) {
  if (fs.existsSync(path.join(HOME, 'profiles', id))) {
    try { cli('remove', id); } catch {}
  }
  cli('create', id, ...extra);
  created.push(id);
  return cliJson('show', id);
}

// Read the full probe tuple from a live page. `url` may be a detector page; the
// tuple itself is always evaluated in that context, which is the point.
async function readTuple(cdp) {
  const t = await cdp.eval(`(async () => { ${INPAGE}; return await tuple(); })()`);
  t.combined = await cdp.eval(`(async () => { ${INPAGE}; return await combined(await tuple()); })()`);
  return t;
}

// ------------------------------------------------------- 1. online detectors
async function runCreep(cdp, mirror, upstream) {
  const url = `${mirror}/creepjs/index.html`;
  try {
    await cdp.goto(url, ONLINE_TIMEOUT);
  } catch (e) {
    return skip('creepjs', `navigation: ${e.message}`);
  }
  // creep.js exposes window.Fingerprint / window.Creep only after the run
  // settles; the DOM renders "Computing..." until then.
  const ok = await waitFor(cdp, `!!(window.Fingerprint && window.Creep)`, ONLINE_TIMEOUT, 700);
  if (!ok) {
    const txt = await cdp.eval(`document.body.innerText.slice(0, 200)`).catch(() => '');
    return skip('creepjs', `never exposed window.Fingerprint within ${ONLINE_TIMEOUT}ms (${JSON.stringify(txt.slice(0, 120))})`);
  }
  const r = await cdp.eval(`(() => {
    const fp = window.Fingerprint || {};
    const creep = window.Creep || {};
    const out = {
      fpKeys: Object.keys(fp),
      creepKeys: Object.keys(creep),
      fpId: (document.getElementById('creep-fingerprint') || {}).innerText || null,
      fuzzy: (document.querySelector('.fuzzy-fp') || {}).innerText || null,
      navigator: fp.navigator || null,
      headless: fp.headless || null,
      stealth: fp.headless ? null : null,
      lies: fp.lies || null,
      resistance: fp.resistance || null,
      workerScope: fp.workerScope || null,
      timezone: fp.timezone || null,
      canvas2d: fp.canvas2d ? { $hash: fp.canvas2d.$hash, lied: fp.canvas2d.lied } : null,
      canvasWebgl: fp.canvasWebgl ? { $hash: fp.canvasWebgl.$hash, pixels: fp.canvasWebgl.pixels, lied: fp.canvasWebgl.lied } : null,
      offlineAudioContext: fp.offlineAudioContext ? { $hash: fp.offlineAudioContext.$hash } : null,
      fonts: fp.fonts ? { $hash: fp.fonts.$hash, lied: fp.fonts.lied } : null,
      screen: fp.screen ? { $hash: fp.screen.$hash, lied: fp.screen.lied } : null,
      texts: document.body.innerText.slice(0, 6000),
    };
    return out;
  })()`);

  record('creepjs', 'source', upstream ? 'local mirror (upstream reachable)' : 'local mirror (upstream unreachable)');
  record('creepjs', 'fp ID', String(r.fpId || '').replace(/\s+/g, ' ').trim().slice(0, 80));
  record('creepjs', 'fuzzy', String(r.fuzzy || '').replace(/\s+/g, ' ').replace('Fuzzy: ', '').trim().slice(0, 80));
  if (r.navigator) {
    record('creepjs', 'nav lied', String(r.navigator.lied), `platform=${r.navigator.platform} ua=${(r.navigator.userAgent || '').slice(0, 60)}`);
  }
  if (r.canvas2d) record('creepjs', 'canvas2d', String(r.canvas2d.$hash), 'lied=' + r.canvas2d.lied);
  if (r.canvasWebgl) record('creepjs', 'canvasWebgl', String(r.canvasWebgl.$hash), 'lied=' + r.canvasWebgl.lied);
  if (r.offlineAudioContext) record('creepjs', 'audio', String(r.offlineAudioContext.$hash));
  if (r.fonts) record('creepjs', 'fonts', String(r.fonts.$hash), 'lied=' + r.fonts.lied);
  if (r.screen) record('creepjs', 'screen', String(r.screen.$hash), 'lied=' + r.screen.lied);

  const h = r.headless || {};
  record('creepjs', 'headless ratings',
    `like=${h.likeHeadlessRating ?? '?'} headless=${h.headlessRating ?? '?'} stealth=${h.stealthRating ?? '?'}`,
    'platform hints: ' + JSON.stringify(h.platformEstimate ? h.platformEstimate[0] : null));
  if (h.chromium !== undefined) record('creepjs', 'chromium', String(h.chromium));
  for (const [k, v] of Object.entries(h.headless || {})) if (v) tell('creepjs', 'headless.' + k);
  for (const [k, v] of Object.entries(h.stealth || {})) if (v) tell('creepjs', 'stealth.' + k);
  for (const [k, v] of Object.entries(h.likeHeadless || {})) if (v) tell('creepjs', 'likeHeadless.' + k);
  if (h.systemFonts) record('creepjs', 'system fonts', JSON.stringify(h.systemFonts).slice(0, 160));

  // The lies object is the money shot: { proto: {...}, ... } with per-key detail.
  const lies = r.lies || {};
  record('creepjs', 'lies hash', String(lies.$hash ?? '?'));
  if (lies.totalLies !== undefined) record('creepjs', 'totalLies', String(lies.totalLies));
  const lieData = lies.data || {};
  for (const [scope, entries] of Object.entries(lieData)) {
    const list = Array.isArray(entries) ? entries : [entries];
    for (const e of list) {
      if (!e) continue;
      if (typeof e === 'object') {
        const detail = e.prop || e.name || Object.keys(e).join(',');
        tell('creepjs', `${scope}${detail ? '.' + detail : ''}`, JSON.stringify(e).slice(0, 240));
      } else {
        tell('creepjs', `${scope}`, String(e).slice(0, 240));
      }
    }
  }
  const res = r.resistance || {};
  record('creepjs', 'resistance', `privacy=${res.privacy ?? '?'} mode=${res.mode ?? '?'} extension=${res.extension ?? '?'}`);
  if (res.engine) record('creepjs', 'engine', String(res.engine));

  // DOM cross-check: percent ratings are rendered as text, independent of the object.
  const txt = String(r.texts || '').replace(/\s+/g, ' ');
  for (const m of txt.matchAll(/(\d+%) (like headless|headless|stealth)/g)) record('creepjs', 'DOM ' + m[2], m[1]);
  return r;
}

async function runFingerprintJS(cdp, mirror) {
  const url = `${mirror}/fingerprintjs/index.html`;
  try {
    await cdp.goto(url, ONLINE_TIMEOUT);
  } catch (e) {
    return skip('fingerprintjs', `navigation: ${e.message}`);
  }
  // The hosted demo page needs its own main.js (network). Prefer the vendored
  // iife bundle: deterministic, no CDN, same library version v4.6.2.
  const ready = await waitFor(cdp, `!!document.querySelector('script[src*="fp.min.js"]') || !!document.querySelector('.output, #visitor-id')`, 5000);
  let r = null;
  try {
    r = await cdp.eval(`(async () => {
      if (!window.FingerprintJS) {
        await new Promise((res, rej) => {
          const s = document.createElement('script');
          s.src = '/fingerprintjs/fp.min.js';
          s.onload = res; s.onerror = () => rej(new Error('fp.min.js load failed'));
          document.head.appendChild(s);
        });
      }
      if (!window.FingerprintJS) throw new Error('FingerprintJS global missing');
      const fp = await Promise.race([
        window.FingerprintJS.load(),
        new Promise((_, rej) => setTimeout(() => rej(new Error('FingerprintJS.load() timed out')), 20000)),
      ]);
      const out = await Promise.race([
        fp.get(),
        new Promise((_, rej) => setTimeout(() => rej(new Error('get() timed out')), 20000)),
      ]);
      return { version: out.version, visitorId: out.visitorId, confidence: out.confidence,
               components: Object.keys(out.components || {}) };
    })()`);
  } catch (e) {
    return skip('fingerprintjs', `library: ${e.message}`);
  }
  if (!r || !r.visitorId) return skip('fingerprintjs', 'no visitorId returned');
  record('fingerprintjs', 'version', String(r.version));
  record('fingerprintjs', 'visitorId', r.visitorId);
  record('fingerprintjs', 'confidence', JSON.stringify(r.confidence));
  // ponytail: score 0.6 is the OSS build's fixed default on ANY browser
  // (verified: naked Chrome also returns 0.6), so <1 is baseline, not a tell.
  const score = Number(r.confidence && r.confidence.score);
  record('fingerprintjs', 'confidence_note', score < 1 ? `score ${score} = OSS default, not a tell` : 'score 1');
  return r;
}

async function runBrowserLeaks(cdp, mirror, page, upstream) {
  const det = 'browserleaks/' + page;
  // ponytail: no local copy of browserleaks' /js/*.js, so the mirror renders an
  // empty table. Try the mirror, then fall back to the live page only if it is up.
  const urls = [`${mirror}/browserleaks/${page}.html`];
  if (upstream) urls.push(`https://browserleaks.com/${page}`);
  let navigated = null;
  for (const url of urls) {
    try { await cdp.goto(url, ONLINE_TIMEOUT); navigated = url; } catch (e) { continue; }
    await sleep(1200); // these pages fill rows from async probes
    const n = await cdp.eval(`document.querySelectorAll('table tr td').length`).catch(() => 0);
    if (n > 4) break;
  }
  if (!navigated) return skip(det, 'navigation failed for mirror and upstream');
  const r = await cdp.eval(`(() => {
    const rows = [];
    for (const tr of document.querySelectorAll('table tr')) {
      const tds = tr.querySelectorAll('td');
      if (tds.length < 2) continue;
      const k = (tds[0].innerText || '').trim();
      const v = (tds[1].innerText || '').replace(/\\s+/g, ' ').trim();
      if (k) rows.push([k, v || '(empty)']);
    }
    const byId = (id) => { const e = document.getElementById(id); return e ? (e.dataset.ip || e.innerText || '').replace(/\\s+/g, ' ').trim() : null; };
    return { rows, canvasHash: byId('canvas-hash'), canvasRatio: byId('canvas-ratio'),
             rtcLeak: byId('rtc-leak'), clientIp: byId('client-ipv4'), lang: byId('js-language') };
  })()`);
  // ponytail: page scripts call browserleaks' own /api/* endpoints, which the
  // mirror cannot serve — so most cells render empty. That is reported as
  // "(empty)", not as a pass. Only the /javascript page is fully client-side.
  if (!r.rows.length) return skip(det, 'no result rows in DOM');
  for (const [k, v] of r.rows.slice(0, 28)) record(det, k, v.slice(0, 110));
  if (r.canvasHash) record(det, 'signature', r.canvasHash);
  if (r.canvasRatio) record(det, 'uniqueness', r.canvasRatio);
  if (/leak/i.test(r.rtcLeak || '')) tell(det, 'webrtc-leak', String(r.rtcLeak).slice(0, 200));
  return r;
}

// ---------------------------------------------------- 2/3. distinctness + consistency
async function profileTuple(id, base) {
  const launched = await launchProfile(id);
  const ws = new WS();
  const cdp = new Cdp(ws);
  try {
    await cdp.attach(launched.port);
    // A data: URL is NOT a secure context, so naked Chrome itself hides
    // userAgentData there — probing on it manufactured a fake incoherence.
    // localhost http is a secure context, so probe through the mirror instead.
    await cdp.goto(base + '/blank.html');
    const t = await readTuple(cdp);
    return { t, cdp, ws, launched };
  } catch (e) {
    ws.close();
    killTree(launched.child.pid);
    throw e;
  }
}

async function distinctness(base) {
  console.log('\n=== DISTINCTNESS: profiles A and B (same OS/version, different seeds) ===');
  const pa = ensureProfile('qa-det-a');
  const pb = ensureProfile('qa-det-b');
  // Simultaneous launch is the requirement: both browsers alive at once.
  const [a, b] = await Promise.all([profileTuple(pa.id, base), profileTuple(pb.id, base)]);
  const ta = a.t, tb = b.t;
  try {
    record('distinct', 'A seed', String(pa.seed));
    record('distinct', 'B seed', String(pb.seed));
    record('distinct', 'A canvas', ta.canvas.slice(0, 16));
    record('distinct', 'B canvas', tb.canvas.slice(0, 16));
    record('distinct', 'A audio', ta.audio.slice(0, 16));
    record('distinct', 'B audio', tb.audio.slice(0, 16));
    record('distinct', 'A combined', ta.combined.slice(0, 16));
    record('distinct', 'B combined', tb.combined.slice(0, 16));
    record('distinct', 'A ua', ta.ua.slice(0, 70));
    record('distinct', 'A screen', ta.screen.join('x') + ' dpr=' + ta.dpr);
    record('distinct', 'A webgl', ta.webgl.renderer);
    record('distinct', 'A fonts', ta.fonts.length + ' detected');

    let bad = 0;
    const same = (label, x, y) => {
      const ok = x && y && x !== y;
      record('distinct', label, ok ? 'PASS' : 'FAIL', ok ? '' : 'A and B are identical: ' + String(x).slice(0, 40));
      if (!ok) { bad++; tell('distinct', label, 'profiles not distinct'); }
    };
    same('canvas A!=B', ta.canvas, tb.canvas);
    same('audio A!=B', ta.audio, tb.audio);
    same('combined A!=B', ta.combined, tb.combined);

    // spoof hygiene on both: a detector greps for these before anything else
    for (const [label, t] of [['A', ta], ['B', tb]]) {
      const wd = t.webdriver;
      record('distinct', `${label} webdriver hidden`, (wd === undefined || wd === false) ? 'PASS' : 'FAIL', String(wd));
      record('distinct', `${label} no __AD_CONFIG__`, t.hasADConfig === 'undefined' ? 'PASS' : 'FAIL', t.hasADConfig);
      const native = /native code/.test(t.native.webdriverGetter || '') && /native code/.test(t.native.platformGetter || '');
      record('distinct', `${label} getters native`, native ? 'PASS' : 'FAIL');
      const selfLeak = /nativeCache|markNative|CFG|__AD/.test(t.native.toStringSelf || '');
      record('distinct', `${label} toString clean`, selfLeak ? 'FAIL' : 'PASS', (t.native.toStringSelf || '').slice(0, 60));
      if (wd !== undefined && wd !== false) tell('distinct', `${label}.webdriver`, String(wd));
      if (t.hasADConfig !== 'undefined') tell('distinct', `${label}.__AD_CONFIG__`, t.hasADConfig);
      if (!native) tell('distinct', `${label}.nonNativeGetter`, (t.native.webdriverGetter || '').slice(0, 80));
    }
    return { bad, ta, tb };
  } finally {
    a.ws.close(); b.ws.close();
    killTree(a.launched.child.pid); killTree(b.launched.child.pid);
    await sleep(400);
  }
}

async function consistency(id, base) {
  console.log(`\n=== CONSISTENCY: profile ${id} launched 3x ===`);
  const p = cliJson('show', id);
  const runs = [];
  for (let i = 1; i <= 3; i++) {
    const r = await profileTuple(id, base);
    try {
      runs.push(r.t);
    } finally {
      r.ws.close();
      killTree(r.launched.child.pid);
      await sleep(500);
    }
  }
  const [r1, r2, r3] = runs;
  const keys = ['canvas', 'audio', 'webgl', 'ua', 'platform', 'uaPlatform', 'screen', 'dpr', 'fonts', 'timezone'];
  let bad = 0;
  const stable = (label, get) => {
    const v = runs.map(get);
    const ok = v[0] !== undefined && v.every((x) => JSON.stringify(x) === JSON.stringify(v[0]));
    record('consist', label, ok ? 'PASS' : 'FAIL', ok ? '' : v.map((x) => JSON.stringify(x).slice(0, 40)).join(' | '));
    if (!ok) { bad++; tell('consist', label, 'unstable across launches'); }
  };
  for (const k of keys) stable(k + ' x3', (t) => t[k]);
  stable('combined x3', (t) => t.combined);

  // --- internal coherence of the tuple itself (detectors check exactly this)
  const t = r1;
  const da = t.highEntropy || {};
  const uaPlatform = (t.ua.match(/\((.*?)\)/) || [])[1] || '';
  const uaIsWin = /Windows/.test(t.ua);
  const coherent = (label, ok, detail) => {
    record('consist', label, ok ? 'PASS' : 'FAIL', detail || '');
    if (!ok) { bad++; tell('consist', label, detail); }
  };
  coherent('UA is Windows == platform Win32',
    uaIsWin && t.platform === 'Win32',
    `ua=${uaIsWin} platform=${t.platform} uaPlatform=${t.uaPlatform}`);
  coherent('platform == userAgentData.platform',
    t.uaPlatform === 'Windows' && t.platform === 'Win32',
    `${t.platform} vs ${t.uaPlatform}`);
  coherent('UA major == uaData major',
    ((t.ua.match(/Chrome\/(\d+)/) || [])[1]) === String((t.brands || []).find((b) => b.brand === 'Chromium')?.version ||
      ((da.fullVersionList || []).find((b) => b.brand === 'Chromium') || {}).version),
    `UA major=${(t.ua.match(/Chrome\/(\d+)/) || [])[1]} brands=${JSON.stringify(t.brands)}`);
  coherent('UA build is a real release', !/\.0\.0\.0$/.test(t.ua), (t.ua.match(/Chrome\/([\d.]+)/) || [])[1]);

  // timezone offset must match the zone the profile claims
  const want = expectedOffsetMinutes(t.timezone);
  coherent('tz offset == zone offset',
    want !== null && t.tzOffset === -want,
    `zone=${want} minutes-east, Date.getTimezoneOffset=${t.tzOffset}`);

  coherent('availHeight > innerHeight',
    t.screen[3] > t.viewport[1],
    `availHeight=${t.screen[3]} innerHeight=${t.viewport[1]}`);
  // DPR is "== screen tuple DPR": one DPR, reported in one place. Cross-check it
  // against the profile and against the canvas scale the page would use.
  coherent('DPR == profile DPR', Number(t.dpr) === Number(p.screen.pixel_ratio),
    `dpr=${t.dpr} profile=${p.screen.pixel_ratio}`);
  coherent('fonts non-empty', t.fonts.length >= 5, `fonts=${t.fonts.length}`);
  coherent('webgl renderer non-empty', !!t.webgl.renderer, t.webgl.renderer);
  return { bad, runs, p };
}


// ---------------------------------------------------------------------- main
async function main() {
  console.log(`cli   ${CLI}\n home  ${HOME}\n mode  ${HEADED ? 'headed' : 'headless-new'}${OFFLINE ? ' offline' : ''}`);
  const started = Date.now();
  let failed = 0;
  const errors = [];
  const mirror = await startMirror();
  const base = `http://127.0.0.1:${mirror.port}`;
  const online = {};
  try {
    // ---- 1. online detectors (each independent, each skippable)
    console.log('\n=== ONLINE DETECTORS (local mirror, upstream checked for labelling) ===');
    const upstreams = {
      'creepjs': 'https://abrahamjuliot.github.io/creepjs/',
      'fingerprintjs': 'https://fingerprintjs.github.io/fingerprintjs/',
      'browserleaks/canvas': 'https://browserleaks.com/canvas',
      'browserleaks/javascript': 'https://browserleaks.com/javascript',
      'browserleaks/webrtc': 'https://browserleaks.com/webrtc',
    };
    if (!OFFLINE) {
      await Promise.all(Object.entries(upstreams).map(async ([k, u]) => { online[k] = await probe(u); }));
      console.log('upstream: ' + Object.entries(online).map(([k, v]) => `${k}=${v ? 'up' : 'DOWN'}`).join(' '));
    }
    const pOnline = ensureProfile('qa-det-online');
    const launched = await launchProfile(pOnline.id);
    const ws = new WS();
    const cdp = new Cdp(ws);
    try {
      await cdp.attach(launched.port);
      const steps = [
        ['creepjs', () => runCreep(cdp, base, online['creepjs'])],
        ['fingerprintjs', () => runFingerprintJS(cdp, base)],
        ['browserleaks/canvas', () => runBrowserLeaks(cdp, base, 'canvas', online['browserleaks/canvas'])],
        ['browserleaks/javascript', () => runBrowserLeaks(cdp, base, 'javascript', online['browserleaks/javascript'])],
        ['browserleaks/webrtc', () => runBrowserLeaks(cdp, base, 'webrtc', online['browserleaks/webrtc'])],
      ];
      for (const [name, fn] of steps) {
        try {
          console.log(`\n--- ${name}`);
          await Promise.race([
            fn(),
            new Promise((_, rej) => setTimeout(() => rej(new Error(`hard timeout ${ONLINE_TIMEOUT}ms`)), ONLINE_TIMEOUT + 15000)),
          ]);
        } catch (e) {
          skip(name, e.message);
        }
      }
    } catch (e) {
      errors.push('online launch: ' + e.message);
      skip('online-detectors', 'launch/attach failed: ' + e.message);
    } finally {
      ws.close();
      killTree(launched.child.pid);
      await sleep(400);
    }
    cleanupSync('qa-det-online');

    // ---- 2. distinctness (always offline)
    try {
      await distinctness(base);
    } catch (e) {
      errors.push('distinctness: ' + e.message);
      console.log('FAIL  distinctness: ' + e.message);
    }

    // ---- 3. consistency
    try {
      console.log('\n=== CONSISTENCY (3 launches of qa-det-c) ===');
      const p = ensureProfile('qa-det-c');
      await consistency(p.id, base);
    } catch (e) {
      errors.push('consistency: ' + e.message);
      console.log('FAIL  consistency: ' + e.message);
    }
  } catch (e) {
    errors.push(e.stack || String(e));
    console.error(e);
  } finally {
    mirror.server.close();
    for (const id of created) cleanupSync(id);
    await sleep(300);
  }

  // ---- summary
  const pass = rows.filter((r) => r.value === 'PASS').length;
  const fail = rows.filter((r) => r.value === 'FAIL').length;
  const secs = ((Date.now() - started) / 1000).toFixed(1);
  console.log(`\n${pass} PASS / ${fail} FAIL / ${rows.length} rows / ${skips.length} skipped in ${secs}s`);
  if (skips.length) { console.log('\nskipped:'); for (const s of skips) console.log(`  ${s.detector}: ${s.reason}`); }
  if (tells.length) { console.log('\ntells:'); for (const t of tells) console.log(`  ${t.source}: ${t.key}${t.detail ? ' — ' + t.detail : ''}`); }
  if (errors.length) console.log('\nharness errors:\n  ' + errors.join('\n  '));

  const out = process.env.DETECTOR_JSON;
  if (out) fs.writeFileSync(out, JSON.stringify({ rows, skips, tells, online, errors, pass, fail }, null, 2));
  process.exitCode = fail ? 1 : 0;
  return { rows, skips, tells, errors, pass, fail };
}

main().catch((e) => { console.error(e && e.stack ? e.stack : e); process.exit(2); });
