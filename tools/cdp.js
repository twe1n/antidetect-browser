// Shared zero-dependency CDP + launcher plumbing for the QA harnesses.
//
// Extracted from tools/live-check.js so tools/detector-run.js can reuse it
// instead of copying the WebSocket client. Nothing here knows about *what* is
// being probed: callers pass the CLI path and the data home.
//
// ponytail: one connection, one JSON-RPC stream, no permessage-deflate, no
// fragmentation handling. Enough for CDP; swap in `ws` if that ever changes.

const http = require('http');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function sha256hex(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function findCli(root) {
  const cands = [
    process.env.ANTIDETECT_CLI,
    path.join(root, 'target', 'release', 'antidetect.exe'),
    path.join(root, 'target', 'debug', 'antidetect.exe'),
    path.join(root, 'target', 'release', 'antidetect'),
    path.join(root, 'target', 'debug', 'antidetect'),
  ].filter(Boolean);
  for (const c of cands) if (fs.existsSync(c)) return c;
  throw new Error('antidetect CLI not built: cargo build -p antidetect-gui');
}

// Binds the CLI binary + data home once; callers get cli()/cliJson() closures.
function makeCli(cliPath, home) {
  const cli = (...args) => {
    const r = spawnSync(cliPath, args, {
      env: { ...process.env, ANTIDETECT_HOME: home },
      encoding: 'utf8',
      timeout: 60000,
    });
    if (r.status !== 0) {
      throw new Error(`antidetect ${args.join(' ')} failed: ${(r.stderr || r.stdout || '').trim()}`);
    }
    return (r.stdout || '').trim();
  };
  const cliJson = (...args) => {
    const out = cli(...args);
    const i = out.indexOf('{');
    if (i < 0) throw new Error(`antidetect ${args.join(' ')}: no JSON in output: ${out.slice(0, 200)}`);
    return JSON.parse(out.slice(i));
  };
  return { cli, cliJson };
}

function httpJson(url, timeoutMs = 3000) {
  return new Promise((res, rej) => {
    const u = new URL(url);
    const req = http.get({ host: u.hostname, port: u.port, path: u.pathname, timeout: timeoutMs }, (r) => {
      let b = '';
      r.setEncoding('utf8');
      r.on('data', (c) => (b += c));
      r.on('end', () => { try { res(JSON.parse(b)); } catch (e) { rej(e); } });
    });
    req.on('error', rej);
    req.on('timeout', () => { req.destroy(); rej(new Error('timeout ' + url)); });
  });
}

function killTree(pid) {
  if (!pid) return;
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore' });
  } else {
    try { process.kill(-pid, 'SIGKILL'); } catch { try { process.kill(pid, 'SIGKILL'); } catch {} }
  }
}

class WS {
  constructor() {
    this.sock = null;
    this.buf = Buffer.alloc(0);
    this.id = 0;
    this.pending = new Map();
    this.onEvent = null;
  }

  connect(url, timeoutMs = 15000) {
    const u = new URL(url);
    const key = crypto.randomBytes(16).toString('base64');
    return new Promise((res, rej) => {
      const sock = net.connect(Number(u.port), u.hostname);
      let upgraded = false;
      let head = Buffer.alloc(0);
      const timer = setTimeout(() => { sock.destroy(); rej(new Error('ws handshake timeout')); }, timeoutMs);
      this.sock = sock;

      sock.on('connect', () => {
        sock.write(
          `GET ${u.pathname}${u.search} HTTP/1.1\r\n` +
            `Host: ${u.host}\r\n` +
            `Upgrade: websocket\r\n` +
            `Connection: Upgrade\r\n` +
            `Sec-WebSocket-Key: ${key}\r\n` +
            `Sec-WebSocket-Version: 13\r\n\r\n`
        );
      });
      sock.on('data', (chunk) => {
        if (!upgraded) {
          head = Buffer.concat([head, chunk]);
          const end = head.indexOf('\r\n\r\n');
          if (end < 0) return;
          const status = head.slice(0, end).toString().split('\r\n')[0];
          if (!/ 101 /.test(status)) {
            clearTimeout(timer);
            sock.destroy();
            return rej(new Error(`ws upgrade refused: ${status}`));
          }
          upgraded = true;
          clearTimeout(timer);
          const rest = head.slice(end + 4);
          head = Buffer.alloc(0);
          res();
          if (rest.length) this._feed(rest);
          return;
        }
        this._feed(chunk);
      });
      sock.on('error', (e) => { clearTimeout(timer); rej(e); });
      sock.on('close', () => {
        for (const [, p] of this.pending) p.rej(new Error('ws closed'));
        this.pending.clear();
      });
    });
  }

  _frame(opcode, payload) {
    const len = payload.length;
    let hdr;
    if (len < 126) {
      hdr = Buffer.alloc(2);
      hdr[1] = 0x80 | len;
    } else if (len < 65536) {
      hdr = Buffer.alloc(4);
      hdr[1] = 0x80 | 126;
      hdr.writeUInt16BE(len, 2);
    } else {
      hdr = Buffer.alloc(10);
      hdr[1] = 0x80 | 127;
      hdr.writeUInt32BE(0, 2);
      hdr.writeUInt32BE(len, 6);
    }
    hdr[0] = 0x80 | opcode;
    const mask = crypto.randomBytes(4);
    const body = Buffer.from(payload);
    for (let i = 0; i < body.length; i++) body[i] ^= mask[i & 3];
    return Buffer.concat([hdr, mask, body]);
  }

  _feed(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      const b = this.buf;
      if (b.length < 2) return;
      const opcode = b[0] & 0x0f;
      const masked = (b[1] & 0x80) !== 0;
      let len = b[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        len = b.readUInt32BE(6);
        off = 10;
      }
      let mkey = null;
      if (masked) {
        if (b.length < off + 4) return;
        mkey = b.slice(off, off + 4);
        off += 4;
      }
      if (b.length < off + len) return;
      const payload = Buffer.from(b.slice(off, off + len));
      if (mkey) for (let i = 0; i < payload.length; i++) payload[i] ^= mkey[i & 3];
      this.buf = b.slice(off + len);
      this._handle(opcode, payload);
    }
  }

  _handle(opcode, payload) {
    if (opcode === 0x9) return this.sock.write(this._frame(0xa, payload)); // ping -> pong
    if (opcode === 0x8) return this.sock.end();
    if (opcode !== 0x1 && opcode !== 0x0) return;
    let msg;
    try { msg = JSON.parse(payload.toString('utf8')); } catch { return; }
    if (msg.id && this.pending.has(msg.id)) {
      const p = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) p.rej(new Error(`${msg.error.message || JSON.stringify(msg.error)}`));
      else p.res(msg.result);
      return;
    }
    if (this.onEvent) this.onEvent(msg);
  }

  send(obj, timeoutMs = 30000) {
    const id = ++this.id;
    const msg = { ...obj, id };
    this.sock.write(this._frame(0x1, Buffer.from(JSON.stringify(msg))));
    return new Promise((res, rej) => {
      this.pending.set(id, { res, rej });
      setTimeout(() => {
        if (this.pending.has(id)) { this.pending.delete(id); rej(new Error(`cdp timeout: ${obj.method}`)); }
      }, timeoutMs);
    });
  }

  close() { try { this.sock.end(this._frame(0x8, Buffer.alloc(0))); } catch {} }
}

class Cdp {
  constructor(ws) { this.ws = ws; this.session = null; }

  async attach(port) {
    const info = await httpJson(`http://127.0.0.1:${port}/json/version`);
    this.info = info;
    this.engineUa = info['User-Agent'] || '';
    this.engineName = (info.Browser || '').split('/')[0];
    await this.ws.connect(info.webSocketDebuggerUrl);
    const targets = await this.ws.send({ method: 'Target.getTargets' });
    const page = (targets.targetInfos || []).find((t) => t.type === 'page');
    if (!page) throw new Error('no page target');
    const r = await this.ws.send({ method: 'Target.attachToTarget', params: { targetId: page.targetId, flatten: true } });
    this.session = r.sessionId;
    await this.ws.send({ method: 'Page.enable', params: {}, sessionId: this.session });
    await this.ws.send({ method: 'Runtime.enable', params: {}, sessionId: this.session });
    this.target = page.targetId;
    return this;
  }

  async call(method, params = {}, timeoutMs = 30000) {
    return this.ws.send({ method, params, sessionId: this.session }, timeoutMs);
  }

  async eval(expr, timeoutMs = 30000) {
    const r = await this.call('Runtime.evaluate', {
      expression: expr, returnByValue: true, awaitPromise: true, userGesture: true,
    }, timeoutMs);
    if (r.exceptionDetails) {
      throw new Error('eval: ' + JSON.stringify(r.exceptionDetails.exception || r.exceptionDetails.text));
    }
    return r.result ? r.result.value : undefined;
  }

  // Navigates and resolves on the *new* document's load event.
  async goto(url, timeoutMs = 25000) {
    const loaded = new Promise((res, rej) => {
      const timer = setTimeout(() => { this.ws.onEvent = null; rej(new Error(`navigation to ${url} timed out`)); }, timeoutMs);
      this.ws.onEvent = (m) => {
        if (m.method === 'Page.loadEventFired' && m.sessionId === this.session) {
          clearTimeout(timer);
          this.ws.onEvent = null;
          res();
        }
      };
    });
    await this.call('Page.navigate', { url }, timeoutMs);
    await loaded;
    await sleep(120);
  }
}

// Launches a profile through the product CLI and waits for its own
// "on CDP port <p>" line: attaching earlier races the override install.
async function launchProfile(id, { cliPath, home, headed = false, timeoutMs = 90000 }) {
  const userData = path.join(home, 'profiles', id, 'chrome');
  const portFile = path.join(userData, 'DevToolsActivePort');
  try { fs.unlinkSync(portFile); } catch {}

  const args = ['live', id];
  if (!headed) args.push('--headless');
  const child = spawn(cliPath, args, {
    env: { ...process.env, ANTIDETECT_HOME: home },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (c) => (stdout += c));
  child.stderr.on('data', (c) => (stderr += c));

  const t0 = Date.now();
  let port = 0;
  while (Date.now() - t0 < timeoutMs) {
    if (child.exitCode !== null) {
      throw new Error(`browser exited before CDP:\n${(stderr || stdout).slice(-2000)}`);
    }
    const m = /on CDP port (\d+)/.exec(stdout);
    if (m) {
      const p = Number(m[1]);
      try { await httpJson(`http://127.0.0.1:${p}/json/version`); port = p; break; } catch {}
    }
    await sleep(120);
  }
  if (!port) {
    killTree(child.pid);
    throw new Error(`no CDP port after ${Date.now() - t0}ms\n${(stderr || stdout).slice(-2000)}`);
  }
  return { child, port, userData, stdout: () => stdout, stderr: () => stderr };
}

const SHA_JS = String.raw`
  function sha256hex(bytes) {
    const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const len = bytes.length;
    const total = ((len + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(total);
    m.set(bytes);
    m[len] = 0x80;
    const bits = len * 8;
    for (let i = 0; i < 4; i++) m[total - 1 - i] = (bits >>> (8 * i)) & 0xff;
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < total; off += 64) {
      const w = new Array(64);
      for (let i = 0; i < 16; i++) {
        w[i] = (m[off + i * 4] << 24) | (m[off + i * 4 + 1] << 16) | (m[off + i * 4 + 2] << 8) | m[off + i * 4 + 3];
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >>> 3);
        const s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >>> 10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) | 0;
      }
      let [a,b,c,d,e,f,g,h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + w[i]) | 0;
        const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H = [(H[0]+a)|0,(H[1]+b)|0,(H[2]+c)|0,(H[3]+d)|0,(H[4]+e)|0,(H[5]+f)|0,(H[6]+g)|0,(H[7]+h)|0];
    }
    return H.map((x) => (x >>> 0).toString(16).padStart(8, '0')).join('');
  }
  const sha = (bytes) => sha256hex(bytes);
`;

/// Offset of an IANA zone from UTC in minutes east (negative west), or null.
function expectedOffsetMinutes(tz) {
  try {
    const s = new Intl.DateTimeFormat('en-US', { timeZone: tz, timeZoneName: 'longOffset' })
      .formatToParts(new Date()).find((p) => p.type === 'timeZoneName');
    const m = /GMT([+-])(\d{2}):(\d{2})/.exec(s?.value || '');
    if (!m) return 0; // "GMT" exactly
    return (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3]));
  } catch { return null; }
}

module.exports = {
  SHA_JS,
  sleep, sha256hex, findCli, makeCli, httpJson, killTree, expectedOffsetMinutes,
  WS, Cdp, launchProfile,
};
