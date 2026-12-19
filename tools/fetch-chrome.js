// Streaming download of Chrome for Testing (Node TLS works where Schannel is broken).
const https = require('https');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const OUT = path.join(ROOT, 'bin');

function get(url, redirects = 5) {
  return new Promise((res, rej) => {
    https
      .get(url, { headers: { 'user-agent': 'Mozilla/5.0' } }, (r) => {
        if ([301, 302, 307, 308].includes(r.statusCode) && r.headers.location && redirects > 0)
          return res(get(new URL(r.headers.location, url).href, redirects - 1));
        if (r.statusCode !== 200) return rej(new Error('HTTP ' + r.statusCode + ' ' + url));
        res(r);
      })
      .on('error', rej);
  });
}

function download(url, dest) {
  return new Promise(async (res, rej) => {
    const r = await get(url);
    const total = Number(r.headers['content-length'] || 0);
    let got = 0, last = Date.now();
    const out = fs.createWriteStream(dest);
    r.on('data', (c) => {
      got += c.length;
      if (Date.now() - last > 2000) {
        last = Date.now();
        process.stdout.write(`\r${(got / 1048576).toFixed(1)}/${(total / 1048576).toFixed(1)} MB`);
      }
    });
    r.pipe(out);
    out.on('finish', () => { console.log('\ndone', got); res(); });
    out.on('error', rej);
    r.on('error', rej);
  });
}

(async () => {
  const buf = await new Promise((res, rej) => {
    https.get('https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json', (r) => {
      const ch = []; r.on('data', (c) => ch.push(c)); r.on('end', () => res(Buffer.concat(ch)));
    }).on('error', rej);
  });
  const stable = JSON.parse(buf).channels.Stable;
  const ver = stable.version;
  const url = stable.downloads.chrome.find((d) => d.platform === 'win64').url;
  console.log('Chrome for Testing', ver);

  fs.mkdirSync(OUT, { recursive: true });
  const zip = path.join(OUT, `chrome-${ver}-win64.zip`);
  const dir = path.join(OUT, 'chrome-win64');
  const exe = path.join(dir, 'chrome.exe');

  if (!fs.existsSync(exe)) {
    if (!fs.existsSync(zip) || fs.statSync(zip).size !== Number(ver && 0)) {
      await download(url, zip);
    }
    console.log('extracting...');
    execFileSync('powershell', ['-NoProfile', '-Command', `Expand-Archive -Force -LiteralPath '${zip}' -DestinationPath '${OUT}'`], { stdio: 'inherit' });
  }
  fs.writeFileSync(path.join(OUT, 'chrome-version.txt'), ver);
  console.log('chrome exe:', exe, fs.existsSync(exe));
})().catch((e) => { console.error('FAIL', e.message); process.exit(1); });
