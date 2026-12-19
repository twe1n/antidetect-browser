// Local HTTP mirror of crates.io for this machine only, because Schannel TLS is
// broken here (SEC_E_NO_CREDENTIALS) while Node's OpenSSL works.
// Sparse index:  GET http://127.0.0.1:8787/index/<path>  -> https://index.crates.io/<path>
// Crate tarball: GET http://127.0.0.1:8787/dl/<rest>      -> https://static.crates.io/<rest>
const http = require('http');
const https = require('https');

const PORT = Number(process.env.PORT || 8787);
const MAP = [
  [/^\/index\//, 'https://index.crates.io/'],
  [/^\/dl\//, 'https://static.crates.io/'],
];

const agent = new https.Agent({ keepAlive: true, maxSockets: 16 });

http
  .createServer((req, res) => {
    const hit = MAP.find(([re]) => re.test(req.url));
    if (!hit) return res.writeHead(404).end('no such route');
    const target = hit[1] + req.url.replace(hit[0], '');
    const go = (url, depth = 0) => {
      const up = https.get(url, { headers: { 'user-agent': 'crates-mirror', accept: '*/*' }, agent }, (r) => {
        if ([301, 302, 307, 308].includes(r.statusCode) && r.headers.location && depth < 5) {
          r.resume();
          return go(new URL(r.headers.location, url).href, depth + 1);
        }
        // rewrite the index config so cargo downloads tarballs through us too
        if (/\/config\.json$/.test(url)) {
          let body = '';
          r.on('data', (c) => (body += c));
          r.on('end', () => {
            let cfg = {};
            try { cfg = JSON.parse(body); } catch {}
            cfg.dl = `http://127.0.0.1:${PORT}/dl/crates`;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify(cfg));
          });
          return;
        }
        res.writeHead(r.statusCode, { 'content-type': r.headers['content-type'] || 'application/octet-stream' });
        r.pipe(res);
      });
      up.on('error', (e) => {
        console.error('upstream', url, e.code || e.message);
        if (!res.headersSent) res.writeHead(502);
        res.end('upstream error');
      });
      up.setTimeout(60000, () => up.destroy(new Error('timeout')));
    };
    go(target);
  })
  .listen(PORT, '127.0.0.1', () => console.log('crates mirror on http://127.0.0.1:' + PORT));
