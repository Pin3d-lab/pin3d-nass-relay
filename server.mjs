// NASS relay: gives the website's payment calls a fixed outgoing IP that NASS can whitelist.
// It only forwards the three NASS gateway calls the website uses, and only with the shared RELAY_KEY.
import { createServer } from 'node:http';
import { timingSafeEqual } from 'node:crypto';

const NASS = process.env.NASS_BASE_URL || 'https://uat-gateway.nass.iq:9746';
const KEY = process.env.RELAY_KEY || '';
const ALLOWED = [/^\/auth\/merchant\/login$/, /^\/transaction$/, /^\/transaction\/\d{9,31}\/checkStatus$/];

const sameKey = k => KEY && k.length === KEY.length && timingSafeEqual(Buffer.from(k), Buffer.from(KEY));
const send = (res, status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };

createServer(async (req, res) => {
  if (req.url === '/healthz') return send(res, 200, { ok: true });
  if (req.method !== 'POST' || req.url !== '/nass') return send(res, 404, { error: 'not found' });
  if (!sameKey(String(req.headers['x-relay-key'] || ''))) return send(res, 401, { error: 'unauthorized' });

  let raw = '';
  for await (const chunk of req) { raw += chunk; if (raw.length > 20_000) return send(res, 413, { error: 'too large' }); }
  const { method = 'POST', path = '', headers = {}, body } = JSON.parse(raw || '{}');
  if (!ALLOWED.some(r => r.test(path)) || !['GET', 'POST'].includes(method)) return send(res, 400, { error: 'path not allowed' });

  try {
    const r = await fetch(`${NASS}${path}`, {
      method,
      headers: { 'content-type': 'application/json', ...(headers.authorization ? { authorization: headers.authorization } : {}) },
      body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined,
      signal: AbortSignal.timeout(20_000),
    });
    res.writeHead(r.status, { 'content-type': r.headers.get('content-type') || 'application/json' });
    res.end(await r.text());
  } catch (err) {
    console.error('NASS unreachable', err.cause?.code || err.message);
    send(res, 502, { error: 'NASS unreachable', code: err.cause?.code || err.name });
  }
}).listen(process.env.PORT || 10000);
