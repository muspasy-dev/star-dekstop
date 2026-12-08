'use strict';
// Разбор ссылок vless / vmess / trojan / ss / hysteria2 и подписок (список ссылок, в т.ч. base64).

const b64d = s => {
  s = s.trim().replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64').toString('utf8');
};
const isB64 = s => /^[A-Za-z0-9+/_=\-\s]+$/.test(s);
const dec = s => { try { return decodeURIComponent(s); } catch (e) { return s; } };
const q = url => { const o = {}; for (const [k, v] of url.searchParams) o[k] = v; return o; };
const host = h => h.replace(/^\[|\]$/g, '');
const yes = v => v === '1' || v === 'true';

function tlsFrom(p, server) {
  const sec = (p.security || '').toLowerCase();
  if (sec === 'reality') {
    return {
      enabled: true, server_name: p.sni || server,
      utls: { enabled: true, fingerprint: p.fp || 'chrome' },
      reality: { enabled: true, public_key: p.pbk, short_id: p.sid || '' }
    };
  }
  if (sec === 'tls') {
    const t = { enabled: true, server_name: p.sni || p.host || server };
    if (yes(p.allowInsecure) || yes(p.insecure)) t.insecure = true;
    if (p.alpn) t.alpn = p.alpn.split(',');
    if (p.fp) t.utls = { enabled: true, fingerprint: p.fp };
    return t;
  }
  return undefined;
}

function transportFrom(p) {
  const t = (p.type || p.net || 'tcp').toLowerCase();
  if (t === 'ws') return { type: 'ws', path: p.path || '/', headers: p.host ? { Host: p.host } : undefined };
  if (t === 'grpc') return { type: 'grpc', service_name: p.serviceName || p.path || '' };
  if (t === 'http' || t === 'h2') return { type: 'http', host: p.host ? p.host.split(',') : undefined, path: p.path || '/' };
  if (t === 'httpupgrade') return { type: 'httpupgrade', host: p.host || undefined, path: p.path || '/' };
  if (t === 'tcp' || t === '') return undefined;
  throw new Error('транспорт «' + t + '» не поддерживается');
}

const nm = (url, server, port) => dec(url.hash.slice(1)) || (server + ':' + port);

function vless(u) {
  const url = new URL(u), p = q(url), server = host(url.hostname), port = +url.port || 443;
  const ob = { type: 'vless', server, server_port: port, uuid: dec(url.username), packet_encoding: 'xudp' };
  if (p.flow) ob.flow = p.flow;
  const tls = tlsFrom(p, server); if (tls) ob.tls = tls;
  const tr = transportFrom(p); if (tr) ob.transport = tr;
  return { name: nm(url, server, port), outbound: ob };
}

function vmess(u) {
  const j = JSON.parse(b64d(u.slice(8)));
  const p = { type: j.net, host: j.host, path: j.path, serviceName: j.path,
    security: j.tls === 'tls' ? 'tls' : '', sni: j.sni, alpn: j.alpn, fp: j.fp };
  const ob = { type: 'vmess', server: j.add, server_port: +j.port, uuid: j.id,
    security: j.scy || 'auto', alter_id: +j.aid || 0 };
  const tls = tlsFrom(p, j.add); if (tls) ob.tls = tls;
  const tr = transportFrom(p); if (tr) ob.transport = tr;
  return { name: j.ps || (j.add + ':' + j.port), outbound: ob };
}

function trojan(u) {
  const url = new URL(u), p = q(url), server = host(url.hostname), port = +url.port || 443;
  if (!p.security) p.security = 'tls';
  const ob = { type: 'trojan', server, server_port: port, password: dec(url.username) };
  const tls = tlsFrom(p, server); if (tls) ob.tls = tls;
  const tr = transportFrom(p); if (tr) ob.transport = tr;
  return { name: nm(url, server, port), outbound: ob };
}

function ss(u) {
  let s = u.slice(5), name = '';
  const h = s.indexOf('#'); if (h >= 0) { name = dec(s.slice(h + 1)); s = s.slice(0, h); }
  const qi = s.indexOf('?');
  if (qi >= 0) { if (/plugin=/.test(s.slice(qi))) throw new Error('плагины Shadowsocks не поддерживаются'); s = s.slice(0, qi); }
  s = s.replace(/\/$/, '');
  let userinfo, hostport;
  if (s.includes('@')) {
    const at = s.lastIndexOf('@'); userinfo = s.slice(0, at); hostport = s.slice(at + 1);
    userinfo = userinfo.includes(':') ? dec(userinfo) : b64d(dec(userinfo));
  } else {
    const d = b64d(s), at = d.lastIndexOf('@'); userinfo = d.slice(0, at); hostport = d.slice(at + 1);
  }
  const ci = userinfo.indexOf(':'), pi = hostport.lastIndexOf(':');
  const server = host(hostport.slice(0, pi)), port = +hostport.slice(pi + 1);
  return { name: name || (server + ':' + port),
    outbound: { type: 'shadowsocks', server, server_port: port, method: userinfo.slice(0, ci), password: userinfo.slice(ci + 1) } };
}

function hy2(u) {
  const url = new URL(u.replace(/^hy2:/i, 'hysteria2:')), p = q(url), server = host(url.hostname), port = +url.port || 443;
  const ob = { type: 'hysteria2', server, server_port: port,
    password: dec(url.username) + (url.password ? ':' + dec(url.password) : ''),
    tls: { enabled: true, server_name: p.sni || server } };
  if (yes(p.insecure)) ob.tls.insecure = true;
  if (p.obfs === 'salamander') ob.obfs = { type: 'salamander', password: p['obfs-password'] };
  return { name: nm(url, server, port), outbound: ob };
}

function parseLink(l) {
  const s = l.trim().toLowerCase();
  if (s.startsWith('vless://')) return vless(l.trim());
  if (s.startsWith('vmess://')) return vmess(l.trim());
  if (s.startsWith('trojan://')) return trojan(l.trim());
  if (s.startsWith('ss://')) return ss(l.trim());
  if (s.startsWith('hysteria2://') || s.startsWith('hy2://')) return hy2(l.trim());
  return null;
}

function splitBody(body) {
  let s = body.trim();
  if (!/:\/\//.test(s) && isB64(s)) { try { s = b64d(s); } catch (e) {} }
  return s.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
}

// Ответ в формате sing-box JSON: берём готовые исходящие подключения.
const JSON_OK = new Set(['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic']);
function fromJson(body) {
  const t = body.trim();
  if (t[0] !== '{' && t[0] !== '[') return [];
  let j; try { j = JSON.parse(t); } catch (e) { return []; }
  const arr = Array.isArray(j) ? j : (j.outbounds || []);
  return arr.filter(o => o && JSON_OK.has(o.type) && o.server).map(o => {
    const { tag, detour, ...rest } = o;
    return { name: tag || (o.server + ':' + o.server_port), outbound: rest };
  });
}

function parseBody(body) {
  const js = fromJson(body);
  if (js.length) return { nodes: js, skipped: [] };
  const nodes = [], skipped = [];
  for (const l of splitBody(body)) {
    try { const n = parseLink(l); if (n) nodes.push(n); }
    catch (e) { skipped.push(e.message); }
  }
  return { nodes, skipped };
}

// Некоторые сервисы отдают серверы только «своим» приложениям — пробуем несколько названий.
const UAS = ['v2rayN/7.0', 'sing-box/1.10.7', 'Happ/2.0', 'Incy/1.0', 'Hiddify/2.0', 'Streisand/1.0'];
function hwid() {
  const os = require('os');
  return require('crypto').createHash('sha1').update(os.hostname() + os.userInfo().username).digest('hex').slice(0, 16);
}
async function fetchSub(url) {
  const os = require('os');
  let diag = '', skipped = [];
  for (const withHw of [false, true]) {
    for (const ua of UAS) {
      try {
        const headers = { 'User-Agent': ua, Accept: '*/*' };
        if (withHw) {
          headers['x-hwid'] = hwid();
          headers['x-device-os'] = process.platform === 'win32' ? 'Windows' : 'macOS';
          headers['x-device-model'] = 'PC';
          headers['x-ver-os'] = os.release();
        }
        const r = await fetch(url, { headers, signal: AbortSignal.timeout(10000) });
        const body = await r.text();
        if (!diag) diag = r.status + ' ' + (r.headers.get('content-type') || '') + ', начало: «' + body.slice(0, 30).replace(/\s+/g, ' ') + '»';
        if (!r.ok) continue;
        const res = parseBody(body);
        if (res.nodes.length) return { ...res, diag };
        skipped = res.skipped;
      } catch (e) { if (!diag) diag = e.message; }
    }
  }
  return { nodes: [], skipped, diag };
}

// input: одна/несколько ссылок, адрес подписки (https://...) или JSON sing-box
async function loadNodes(input) {
  const t = input.trim();
  if (/^https?:\/\//i.test(t) && !/\s/.test(t)) return fetchSub(t);
  return { ...parseBody(t), diag: '' };
}

module.exports = { loadNodes, parseLink, splitBody };
