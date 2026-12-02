'use strict';

/**
 * SecPosture QA — Backend
 * Análise real de latência, HTTPS/TLS e Security Headers.
 *
 * Variáveis de ambiente:
 *   PORT                    porta do servidor (padrão 3000)
 *   ALLOW_PRIVATE_TARGETS   "true" para permitir alvos em rede interna/localhost (apenas para testes locais)
 */

const express = require('express');
const cors = require('cors');
const axios = require('axios');
const dns = require('dns');
const net = require('net');
const tls = require('tls');
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

/* ------------------------------------------------------------------ */
/* Configuração                                                        */
/* ------------------------------------------------------------------ */
const PORT = Number(process.env.PORT) || 3000;
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE_TARGETS === 'true';
const DATA_DIR = path.join(__dirname, 'data');
const HISTORY_FILE = path.join(DATA_DIR, 'history.json');
const HISTORY_LIMIT = 50;
const DEFAULT_UA = 'Mozilla/5.0 (compatible; SecurityPostureScanner/1.0)';
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

class ScanError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.expose = true;
    this.status = status;
  }
}

/* ------------------------------------------------------------------ */
/* Proteção SSRF                                                       */
/* O scanner faz requisições a URLs fornecidas por usuários, então     */
/* bloqueamos destinos internos (localhost, redes privadas, metadata). */
/* ------------------------------------------------------------------ */
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    );
  }
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === '::1' || l === '::') return true;
    if (l.startsWith('::ffff:')) {
      const v4 = l.slice(7);
      return net.isIPv4(v4) ? isPrivateIp(v4) : true;
    }
    return /^f[cd]/.test(l) || /^fe[89ab]/.test(l) || l.startsWith('ff');
  }
  return true;
}

function blockedError() {
  const e = new ScanError('Alvo bloqueado: o host aponta para um endereço interno/privado (proteção SSRF).', 400);
  e.code = 'ESSRF';
  return e;
}

// DNS lookup validado no momento da conexão (evita DNS rebinding).
function safeLookup(hostname, options, callback) {
  if (typeof options === 'function') { callback = options; options = {}; }
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!ALLOW_PRIVATE && addresses.some((a) => isPrivateIp(a.address))) return callback(blockedError());
    if (options && options.all) return callback(null, addresses);
    return callback(null, addresses[0].address, addresses[0].family);
  });
}

async function assertPublicTarget(urlStr) {
  const u = new URL(urlStr);
  if (!['http:', 'https:'].includes(u.protocol)) throw new ScanError('Apenas http:// e https:// são suportados.');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addrs = net.isIP(host) ? [{ address: host }] : await dns.promises.lookup(host, { all: true });
  if (!ALLOW_PRIVATE && addrs.some((a) => isPrivateIp(a.address))) throw blockedError();
  return addrs.map((a) => a.address);
}

const httpAgent = new http.Agent({ lookup: safeLookup, keepAlive: false });
const httpsAgent = new https.Agent({ lookup: safeLookup, keepAlive: false });
const insecureHttpsAgent = new https.Agent({ lookup: safeLookup, keepAlive: false, rejectUnauthorized: false });

/* ------------------------------------------------------------------ */
/* Utilidades de entrada                                               */
/* ------------------------------------------------------------------ */
function normalizeUrl(input) {
  if (typeof input !== 'string' || !input.trim()) throw new ScanError('Informe a URL do alvo.');
  let raw = input.trim();
  if (raw.length > 2048) throw new ScanError('URL muito longa.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = 'https://' + raw;
  let u;
  try { u = new URL(raw); } catch { throw new ScanError('URL inválida. Exemplo: https://exemplo.com'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new ScanError('Apenas URLs http:// ou https:// são suportadas.');
  if (u.username || u.password) throw new ScanError('URLs com credenciais embutidas não são permitidas.');
  if (!u.hostname) throw new ScanError('URL inválida: host ausente.');
  return u.toString();
}

const AVAILABLE_TESTS = Object.freeze(['latency', 'https_tls', 'hsts', 'csp', 'clickjacking', 'mime']);

function parseOptions(o) {
  o = o && typeof o === 'object' ? o : {};
  const clamp = (v, min, max, def) => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.round(n))) : def;
  };
  const ua = typeof o.userAgent === 'string' && o.userAgent.trim()
    ? o.userAgent.trim().slice(0, 200).replace(/[\r\n]/g, '')
    : DEFAULT_UA;
  const tests = o.tests === undefined
    ? [...AVAILABLE_TESTS]
    : [...new Set(Array.isArray(o.tests) ? o.tests.filter((id) => AVAILABLE_TESTS.includes(id)) : [])];
  if (!tests.length) throw new ScanError('Selecione pelo menos uma verificação antes de iniciar a análise.');
  return {
    timeout: clamp(o.timeout, 3000, 30000, 10000),
    samples: clamp(o.samples, 1, 5, 3),
    userAgent: ua,
    tests,
  };
}

const CERT_ERR_RE = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|ALTNAME|HOSTNAME_MISMATCH/i;
const isCertError = (e) => CERT_ERR_RE.test(String((e && e.code) || ''));

function describeError(e) {
  if (!e) return 'Erro desconhecido.';
  if (e.expose) return e.message;
  const code = e.code || '';
  if (code === 'ESSRF') return e.message;
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'Domínio não encontrado (falha de DNS). Verifique se a URL está correta.';
  if (code === 'ECONNREFUSED') return 'Conexão recusada pelo servidor alvo.';
  if (code === 'ECONNRESET') return 'A conexão foi encerrada pelo servidor alvo.';
  if (code === 'ECONNABORTED' || code === 'ETIMEDOUT' || code === 'ERR_CANCELED') return 'Tempo limite excedido ao conectar no alvo.';
  if (isCertError(e)) return `Certificado inválido (${code}).`;
  if (code === 'EPROTO' || /wrong version number|packet length too long/i.test(e.message || '')) return 'O alvo não responde HTTPS nessa porta. Se o site usa HTTP, informe a URL com http://.';
  return `Falha ao acessar o alvo: ${e.message || code || 'erro de rede'}`;
}

/* ------------------------------------------------------------------ */
/* Camada de rede                                                      */
/* ------------------------------------------------------------------ */
// Uma requisição sem keep-alive: o TTFB inclui DNS + TCP + TLS + servidor.
async function request(url, { timeout, userAgent, insecure = false }) {
  const t0 = process.hrtime.bigint();
  const res = await axios.request({
    url,
    method: 'GET',
    timeout,
    maxRedirects: 0,
    validateStatus: () => true,
    responseType: 'stream',
    httpAgent,
    httpsAgent: insecure ? insecureHttpsAgent : httpsAgent,
    headers: {
      'User-Agent': userAgent,
      Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
      'Accept-Language': 'pt-BR,pt;q=0.9,en;q=0.8',
    },
  });
  const ttfb = Math.round(Number(process.hrtime.bigint() - t0) / 1e6);
  res.data.destroy(); // só precisamos dos headers
  return { status: res.status, statusText: res.statusText, headers: res.headers, ttfb };
}

async function followRedirects(startUrl, opts, max = 6) {
  const chain = [];
  let current = startUrl;
  for (let i = 0; i <= max; i++) {
    await assertPublicTarget(current);
    const res = await request(current, opts);
    chain.push({ url: current, status: res.status });
    if (REDIRECT_CODES.has(res.status) && res.headers.location) {
      current = new URL(res.headers.location, current).toString();
      continue;
    }
    return { res, finalUrl: current, chain };
  }
  throw new ScanError('Excesso de redirecionamentos (possível loop).');
}

// Testa se http://host (porta 80) é atualizado para HTTPS.
async function probeHttp(hostname, opts) {
  let current = `http://${hostname}/`;
  const hops = [];
  for (let i = 0; i < 4; i++) {
    let res;
    try {
      await assertPublicTarget(current);
      res = await request(current, { ...opts, insecure: true });
    } catch (error) {
      return { error, hops };
    }
    hops.push({ url: current, status: res.status });
    if (REDIRECT_CODES.has(res.status) && res.headers.location) {
      const next = new URL(res.headers.location, current).toString();
      if (next.startsWith('https:')) return { hops, upgraded: true };
      current = next;
      continue;
    }
    return { hops, upgraded: false };
  }
  return { hops, upgraded: false };
}

function tlsInfo(hostname, port, timeout) {
  return new Promise((resolve) => {
    const host = hostname.replace(/^\[|\]$/g, '');
    const socket = tls.connect(
      {
        host, port,
        servername: net.isIP(host) ? undefined : host,
        rejectUnauthorized: false,
        lookup: safeLookup,
        timeout,
        ALPNProtocols: ['h2', 'http/1.1'],
      },
      () => {
        const cert = socket.getPeerCertificate() || {};
        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        const authErr = socket.authorizationError;
        const info = {
          protocol: socket.getProtocol(),
          cipher: (socket.getCipher() || {}).name || null,
          alpn: socket.alpnProtocol || null,
          authorized: socket.authorized,
          authError: authErr ? String((authErr && authErr.code) || authErr) : null,
          subject: (cert.subject && (cert.subject.CN || cert.subject.O)) || null,
          issuer: (cert.issuer && (cert.issuer.O || cert.issuer.CN)) || null,
          validFrom: cert.valid_from ? new Date(cert.valid_from).toISOString() : null,
          validTo: validTo && !isNaN(validTo) ? validTo.toISOString() : null,
          daysRemaining: validTo && !isNaN(validTo) ? Math.floor((validTo - Date.now()) / 86400000) : null,
          altNames: cert.subjectaltname ? cert.subjectaltname.replace(/DNS:/g, '').split(', ').slice(0, 12) : [],
        };
        socket.end();
        resolve(info);
      }
    );
    socket.on('timeout', () => { socket.destroy(); resolve({ error: 'Tempo limite no handshake TLS' }); });
    socket.on('error', (e) => resolve({ error: e.message }));
  });
}

/* ------------------------------------------------------------------ */
/* Checks                                                              */
/* ------------------------------------------------------------------ */
const FACTOR = { pass: 1, warn: 0.5, fail: 0 };
const finish = (c) => ({ ...c, points: Math.round(c.maxPoints * FACTOR[c.status]) });
const trunc = (s, n = 300) => (String(s).length > n ? String(s).slice(0, n) + '…' : String(s));

function checkLatency(samples) {
  const base = { id: 'latency', category: 'performance', name: 'Tempo de resposta (TTFB)', maxPoints: 10 };
  const explanation =
    'O TTFB (Time To First Byte) mede quanto tempo o servidor leva — somando DNS, conexão TCP, handshake TLS e processamento — para começar a responder. Valores altos pioram a experiência do usuário e o SEO (Core Web Vitals) e costumam indicar gargalos no backend, na rede ou ausência de cache/CDN.';
  const remediation =
    'Ative cache de página e CDN, habilite HTTP/2 ou HTTP/3 com compressão (gzip/brotli), otimize consultas lentas e renderização no servidor e hospede próximo ao público-alvo. Meta: abaixo de 600 ms.';
  if (!samples.length) {
    return finish({ ...base, status: 'fail', severity: 'medium', found: 'Nenhuma amostra de latência concluída', explanation, remediation });
  }
  const avg = Math.round(samples.reduce((a, b) => a + b, 0) / samples.length);
  const min = Math.min(...samples), max = Math.max(...samples);
  const status = avg <= 600 ? 'pass' : avg <= 1500 ? 'warn' : 'fail';
  return finish({
    ...base, status,
    severity: status === 'pass' ? 'info' : status === 'warn' ? 'low' : 'medium',
    found: `${avg} ms de média (${samples.length} amostra${samples.length > 1 ? 's' : ''} · mín ${min} ms · máx ${max} ms)`,
    explanation, remediation,
  });
}

function checkHttpsRedirect(isHttps, probe) {
  const base = { id: 'https_redirect', category: 'transport', name: 'Redirecionamento obrigatório HTTP → HTTPS', maxPoints: 15 };
  const explanation =
    'Sem um redirecionamento obrigatório, quem digita http:// ou segue links antigos trafega dados em texto puro, ficando exposto a interceptação (MITM), roubo de sessão e injeção de conteúdo em redes públicas.';
  const remediation =
    'Configure um redirecionamento permanente (301/308) de toda requisição HTTP para HTTPS no servidor, load balancer ou CDN e, em seguida, ative o HSTS.';
  const snippet =
    '# Nginx\nserver {\n  listen 80;\n  server_name exemplo.com www.exemplo.com;\n  return 301 https://$host$request_uri;\n}\n\n// Express (atrás de proxy: app.set("trust proxy", 1))\napp.use((req, res, next) =>\n  req.secure ? next() : res.redirect(308, "https://" + req.headers.host + req.url));';

  if (!isHttps) {
    return finish({ ...base, status: 'fail', severity: 'critical', found: 'O site final é servido por HTTP simples (sem criptografia)', explanation, remediation, snippet });
  }
  if (probe.error) {
    return finish({ ...base, status: 'pass', severity: 'info', found: 'A porta 80 não responde — nenhum tráfego HTTP simples exposto', explanation, remediation, snippet });
  }
  if (probe.upgraded) {
    const first = probe.hops[0].status;
    const permanent = first === 301 || first === 308;
    return finish({
      ...base, status: permanent ? 'pass' : 'warn', severity: permanent ? 'info' : 'low',
      found: `HTTP → HTTPS via ${first}${permanent ? '' : ' (redirecionamento temporário; prefira 301/308)'}`,
      explanation, remediation, snippet,
    });
  }
  const last = probe.hops[probe.hops.length - 1];
  return finish({
    ...base, status: 'fail', severity: 'high',
    found: `A versão HTTP responde ${last ? last.status : '—'} sem redirecionar para HTTPS`,
    explanation, remediation, snippet,
  });
}

const CERT_REASONS = {
  CERT_HAS_EXPIRED: 'certificado expirado',
  CERT_NOT_YET_VALID: 'certificado ainda não é válido',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'certificado autoassinado',
  SELF_SIGNED_CERT_IN_CHAIN: 'autoassinado na cadeia',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'cadeia incompleta (certificado intermediário ausente)',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'emissor não confiável / cadeia incompleta',
  ERR_TLS_CERT_ALTNAME_INVALID: 'o domínio não confere com o certificado',
  HOSTNAME_MISMATCH: 'o domínio não confere com o certificado',
};

function checkTls(isHttps, tlsData, certError) {
  const base = { id: 'tls_cert', category: 'transport', name: 'Certificado SSL/TLS', maxPoints: 15 };
  const explanation =
    'O certificado comprova a identidade do servidor e habilita a criptografia. Certificados expirados, autoassinados, emitidos para outro domínio ou com cadeia incompleta fazem os navegadores exibirem alertas e viabilizam ataques man-in-the-middle.';
  const remediation =
    "Emita o certificado por uma CA confiável (ex.: Let's Encrypt), inclua a cadeia intermediária completa, cubra todos os domínios no SAN, automatize a renovação (ACME/certbot) e desative TLS 1.0/1.1 mantendo apenas TLS 1.2+.";
  const snippet =
    '# Certbot (Nginx)\nsudo certbot --nginx -d exemplo.com -d www.exemplo.com\n\n# Nginx — protocolos modernos\nssl_protocols TLSv1.2 TLSv1.3;';

  if (!isHttps) return finish({ ...base, status: 'fail', severity: 'critical', found: 'Sem HTTPS: nenhum certificado em uso', explanation, remediation, snippet });
  if (!tlsData || tlsData.error) {
    if (certError) {
      const reason = CERT_REASONS[certError.code] || certError.code;
      return finish({ ...base, status: 'fail', severity: 'critical', found: `Certificado inválido: ${reason}`, explanation, remediation, snippet });
    }
    return finish({ ...base, status: 'fail', severity: 'high', found: `Handshake TLS não concluído: ${(tlsData && tlsData.error) || 'erro desconhecido'}`, explanation, remediation, snippet });
  }
  if (!tlsData.authorized || certError) {
    const code = tlsData.authError || (certError && certError.code) || 'desconhecido';
    return finish({ ...base, status: 'fail', severity: 'critical', found: `Certificado inválido: ${CERT_REASONS[code] || code}`, explanation, remediation, snippet });
  }
  const summary = `${tlsData.protocol || 'TLS'} · expira em ${tlsData.daysRemaining} dias · emissor ${tlsData.issuer || 'desconhecido'}`;
  if (tlsData.daysRemaining !== null && tlsData.daysRemaining < 0) {
    return finish({ ...base, status: 'fail', severity: 'critical', found: 'Certificado expirado', explanation, remediation, snippet });
  }
  if (tlsData.daysRemaining !== null && tlsData.daysRemaining < 15) {
    return finish({ ...base, status: 'warn', severity: 'medium', found: `Expira em ${tlsData.daysRemaining} dias — renove imediatamente (${tlsData.protocol})`, explanation, remediation, snippet });
  }
  if (['TLSv1', 'TLSv1.1', 'SSLv3'].includes(tlsData.protocol)) {
    return finish({ ...base, status: 'warn', severity: 'medium', found: `Protocolo obsoleto negociado: ${tlsData.protocol}`, explanation, remediation, snippet });
  }
  return finish({ ...base, status: 'pass', severity: 'info', found: summary, explanation, remediation, snippet });
}

function checkHsts(h, isHttps) {
  const base = { id: 'hsts', category: 'headers', name: 'Strict-Transport-Security (HSTS)', maxPoints: 15 };
  const explanation =
    'O HSTS instrui o navegador a acessar o domínio somente via HTTPS durante um período, bloqueando ataques de downgrade e de "SSL stripping". Sem ele, a primeira requisição de um usuário ainda pode ocorrer em HTTP e ser interceptada.';
  const remediation =
    'Envie o header em todas as respostas HTTPS com max-age de pelo menos 6 meses (ideal: 1 ano), inclua includeSubDomains e, após validar, considere o preload.';
  const snippet =
    '# Nginx\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;\n\n// Express + helmet\napp.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true, preload: true }));';
  const v = h['strict-transport-security'];
  if (!isHttps) return finish({ ...base, status: 'fail', severity: 'high', found: 'Site em HTTP: o HSTS só é respeitado sobre HTTPS', explanation, remediation, snippet });
  if (!v) return finish({ ...base, status: 'fail', severity: 'high', found: 'Header ausente', explanation, remediation, snippet });
  const m = /max-age\s*=\s*"?(\d+)"?/i.exec(v);
  const maxAge = m ? Number(m[1]) : 0;
  const sub = /includesubdomains/i.test(v);
  if (maxAge < 15552000) {
    return finish({ ...base, status: 'warn', severity: 'medium', found: `max-age=${maxAge} é curto demais (recomendado ≥ 31536000)`, value: trunc(v), explanation, remediation, snippet });
  }
  return finish({
    ...base, status: 'pass', severity: 'info',
    found: `max-age=${maxAge} (${Math.round(maxAge / 86400)} dias)${sub ? ' · includeSubDomains' : ' · sem includeSubDomains'}`,
    value: trunc(v), explanation, remediation, snippet,
  });
}

function parseCsp(v) {
  const d = {};
  String(v).split(';').map((s) => s.trim()).filter(Boolean).forEach((part) => {
    const [name, ...vals] = part.split(/\s+/);
    const k = name.toLowerCase();
    if (!(k in d)) d[k] = vals;
  });
  return d;
}

function checkCsp(h) {
  const base = { id: 'csp', category: 'headers', name: 'Content-Security-Policy (CSP)', maxPoints: 15 };
  const explanation =
    'A CSP define de quais origens o navegador pode carregar scripts, estilos, imagens e frames. É a principal defesa em profundidade contra XSS e injeção de conteúdo: mesmo que um atacante injete HTML, o script malicioso não executa.';
  const remediation =
    "Defina uma política restritiva começando por default-src 'self', libere apenas as origens necessárias, use nonces/hashes em vez de 'unsafe-inline' e teste antes em modo Report-Only.";
  const snippet =
    "# Nginx\nadd_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" always;\n\n// Express + helmet\napp.use(helmet.contentSecurityPolicy({\n  directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"], frameAncestors: [\"'self'\"] }\n}));";
  const v = h['content-security-policy'];
  const ro = h['content-security-policy-report-only'];
  if (!v) {
    if (ro) return finish({ ...base, status: 'warn', severity: 'medium', found: 'Somente Report-Only: a política é apenas monitorada, não aplicada', value: trunc(ro), explanation, remediation, snippet });
    return finish({ ...base, status: 'fail', severity: 'high', found: 'Header ausente', explanation, remediation, snippet });
  }
  const d = parseCsp(v);
  const issues = [];
  const script = d['script-src'] || d['script-src-elem'] || d['default-src'];
  if (!script) {
    issues.push('sem script-src/default-src: scripts de qualquer origem são permitidos');
  } else {
    const low = script.map((s) => s.toLowerCase());
    const hasNonce = low.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha"));
    const strict = low.includes("'strict-dynamic'");
    if (low.includes("'unsafe-inline'") && !hasNonce && !strict) issues.push("'unsafe-inline' em scripts anula a proteção contra XSS");
    if (low.includes("'unsafe-eval'")) issues.push("'unsafe-eval' permite eval()/new Function()");
    if (low.some((s) => ['*', 'http:', 'https:', 'data:'].includes(s))) issues.push('fontes de script muito amplas (*, http:, https:, data:)');
  }
  if (!('object-src' in d) && !('default-src' in d)) issues.push("sem object-src 'none'");
  if (issues.length) {
    return finish({ ...base, status: 'warn', severity: 'medium', found: `Política presente, porém fraca: ${issues.join('; ')}`, value: trunc(v), explanation, remediation, snippet });
  }
  return finish({ ...base, status: 'pass', severity: 'info', found: `Política restritiva com ${Object.keys(d).length} diretiva(s)`, value: trunc(v), explanation, remediation, snippet });
}

function checkXfo(h) {
  const base = { id: 'xfo', category: 'headers', name: 'X-Frame-Options (anti-clickjacking)', maxPoints: 15 };
  const explanation =
    'Impede que o site seja carregado dentro de <iframe> em páginas de terceiros. Sem essa proteção, um atacante pode sobrepor seu site com elementos invisíveis e enganar o usuário para clicar em ações indesejadas (clickjacking).';
  const remediation =
    'Envie X-Frame-Options: DENY (ou SAMEORIGIN se você usa iframes próprios) e, preferencialmente, a diretiva moderna frame-ancestors na CSP.';
  const snippet =
    '# Nginx\nadd_header X-Frame-Options "DENY" always;\n\n// Express + helmet\napp.use(helmet.frameguard({ action: "deny" }));';
  const v = h['x-frame-options'];
  const csp = h['content-security-policy'];
  const fa = csp && /(^|;)\s*frame-ancestors\s/i.test(csp);
  if (v) {
    const val = String(v).split(',')[0].trim().toUpperCase();
    if (val === 'DENY' || val === 'SAMEORIGIN') return finish({ ...base, status: 'pass', severity: 'info', found: `Valor: ${val}`, value: trunc(v), explanation, remediation, snippet });
    if (fa) return finish({ ...base, status: 'pass', severity: 'info', found: 'Valor obsoleto, mas protegido via CSP frame-ancestors', value: trunc(v), explanation, remediation, snippet });
    return finish({ ...base, status: 'warn', severity: 'medium', found: `Valor inválido/obsoleto: ${trunc(v, 60)}`, value: trunc(v), explanation, remediation, snippet });
  }
  if (fa) return finish({ ...base, status: 'pass', severity: 'info', found: 'Protegido via CSP frame-ancestors (substitui o X-Frame-Options)', explanation, remediation, snippet });
  return finish({ ...base, status: 'fail', severity: 'medium', found: 'Header ausente e sem frame-ancestors na CSP', explanation, remediation, snippet });
}

function checkXcto(h) {
  const base = { id: 'xcto', category: 'headers', name: 'X-Content-Type-Options', maxPoints: 15 };
  const explanation =
    'Com o valor "nosniff", o navegador respeita o Content-Type declarado e não tenta "adivinhar" o tipo do arquivo. Isso evita que um upload ou resposta aparentemente inofensiva seja interpretada como script executável (ataques de MIME sniffing).';
  const remediation = 'Adicione X-Content-Type-Options: nosniff a todas as respostas e garanta que o Content-Type de cada recurso esteja correto.';
  const snippet = '# Nginx\nadd_header X-Content-Type-Options "nosniff" always;\n\n// Express + helmet\napp.use(helmet.noSniff());';
  const v = h['x-content-type-options'];
  if (v && String(v).split(',')[0].trim().toLowerCase() === 'nosniff') {
    return finish({ ...base, status: 'pass', severity: 'info', found: 'nosniff ativo', value: trunc(v), explanation, remediation, snippet });
  }
  if (v) return finish({ ...base, status: 'fail', severity: 'medium', found: `Valor inválido: ${trunc(v, 60)}`, value: trunc(v), explanation, remediation, snippet });
  return finish({ ...base, status: 'fail', severity: 'medium', found: 'Header ausente', explanation, remediation, snippet });
}

function checkReferrer(h) {
  const base = { id: 'referrer', category: 'hardening', name: 'Referrer-Policy', maxPoints: 5 };
  const explanation =
    'Controla quanta informação da URL de origem é enviada a outros sites ao seguir links. Políticas frouxas podem vazar caminhos internos, tokens em query strings e dados de navegação.';
  const remediation = 'Defina Referrer-Policy: strict-origin-when-cross-origin (ou no-referrer para páginas sensíveis).';
  const snippet = '# Nginx\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;\n\n// Express + helmet\napp.use(helmet.referrerPolicy({ policy: "strict-origin-when-cross-origin" }));';
  const v = h['referrer-policy'];
  if (!v) return finish({ ...base, status: 'warn', severity: 'low', found: 'Header ausente (o navegador aplica um padrão próprio)', explanation, remediation, snippet });
  const last = String(v).split(',').pop().trim().toLowerCase();
  if (['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'].includes(last)) {
    return finish({ ...base, status: 'pass', severity: 'info', found: `Política: ${last}`, value: trunc(v), explanation, remediation, snippet });
  }
  if (last === 'unsafe-url') return finish({ ...base, status: 'fail', severity: 'low', found: 'unsafe-url vaza a URL completa para qualquer destino', value: trunc(v), explanation, remediation, snippet });
  return finish({ ...base, status: 'warn', severity: 'low', found: `Política permissiva: ${last}`, value: trunc(v), explanation, remediation, snippet });
}

function checkDisclosure(h) {
  const base = { id: 'disclosure', category: 'hardening', name: 'Exposição de tecnologia no servidor', maxPoints: 5 };
  const explanation =
    'Headers como X-Powered-By e Server com versões revelam stack e releases em uso, facilitando que atacantes busquem vulnerabilidades conhecidas (CVEs) específicas para seu ambiente.';
  const remediation = 'Remova X-Powered-By e oculte versões do header Server.';
  const snippet = '# Nginx\nserver_tokens off;\n\n// Express\napp.disable("x-powered-by"); // ou use helmet()';
  const leaks = [];
  if (h['x-powered-by']) leaks.push(`X-Powered-By: ${trunc(h['x-powered-by'], 60)}`);
  if (h['server'] && /\d/.test(h['server'])) leaks.push(`Server: ${trunc(h['server'], 60)}`);
  if (h['x-aspnet-version']) leaks.push(`X-AspNet-Version: ${trunc(h['x-aspnet-version'], 40)}`);
  if (leaks.length) return finish({ ...base, status: 'warn', severity: 'low', found: leaks.join(' · '), explanation, remediation, snippet });
  return finish({ ...base, status: 'pass', severity: 'info', found: 'Nenhuma versão de tecnologia exposta nos headers', explanation, remediation, snippet });
}

function gradeFor(v) {
  if (v >= 90) return { grade: 'A', label: 'Excelente' };
  if (v >= 75) return { grade: 'B', label: 'Bom' };
  if (v >= 60) return { grade: 'C', label: 'Regular' };
  if (v >= 40) return { grade: 'D', label: 'Fraco' };
  return { grade: 'F', label: 'Crítico' };
}

/* ------------------------------------------------------------------ */
/* Orquestração do scan                                                */
/* ------------------------------------------------------------------ */
async function runScan(targetUrl, opts, emit = () => {}) {
  const started = Date.now();
  const selected = new Set(Array.isArray(opts.tests) && opts.tests.length ? opts.tests : AVAILABLE_TESTS);
  const tests = [...selected];
  const steps = [
    { id: 'dns', label: 'Resolução DNS e validação do alvo' },
    { id: 'request', label: 'Requisição real ao alvo' },
    ...(selected.has('https_tls') ? [
      { id: 'redirect', label: 'Redirecionamento HTTP → HTTPS' },
      { id: 'tls', label: 'Certificado SSL/TLS' },
    ] : []),
    ...(selected.has('latency') ? [{ id: 'latency', label: 'Latência / Performance' }] : []),
    ...(selected.has('hsts') ? [{ id: 'hsts', label: 'Header: Strict-Transport-Security' }] : []),
    ...(selected.has('csp') ? [{ id: 'csp', label: 'Header: Content-Security-Policy' }] : []),
    ...(selected.has('clickjacking') ? [{ id: 'xfo', label: 'Proteção contra Clickjacking' }] : []),
    ...(selected.has('mime') ? [{ id: 'xcto', label: 'Proteção contra MIME sniffing' }] : []),
    { id: 'score', label: 'Cálculo do Health Score' },
  ];
  emit({ type: 'plan', target: targetUrl, steps });
  const step = (id, status, detail) => emit({ type: 'step', id, status, detail });
  let current = null;
  const begin = (id) => { current = id; step(id, 'running'); };

  try {
    // DNS e requisição base são pré-requisitos técnicos para chegar ao alvo e ler seus headers.
    begin('dns');
    const ips = await assertPublicTarget(targetUrl);
    step('dns', 'pass', `${new URL(targetUrl).hostname} → ${ips.slice(0, 3).join(', ')}`);

    begin('request');
    let certError = null;
    let primary;
    try {
      primary = await followRedirects(targetUrl, opts);
    } catch (e) {
      if (!isCertError(e)) throw e;
      certError = e; // Permite ler os headers mesmo quando o certificado não é confiável.
      primary = await followRedirects(targetUrl, { ...opts, insecure: true });
    }
    const { res, finalUrl, chain } = primary;
    const final = new URL(finalUrl);
    const isHttps = final.protocol === 'https:';
    const h = res.headers;
    step('request', res.status < 400 ? 'pass' : 'warn', `HTTP ${res.status} · ${chain.length - 1} redirecionamento(s) · ${final.hostname}`);

    let cRedirect = null;
    let cTls = null;
    let tlsData = null;
    if (selected.has('https_tls')) {
      begin('redirect');
      const probe = isHttps ? await probeHttp(final.hostname, opts) : { hops: [], upgraded: false };
      cRedirect = checkHttpsRedirect(isHttps, probe);
      step('redirect', cRedirect.status, cRedirect.found);

      begin('tls');
      tlsData = isHttps ? await tlsInfo(final.hostname, Number(final.port) || 443, opts.timeout) : null;
      cTls = checkTls(isHttps, tlsData, certError);
      step('tls', cTls.status, cTls.found);
    }

    let samples = [];
    let cLatency = null;
    if (selected.has('latency')) {
      begin('latency');
      samples = [];
      for (let i = 0; i < opts.samples; i++) {
        try {
          const r = await request(finalUrl, { ...opts, insecure: !!certError });
          samples.push(r.ttfb);
        } catch { /* amostra perdida */ }
      }
      cLatency = checkLatency(samples);
      step('latency', cLatency.status, cLatency.found);
    }

    let cHsts = null;
    if (selected.has('hsts')) {
      begin('hsts');
      cHsts = checkHsts(h, isHttps);
      step('hsts', cHsts.status, cHsts.found);
    }

    let cCsp = null;
    if (selected.has('csp')) {
      begin('csp');
      cCsp = checkCsp(h);
      step('csp', cCsp.status, cCsp.found);
    }

    let cXfo = null;
    if (selected.has('clickjacking')) {
      begin('xfo');
      cXfo = checkXfo(h);
      step('xfo', cXfo.status, cXfo.found);
    }

    let cXcto = null;
    if (selected.has('mime')) {
      begin('xcto');
      cXcto = checkXcto(h);
      step('xcto', cXcto.status, cXcto.found);
    }

    begin('score');
    const checks = [cLatency, cRedirect, cTls, cHsts, cCsp, cXfo, cXcto].filter(Boolean);
    const earned = checks.reduce((a, c) => a + c.points, 0);
    const max = checks.reduce((a, c) => a + c.maxPoints, 0);
    const value = max ? Math.round((earned / max) * 100) : 0;
    const { grade, label } = gradeFor(value);
    step('score', value >= 80 ? 'pass' : value >= 50 ? 'warn' : 'fail', `Health Score ${value}/100 (nota ${grade}) · ${checks.length} verificações`);
    current = null;

    const failed = checks.filter((c) => c.status === 'fail');
    const avg = samples.length ? Math.round(samples.reduce((a, b) => a + b, 0) / samples.length) : null;

    return {
      id: crypto.randomUUID(),
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - started,
      selectedTests: tests,
      target: {
        input: targetUrl,
        finalUrl,
        hostname: final.hostname,
        ips,
        redirectChain: chain,
        isHttps,
      },
      response: {
        status: res.status,
        statusText: res.statusText || '',
        ttfbMs: res.ttfb,
        server: h.server || null,
        contentType: h['content-type'] || null,
        httpProtocol: tlsData && tlsData.alpn ? tlsData.alpn : 'http/1.1',
      },
      latency: {
        samples,
        avg,
        min: samples.length ? Math.min(...samples) : null,
        max: samples.length ? Math.max(...samples) : null,
      },
      tls: tlsData,
      score: { value, grade, label, earned, max },
      summary: {
        total: checks.length,
        passed: checks.filter((c) => c.status === 'pass').length,
        warnings: checks.filter((c) => c.status === 'warn').length,
        failed: failed.length,
        critical: failed.filter((c) => c.severity === 'critical').length,
        high: failed.filter((c) => c.severity === 'high').length,
      },
      checks,
      headers: h,
      options: opts,
    };
  } catch (e) {
    if (current) step(current, 'fail', describeError(e));
    throw e;
  }
}

/* ------------------------------------------------------------------ */
/* Histórico (arquivo JSON)                                            */
/* ------------------------------------------------------------------ */
function readHistory() {
  try { return JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8')); } catch { return []; }
}
function writeHistory(list) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = HISTORY_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(list));
  fs.renameSync(tmp, HISTORY_FILE);
}
function saveHistory(result) {
  try {
    // Não persiste mais Health Score/nota nos novos registros do histórico.
    const historyRecord = { ...result };
    delete historyRecord.score;
    delete historyRecord.grade;
    writeHistory([historyRecord, ...readHistory()].slice(0, HISTORY_LIMIT));
  } catch (e) { console.error('Falha ao salvar histórico:', e.message); }
}
function removeLegacyHistoryScores() {
  const list = readHistory();
  let changed = false;
  const cleaned = list.map((record) => {
    if (!record || typeof record !== 'object' || Array.isArray(record)) return record;
    if (!Object.prototype.hasOwnProperty.call(record, 'score') && !Object.prototype.hasOwnProperty.call(record, 'grade')) return record;
    const { score, grade, ...rest } = record;
    changed = true;
    return rest;
  });
  if (changed) writeHistory(cleaned);
}
// Limpa as notas dos registros já existentes sem remover os dados das análises.
removeLegacyHistoryScores();

const toListItem = (r) => ({
  id: r.id,
  scannedAt: r.scannedAt,
  url: r.target.finalUrl,
  hostname: r.target.hostname,
  passed: r.summary.passed,
  warnings: r.summary.warnings,
  failed: r.summary.failed,
  critical: r.summary.critical + r.summary.high,
  avgMs: r.latency.avg,
});

/* ------------------------------------------------------------------ */
/* Servidor HTTP                                                       */
/* ------------------------------------------------------------------ */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(cors());
app.use(express.json({ limit: '10kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});
app.use(express.static(path.join(__dirname, 'public')));

// Rate limit simples em memória: 20 scans por minuto por IP.
const hits = new Map();
function rateLimit(req, res, next) {
  const now = Date.now();
  const arr = (hits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (arr.length >= 20) return res.status(429).json({ error: 'Muitas análises em pouco tempo. Aguarde um minuto e tente novamente.' });
  arr.push(now);
  hits.set(req.ip, arr);
  next();
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of hits) if (!v.some((t) => now - t < 60000)) hits.delete(k);
}, 60000).unref();

app.get('/api/health', (req, res) => res.json({ status: 'ok', privateTargetsAllowed: ALLOW_PRIVATE }));

/**
 * POST /api/scan   body: { url, options?: { timeout, samples, userAgent, tests } }
 *   • padrão: resposta NDJSON em streaming (eventos plan/step/result/error)
 *   • ?stream=false: resposta única em JSON com o resultado completo
 */
app.post('/api/scan', rateLimit, async (req, res) => {
  let target, opts;
  try {
    target = normalizeUrl(req.body && req.body.url);
    opts = parseOptions(req.body && req.body.options);
  } catch (e) {
    return res.status(e.status || 400).json({ error: describeError(e) });
  }

  if (req.query.stream === 'false') {
    try {
      const result = await runScan(target, opts);
      saveHistory(result);
      return res.json(result);
    } catch (e) {
      return res.status(e.status || 502).json({ error: describeError(e) });
    }
  }

  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  const emit = (obj) => { if (!res.writableEnded) res.write(JSON.stringify(obj) + '\n'); };
  try {
    const result = await runScan(target, opts, emit);
    saveHistory(result);
    emit({ type: 'result', data: result });
  } catch (e) {
    emit({ type: 'error', message: describeError(e) });
  }
  res.end();
});

app.get('/api/history', (req, res) => res.json(readHistory().map(toListItem)));
app.get('/api/history/:id', (req, res) => {
  const item = readHistory().find((r) => r.id === req.params.id);
  return item ? res.json(item) : res.status(404).json({ error: 'Scan não encontrado.' });
});
app.delete('/api/history/:id', (req, res) => {
  const list = readHistory();
  const next = list.filter((r) => r.id !== req.params.id);
  if (next.length === list.length) return res.status(404).json({ error: 'Scan não encontrado.' });
  writeHistory(next);
  return res.json({ ok: true });
});
app.delete('/api/history', (req, res) => { writeHistory([]); res.json({ ok: true }); });

app.use('/api', (req, res) => res.status(404).json({ error: 'Rota não encontrada.' }));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ error: 'JSON inválido na requisição.' });
  console.error(err);
  res.status(500).json({ error: 'Erro interno do servidor.' });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`\n  ◉ SecPosture QA rodando em http://localhost:${PORT}`);
    if (ALLOW_PRIVATE) console.log('  ⚠ ALLOW_PRIVATE_TARGETS=true — alvos internos permitidos (use só em desenvolvimento)\n');
    else console.log('  ✓ Proteção SSRF ativa (alvos internos bloqueados)\n');
  });
}

module.exports = { app, runScan, normalizeUrl, parseOptions };
