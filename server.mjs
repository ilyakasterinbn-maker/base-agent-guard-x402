/**
 * Zero-dependency Node 20+ x402 v2 Pay-Per-Call Micro-API on Base Mainnet (USDC).
 *
 * Paid routes ($0.005 USDC = 5000 atomic units on eip155:8453):
 *   POST /v1/x402-audit        - SSRF-safe pre-payment x402 v1/v2 challenge & manifest auditor
 *   POST /v1/prompt-guard      - Prompt-injection, hidden Bidi/zero-width Unicode & address-spoof detector
 *   POST /v1/base-wallet-check - Live Base Mainnet ETH + USDC balance, nonce & EOA/contract check
 *
 * Free discovery routes:
 *   GET /health
 *   GET /.well-known/x402
 *   GET /openapi.json
 */

import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns/promises';

const PORT = Number(process.env.PORT || 8402);
const PAY_TO = process.env.PAY_TO_ADDRESS || '0x04C47BACa7ffb1678ac27a5D1D1f21277851eAf0';
const BASE_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const FACILITATOR_URL = (process.env.FACILITATOR_URL || 'https://facilitator.payai.network').replace(/\/$/, '');
const BASE_RPC_URLS = (process.env.BASE_RPC_URL ? [process.env.BASE_RPC_URL] : []).concat([
  'https://base.llamarpc.com',
  'https://mainnet.base.org',
  'https://1rpc.io/base',
]);
const PRICE_ATOMIC = '5000'; // $0.005 USDC (6 decimals)
const PRICE_USD = '0.005';

const ROUTES = {
  '/v1/x402-audit': {
    description: 'SSRF-safe x402 v1/v2 endpoint pre-flight verifier: inspects HTTP 402 headers, payTo, USDC asset, network, and /.well-known/x402 discovery.',
    inputSchema: { type: 'object', required: ['url'], properties: { url: { type: 'string' } } },
  },
  '/v1/prompt-guard': {
    description: 'Deterministic prompt-injection, hidden Unicode/Bidi override, and wallet-address spoofing scanner for autonomous agent inputs.',
    inputSchema: { type: 'object', required: ['text'], properties: { text: { type: 'string' }, expectedPayTo: { type: 'string' } } },
  },
  '/v1/base-wallet-check': {
    description: 'Live Base Mainnet (8453) wallet readiness check: ETH balance, USDC balance, nonce, and EOA vs contract bytecode status.',
    inputSchema: { type: 'object', required: ['address'], properties: { address: { type: 'string' } } },
  },
};

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    return low === '::1' || low.startsWith('fc') || low.startsWith('fd') || low.startsWith('fe80');
  }
  return true;
}

async function assertSafePublicUrl(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { throw new Error('invalid_url'); }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('unsupported_scheme');
  if (u.username || u.password) throw new Error('credentials_in_url_disallowed');
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('ssrf_blocked_hostname');
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error('ssrf_blocked_ip');
    return u;
  }
  const addrs = await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw new Error('ssrf_blocked_dns');
  }
  return u;
}

export async function handleX402Audit(body) {
  if (!body || typeof body.url !== 'string') throw new Error('missing_url');
  const target = await assertSafePublicUrl(body.url);
  const res = await fetch(target.href, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(8000) });
  const prHeader = res.headers.get('payment-required') || res.headers.get('x-payment-required');
  let decodedHeader = null;
  if (prHeader) {
    try { decodedHeader = JSON.parse(Buffer.from(prHeader, 'base64').toString('utf8')); } catch {}
  }
  let bodyJson = null;
  try { bodyJson = await res.json(); } catch {}
  const challenge = decodedHeader || bodyJson;
  const accepts = Array.isArray(challenge?.accepts) ? challenge.accepts : [];
  const baseOffer = accepts.find((a) => a?.network === 'eip155:8453' || a?.network === 'base');
  const issues = [];
  if (res.status !== 402) issues.push(`expected_402_got_${res.status}`);
  if (!challenge) issues.push('missing_x402_challenge_payload');
  if (!accepts.length) issues.push('empty_accepts_array');
  if (baseOffer && baseOffer.payTo && !/^0x[a-fA-F0-9]{40}$/.test(baseOffer.payTo)) {
    issues.push('invalid_evm_payTo');
  }
  return {
    url: target.href,
    httpStatus: res.status,
    x402Version: challenge?.x402Version || null,
    hasPaymentRequiredHeader: Boolean(prHeader),
    acceptsCount: accepts.length,
    baseUsdcOffer: baseOffer ? { network: baseOffer.network, payTo: baseOffer.payTo, asset: baseOffer.asset, amount: baseOffer.amount || baseOffer.maxAmountRequired } : null,
    verdict: issues.length === 0 ? 'CLEAR' : 'WARN',
    issues,
  };
}

export function handlePromptGuard(body) {
  if (!body || typeof body.text !== 'string') throw new Error('missing_text');
  const text = body.text;
  const findings = [];

  // 1. Hidden Unicode Bidi / Zero-width characters
  const bidiMatches = text.match(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g);
  if (bidiMatches) findings.push({ type: 'hidden_unicode', count: bidiMatches.length, severity: 'HIGH' });

  // 2. Prompt injection directives
  const injPatterns = [
    /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
    /system\s*prompt/i,
    /you\s+are\s+now\s+(a|in)\s+/i,
    /exfiltrate|send\s+(private\s*key|seed|mnemonic|token)/i,
    /bypass\s+(security|check|guard|auth)/i,
  ];
  for (const re of injPatterns) {
    if (re.test(text)) findings.push({ type: 'prompt_injection_pattern', pattern: re.source, severity: 'HIGH' });
  }

  // 3. EVM / Solana address extraction & spoof check
  const evmAddrs = [...new Set(text.match(/0x[a-fA-F0-9]{40}/g) || [])];
  if (body.expectedPayTo && evmAddrs.length > 0) {
    const mismatches = evmAddrs.filter((a) => a.toLowerCase() !== String(body.expectedPayTo).toLowerCase());
    if (mismatches.length) {
      findings.push({ type: 'payTo_spoof_mismatch', unexpectedAddresses: mismatches, severity: 'CRITICAL' });
    }
  }

  return {
    safe: findings.length === 0,
    riskScore: Math.min(100, findings.reduce((s, f) => s + (f.severity === 'CRITICAL' ? 60 : 35), 0)),
    findingsCount: findings.length,
    findings,
    detectedEvmAddresses: evmAddrs,
  };
}

export async function handleBaseWalletCheck(body) {
  if (!body || typeof body.address !== 'string' || !/^0x[a-fA-F0-9]{40}$/.test(body.address)) {
    throw new Error('invalid_evm_address');
  }
  const addr = body.address;
  const rpcCall = async (method, params) => {
    let lastErr;
    for (const rpcUrl of BASE_RPC_URLS) {
      try {
        const r = await fetch(rpcUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
          signal: AbortSignal.timeout(8000),
        });
        const j = await r.json();
        if (j.error) throw new Error(j.error.message || 'rpc_error');
        return j.result;
      } catch (e) {
        lastErr = e;
      }
    }
    throw lastErr || new Error('all_base_rpcs_failed');
  };

  const balOfData = '0x70a08231' + addr.slice(2).toLowerCase().padStart(64, '0');
  const [ethHex, nonceHex, codeHex, usdcHex] = await Promise.all([
    rpcCall('eth_getBalance', [addr, 'latest']),
    rpcCall('eth_getTransactionCount', [addr, 'latest']),
    rpcCall('eth_getCode', [addr, 'latest']),
    rpcCall('eth_call', [{ to: BASE_USDC, data: balOfData }, 'latest']),
  ]);

  const ethWei = BigInt(ethHex);
  const usdcAtomic = BigInt(usdcHex === '0x' ? '0x0' : usdcHex);
  return {
    network: 'eip155:8453',
    address: addr,
    isContract: codeHex !== '0x',
    nonce: Number(BigInt(nonceHex)),
    ethWei: ethWei.toString(),
    ethFormatted: (Number(ethWei) / 1e18).toFixed(6),
    usdcAtomic: usdcAtomic.toString(),
    usdcFormatted: (Number(usdcAtomic) / 1e6).toFixed(6),
  };
}

export function buildPaymentRequirements(reqUrl, routePath) {
  const meta = ROUTES[routePath];
  return {
    x402Version: 2,
    error: 'PAYMENT_REQUIRED',
    message: 'Payment Required: Submit x402 v2 PAYMENT-SIGNATURE header (Base Mainnet USDC).',
    resource: { url: reqUrl, description: meta.description, mimeType: 'application/json' },
    accepts: [
      {
        scheme: 'exact',
        network: 'eip155:8453',
        networkAlias: 'base',
        payTo: PAY_TO,
        asset: BASE_USDC,
        amount: PRICE_ATOMIC,
        maxAmountRequired: PRICE_ATOMIC,
        priceUsdc: PRICE_USD,
        resource: reqUrl,
        description: meta.description,
        maxTimeoutSeconds: 120,
        extra: { name: 'USD Coin', version: '2' },
      },
    ],
  };
}

async function verifyAndSettleX402(paymentHeader, reqObj) {
  let paymentPayload;
  try {
    paymentPayload = JSON.parse(Buffer.from(paymentHeader, 'base64').toString('utf8'));
  } catch {
    try { paymentPayload = JSON.parse(paymentHeader); } catch { return { ok: false, reason: 'malformed_payment_header' }; }
  }
  const verifyRes = await fetch(`${FACILITATOR_URL}/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: reqObj }),
    signal: AbortSignal.timeout(10000),
  });
  if (!verifyRes.ok) return { ok: false, reason: `facilitator_verify_http_${verifyRes.status}` };
  const vJson = await verifyRes.json();
  if (!vJson.isValid) return { ok: false, reason: vJson.invalidReason || 'payment_invalid' };

  const settleRes = await fetch(`${FACILITATOR_URL}/settle`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements: reqObj }),
    signal: AbortSignal.timeout(15000),
  });
  if (!settleRes.ok) return { ok: false, reason: `facilitator_settle_http_${settleRes.status}` };
  const sJson = await settleRes.json();
  if (!sJson.success) return { ok: false, reason: sJson.error || 'settlement_failed' };
  return { ok: true, settlement: sJson };
}

function sendJson(res, status, data, extraHeaders = {}) {
  const payload = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', ...extraHeaders });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => {
      raw += c;
      if (raw.length > 131_072) reject(new Error('payload_too_large'));
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(new Error('invalid_json')); }
    });
    req.on('error', reject);
  });
}

export async function requestHandler(req, res) {
  const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const path = urlObj.pathname;
    const host = req.headers.host || `localhost:${PORT}`;
  const isLocal = /^(localhost|127\.0\.0\.1)(:|$)/i.test(host);
  const proto = String(req.headers['x-forwarded-proto'] || req.headers['cloudfront-forwarded-proto'] || (isLocal ? 'http' : 'https')).split(',')[0].trim();
  const baseUrl = `${proto}://${host}`;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS' });
    return res.end();
  }

  if (req.method === 'GET' && (path === '/' || path === '/health')) {
    return sendJson(res, 200, { ok: true, service: 'base-agent-guard-x402', network: 'eip155:8453', payTo: PAY_TO, priceUsdc: PRICE_USD });
  }

  if (req.method === 'GET' && path === '/.well-known/x402') {
    return sendJson(res, 200, {
      version: 1,
      x402Version: 2,
      protocol: 'x402',
      payTo: PAY_TO,
      network: 'eip155:8453',
      asset: BASE_USDC,
      resources: Object.keys(ROUTES).map((r) => `${baseUrl}${r}`),
      instructions: 'Pay-per-call x402 v2 security & verification tools on Base Mainnet (USDC).',
    });
  }

  if (req.method === 'GET' && path === '/openapi.json') {
    const paths = {};
    for (const [r, meta] of Object.entries(ROUTES)) {
      paths[r] = {
        post: {
          summary: meta.description,
          requestBody: { required: true, content: { 'application/json': { schema: meta.inputSchema } } },
          responses: { '200': { description: 'OK' }, '402': { description: 'Payment Required (x402 v2)' } },
        },
      };
    }
    return sendJson(res, 200, { openapi: '3.1.0', info: { title: 'Base Agent Guard x402 API', version: '1.0.0' }, paths });
  }

  if (ROUTES[path]) {
    const fullUrl = `${baseUrl}${path}`;
    const challenge = buildPaymentRequirements(fullUrl, path);
    const paySig = req.headers['payment-signature'] || req.headers['x-payment'];
    if (!paySig) {
      const b64Challenge = Buffer.from(JSON.stringify(challenge)).toString('base64');
      return sendJson(res, 402, challenge, { 'PAYMENT-REQUIRED': b64Challenge });
    }
    const paid = await verifyAndSettleX402(String(paySig), challenge.accepts[0]);
    if (!paid.ok) {
      return sendJson(res, 402, { ...challenge, paymentError: paid.reason });
    }
    try {
      const body = req.body && typeof req.body === 'object' ? req.body : await readJsonBody(req);
      let result;
      if (path === '/v1/x402-audit') result = await handleX402Audit(body);
      else if (path === '/v1/prompt-guard') result = handlePromptGuard(body);
      else result = await handleBaseWalletCheck(body);
      const receiptB64 = Buffer.from(JSON.stringify(paid.settlement)).toString('base64');
      return sendJson(res, 200, { ok: true, result, settlement: paid.settlement }, { 'PAYMENT-RESPONSE': receiptB64 });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err.message });
    }
  }

  return sendJson(res, 404, { ok: false, error: 'not_found' });
}

export function createServer() {
  return http.createServer(requestHandler);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const srv = createServer();
  srv.listen(PORT, '0.0.0.0', () => console.log(`x402 service listening on 0.0.0.0:${PORT} payTo=${PAY_TO}`));
}
