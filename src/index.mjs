#!/usr/bin/env node
/**
 * Official HekateKey Model Context Protocol (MCP) Server.
 * Zero runtime dependencies — runs on Node 20+ WebCrypto & Fetch APIs.
 *
 * Offline tools (zero config required):
 *  - inspect_token: decode RFC 9068 JWT / DPoP proof, extract nested RFC 8693 act chain, check PQC & sender constraints
 *  - compute_jwk_thumbprint: compute RFC 7638 SHA-256 kid for EC, RSA, OKP, or post-quantum AKP (ML-DSA-65/87)
 *
 * Live HekateKey / OAuth tools (configure HEKATEKEY_URL & optional HEKATEKEY_SESSION):
 *  - check_discovery: inspect OIDC / OAuth 2.1 / RFC 9728 Protected Resource Metadata
 *  - check_health: check /healthz and /readyz on a HekateKey server
 *  - list_agents: list sponsor-bound AI agents in the current organization
 *  - register_agent: register a new AI agent principal (public keys only, DPoP by default)
 *  - disable_agent: trigger the irreversible one-way kill switch (200 OK + CAEP/RISC SSF)
 */

import { createInterface } from 'node:readline';
import { realpathSync } from 'node:fs';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { pathToFileURL } from 'node:url';

const SERVER_INFO = {
  name: 'hekatekey-mcp',
  version: '0.2.4',
};

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const PRIVATE_JWK_MEMBERS = new Set(['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv']);
const DEFAULT_FETCH_TIMEOUT_MS = 15_000;
const MAX_RESPONSE_BYTES = 1024 * 1024;

function b64urlEncode(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function b64urlDecodeJson(segment) {
  const raw = Buffer.from(segment, 'base64url').toString('utf8');
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('JWT segment must decode to a JSON object');
  }
  return parsed;
}

export function extractActChain(act, maxDepth = 16) {
  const chain = [];
  let cur = act;
  let depth = 0;
  while (cur && typeof cur === 'object' && depth < maxDepth) {
    chain.push({
      sub: cur.sub ?? null,
      iss: cur.iss ?? null,
      kind: cur.kind ?? null,
    });
    cur = cur.act;
    depth++;
  }
  return chain;
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.length > 0;
}

export async function computeJwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) {
    throw new Error('JWK must be a JSON object');
  }
  for (const key of Object.keys(jwk)) {
    if (PRIVATE_JWK_MEMBERS.has(key)) {
      throw new Error(`Private JWK member "${key}" is forbidden in public JWKs`);
    }
  }
  let canonical;
  if (jwk.kty === 'AKP' && isNonEmptyString(jwk.alg) && isNonEmptyString(jwk.pub)) {
    canonical = JSON.stringify({ alg: jwk.alg, kty: 'AKP', pub: jwk.pub });
  } else if (jwk.kty === 'EC' && isNonEmptyString(jwk.crv) && isNonEmptyString(jwk.x) && isNonEmptyString(jwk.y)) {
    canonical = JSON.stringify({ crv: jwk.crv, kty: 'EC', x: jwk.x, y: jwk.y });
  } else if (jwk.kty === 'RSA' && isNonEmptyString(jwk.e) && isNonEmptyString(jwk.n)) {
    canonical = JSON.stringify({ e: jwk.e, kty: 'RSA', n: jwk.n });
  } else if (jwk.kty === 'OKP' && isNonEmptyString(jwk.crv) && isNonEmptyString(jwk.x)) {
    canonical = JSON.stringify({ crv: jwk.crv, kty: 'OKP', x: jwk.x });
  } else {
    throw new Error(`Unsupported or incomplete public JWK (kty="${typeof jwk.kty === 'string' ? jwk.kty : ''}")`);
  }
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
  return {
    kid: b64urlEncode(new Uint8Array(digest)),
    kty: jwk.kty,
    alg: jwk.alg ?? null,
    post_quantum: jwk.kty === 'AKP',
    canonical_rfc7638: canonical,
  };
}

export function inspectToken(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  const trimmed = String(token || '').trim().replace(/^(Bearer|DPoP)\s+/i, '');
  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    throw new Error('Token must be a 3-segment compact JWS (header.payload.signature)');
  }
  const header = b64urlDecodeJson(parts[0]);
  const claims = b64urlDecodeJson(parts[1]);
  const actChain = extractActChain(claims.act);
  const scopes = typeof claims.scope === 'string'
    ? claims.scope.split(/\s+/).filter(Boolean)
    : [];
  const exp = typeof claims.exp === 'number' ? claims.exp : null;
  const expired = exp !== null ? nowSeconds >= exp : null;
  const alg = String(header.alg || '');
  const isPqc = /^ML-DSA-(44|65|87)$/i.test(alg);
  const cnf = claims.cnf && typeof claims.cnf === 'object' ? claims.cnf : null;
  const senderConstraint = cnf?.jkt
    ? { type: 'dpop', jkt: cnf.jkt }
    : cnf?.['x5t#S256']
      ? { type: 'mtls', x5t_s256: cnf['x5t#S256'] }
      : { type: 'none (bearer)' };

  const signatureBytes = Buffer.from(parts[2], 'base64url').length;
  const nbf = typeof claims.nbf === 'number' ? claims.nbf : null;

  const warnings = [];
  if (!alg || alg.toLowerCase() === 'none') {
    warnings.push('Token uses missing or "none" signing algorithm.');
  } else if (/^HS/i.test(alg)) {
    warnings.push(`Token uses symmetric HMAC algorithm (${alg}) instead of asymmetric signing.`);
  }
  if (signatureBytes === 0) {
    warnings.push('Token has an empty JWS signature segment.');
  }
  if (senderConstraint.type === 'none (bearer)') {
    warnings.push('Token has no DPoP (cnf.jkt) or mTLS (cnf.x5t#S256) sender constraint.');
  }
  if (expired === true) {
    warnings.push(`Token expired ${nowSeconds - exp}s ago.`);
  }
  if (nbf !== null && nowSeconds < nbf) {
    warnings.push(`Token is not valid before ${new Date(nbf * 1000).toISOString()} (${nbf - nowSeconds}s in the future).`);
  }
  if (actChain.length > 0 && !claims.sub) {
    warnings.push('Delegated act claim present without human/subject sub claim.');
  }

  return {
    header,
    subject_sub: claims.sub ?? null,
    issuer: claims.iss ?? null,
    audience: claims.aud ?? null,
    scopes,
    delegation_act_chain: actChain,
    current_actor: actChain[0] ?? null,
    post_quantum: isPqc,
    sender_constraint: senderConstraint,
    authorization_details: claims.authorization_details ?? null,
    expires_at: exp ? new Date(exp * 1000).toISOString() : null,
    expired,
    signature_bytes: signatureBytes,
    warnings,
    note: 'Offline structural inspection only. Verify cryptographic signatures against issuer JWKS using hekatekey-resource.',
  };
}

function stripBrackets(hostname) {
  return hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;
}

function parseIpv4Bytes(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function extractMappedIpv4(ip) {
  const lower = ip.toLowerCase();
  if (!lower.startsWith('::ffff:')) return null;
  const rest = lower.slice('::ffff:'.length);
  if (rest.includes('.')) return parseIpv4Bytes(rest);
  const hex = rest.split(':');
  if (hex.length !== 2) return null;
  const hi = Number.parseInt(hex[0], 16);
  const lo = Number.parseInt(hex[1], 16);
  if (Number.isNaN(hi) || Number.isNaN(lo)) return null;
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff];
}

function isLoopbackAddress(ip) {
  const raw = stripBrackets(ip).toLowerCase();
  if (raw === '::1' || raw === '0:0:0:0:0:0:0:1') return true;
  const v4 = parseIpv4Bytes(raw) ?? extractMappedIpv4(raw);
  return v4 !== null && v4[0] === 127;
}

function isForbiddenAddress(ip, allowLoopback) {
  const raw = stripBrackets(ip).toLowerCase();
  if (isLoopbackAddress(raw)) return !allowLoopback;
  const v4 = parseIpv4Bytes(raw) ?? extractMappedIpv4(raw);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 (cloud metadata / link-local)
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true; // multicast & reserved
    return false;
  }
  // IPv6 special ranges
  if (raw === '::' || raw === '0:0:0:0:0:0:0:0') return true;
  if (raw.startsWith('fc') || raw.startsWith('fd')) return true; // ULA fc00::/7
  if (/^fe[89ab]/i.test(raw)) return true; // link-local fe80::/10
  if (raw.startsWith('ff')) return true; // multicast ff00::/8
  if (raw.startsWith('64:ff9b:')) return true; // NAT64
  return false;
}

function isLoopbackHostname(hostname) {
  const host = stripBrackets(hostname).toLowerCase();
  return host === 'localhost' || isLoopbackAddress(host);
}

function parseConfiguredBaseUrl() {
  const configured = (process.env.HEKATEKEY_URL || '').trim().replace(/\/+$/, '');
  if (!configured) return null;
  const parsed = new URL(configured);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('HEKATEKEY_URL must use http:// or https://');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('HEKATEKEY_URL must not contain credentials, query parameters, or fragments');
  }
  return { url: configured, parsed };
}

export async function resolveTargetUrl(override, { authenticated = false } = {}) {
  const configured = parseConfiguredBaseUrl();
  let raw;
  if (authenticated) {
    if (!configured) {
      throw new Error('HEKATEKEY_URL must be configured for authenticated agent management tools.');
    }
    raw = (override || configured.url).trim().replace(/\/+$/, '');
  } else {
    raw = (override || configured?.url || '').trim().replace(/\/+$/, '');
  }
  if (!raw) {
    throw new Error('Missing HekateKey server URL. Pass `base_url` or set HEKATEKEY_URL.');
  }
  const parsed = new URL(raw);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('base_url must use http:// or https://');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('base_url must not contain credentials, query parameters, or fragments');
  }
  const matchesConfiguredOrigin =
    configured !== null && parsed.origin === configured.parsed.origin;
  if (authenticated && !matchesConfiguredOrigin) {
    throw new Error('Authenticated tools only send credentials to the configured HEKATEKEY_URL origin.');
  }
  const loopbackHost = isLoopbackHostname(parsed.hostname);
  if (authenticated && parsed.protocol === 'http:' && !loopbackHost) {
    throw new Error('Authenticated tools require https:// for non-loopback hosts.');
  }
  if (matchesConfiguredOrigin) {
    // The configured HEKATEKEY_URL origin was chosen by the operator and may
    // live on an internal/private network (RFC 1918, ULA, or loopback).
    return raw;
  }

  const allowLoopback = process.env.HEKATEKEY_MCP_ALLOW_LOOPBACK === '1';

  // Known limitation: lookup() and the subsequent fetch() resolve DNS
  // independently, so a record that rebinds between the two calls is not
  // pinned. Only unauthenticated tools (check_discovery, check_health) can
  // target non-configured origins.
  const host = stripBrackets(parsed.hostname);
  if (isIP(host)) {
    if (isForbiddenAddress(host, allowLoopback)) {
      throw new Error(`Refusing request to private or non-public address (${host}).`);
    }
  } else {
    const addresses = await lookup(host, { all: true });
    if (addresses.length === 0) {
      throw new Error(`Could not resolve host (${host}).`);
    }
    for (const entry of addresses) {
      if (isForbiddenAddress(entry.address, allowLoopback)) {
        throw new Error(`Refusing request to private or non-public address (${entry.address}).`);
      }
    }
  }
  return raw;
}

function authHeaders(sessionCookieOverride, contentType = null) {
  const headers = { Accept: 'application/json' };
  if (contentType) headers['Content-Type'] = contentType;
  const session = sessionCookieOverride || process.env.HEKATEKEY_SESSION || '';
  if (session) {
    headers.Cookie = session.includes('=') ? session : `hekatekey_session=${session}`;
  }
  return headers;
}

async function readBoundedText(resp) {
  if (!resp.body) return '';
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new Error(`Response exceeded ${MAX_RESPONSE_BYTES} byte limit`);
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function fetchJson(url, options = {}) {
  const resp = await fetch(url, {
    ...options,
    redirect: 'error',
    signal: options.signal ?? AbortSignal.timeout(DEFAULT_FETCH_TIMEOUT_MS),
  });
  const text = await readBoundedText(resp);
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = { raw: text.slice(0, 1000) };
  }
  return { status: resp.status, ok: resp.ok, body: json };
}

async function validatePublicJwks(jwks) {
  if (!jwks || typeof jwks !== 'object' || Array.isArray(jwks) || !Array.isArray(jwks.keys) || jwks.keys.length === 0) {
    throw new Error('jwks must be a JWK Set object with a non-empty "keys" array');
  }
  for (const key of jwks.keys) {
    await computeJwkThumbprint(key);
  }
}

const TOOLS = [
  {
    name: 'inspect_token',
    description: 'Offline decode and security audit of a HekateKey / OAuth 2.1 JWT access token or DPoP proof. Extracts the human authorizer (sub), nested RFC 8693 delegation act chain, DPoP/mTLS sender constraint, ML-DSA-65/87 post-quantum status, scopes, and expiration.',
    inputSchema: {
      type: 'object',
      properties: {
        token: { type: 'string', description: 'Compact JWS token (optionally prefixed with Bearer or DPoP)' },
      },
      required: ['token'],
    },
  },
  {
    name: 'compute_jwk_thumbprint',
    description: 'Offline RFC 7638 SHA-256 JWK thumbprint calculator supporting EC, RSA, OKP, and post-quantum AKP (ML-DSA-65 / ML-DSA-87) public keys. Rejects any JWK containing private key members.',
    inputSchema: {
      type: 'object',
      properties: {
        jwk: { type: 'object', description: 'Public JWK object (kty: EC | RSA | OKP | AKP)' },
      },
      required: ['jwk'],
    },
  },
  {
    name: 'check_discovery',
    description: 'Fetch and audit OIDC Discovery, OAuth 2.0 Authorization Server Metadata, or RFC 9728 Protected Resource Metadata from a HekateKey or MCP server URL, reporting ML-DSA-65/87 PQC support, DPoP, PAR, FAPI 2.0, and CIBA/RAR capabilities.',
    inputSchema: {
      type: 'object',
      properties: {
        base_url: { type: 'string', description: 'Base issuer or MCP resource URL (defaults to HEKATEKEY_URL)' },
        kind: {
          type: 'string',
          enum: ['oidc', 'oauth', 'protected-resource'],
          description: 'Well-known metadata document to query (default: oidc)',
        },
      },
    },
  },
  {
    name: 'check_health',
    description: 'Probe /healthz and /readyz on a HekateKey server.',
    inputSchema: {
      type: 'object',
      properties: {
        base_url: { type: 'string', description: 'HekateKey server URL (defaults to HEKATEKEY_URL)' },
      },
    },
  },
  {
    name: 'list_agents',
    description: 'List sponsor-bound AI agent principals registered in the current HekateKey organization (GET /organizations/current/agents). Requires an authenticated operator/sponsor session cookie via HEKATEKEY_SESSION.',
    inputSchema: {
      type: 'object',
      properties: {
        base_url: { type: 'string', description: 'HekateKey server URL (defaults to HEKATEKEY_URL)' },
      },
    },
  },
  {
    name: 'register_agent',
    description: 'Register a new AI agent principal bound to a human sponsor with public keys only (private_key_jwt + DPoP), hard allowed scopes, and RFC 8707 allowed MCP/API resources (POST /organizations/current/agents).',
    inputSchema: {
      type: 'object',
      properties: {
        base_url: { type: 'string', description: 'HekateKey server URL (defaults to HEKATEKEY_URL)' },
        name: { type: 'string', description: 'Human-readable agent name (e.g. refund-subagent)' },
        description: { type: 'string', description: 'What the agent is for (optional, up to 1000 characters)' },
        sponsor_user_id: { type: 'string', description: 'UUID of the active human sponsor in the organization (optional; defaults to the signed-in caller)' },
        scopes: { type: 'array', items: { type: 'string' }, description: 'Hard maximum allowed scopes (optional)' },
        resources: { type: 'array', items: { type: 'string' }, description: 'Hard maximum allowed RFC 8707 target MCP/API resource URLs (optional)' },
        may_act_for: { type: 'string', enum: ['none', 'sponsor', 'members'], description: 'Who this agent may delegate on behalf of (default: sponsor)' },
        jwks: { type: 'object', description: 'Public JWKS object ({ keys: [...] }) for private_key_jwt authentication' },
        dpop_bound_access_tokens: { type: 'boolean', description: 'Require DPoP sender-constrained access tokens (default: true)' },
        expires_at: { type: 'string', description: 'Optional ISO-8601 expiry timestamp (at most 1 year ahead; server default 90 days)' },
      },
      required: ['name', 'jwks'],
    },
  },
  {
    name: 'disable_agent',
    description: 'Trigger the irreversible one-way HekateKey Kill Switch (POST /organizations/current/agents/{agent_id}/disable). Immediately disables the agent, refuses delegated token chains at issuer & introspection, and emits CAEP session-revoked + RISC account-disabled via SSF.',
    inputSchema: {
      type: 'object',
      properties: {
        base_url: { type: 'string', description: 'HekateKey server URL (defaults to HEKATEKEY_URL)' },
        agent_id: { type: 'string', description: 'UUID of the AI agent to permanently disable' },
        reason: { type: 'string', description: 'Audit reason recorded to the security log and SSF event' },
      },
      required: ['agent_id', 'reason'],
    },
  },
];

const RESOURCES = [
  {
    uri: 'hekatekey://docs/agent-auth-quickstart',
    name: 'HekateKey AI Agent Auth & MCP Quickstart',
    description: 'Reference guide for registering sponsor-bound AI agents, RFC 8693 token exchange, RFC 9728 MCP verification, and triggering the kill switch.',
    mimeType: 'text/markdown',
  },
];

const QUICKSTART_DOC = `# HekateKey — AI Agent Auth, Delegation & Kill Switch

Website: https://hekatekey.dev
Crates.io: https://crates.io/crates/hekatekey (cargo install hekatekey)
GitHub: https://github.com/hekatekey/hekatekey

## Core Guarantees
1. **Human Sponsor Binding (\`sponsor_user_id\`):** Every agent belongs to an active org member; offboarding the sponsor returns \`401 invalid_client\`.
2. **Public Keys Only:** \`private_key_jwt\` + DPoP sender-constrained tokens by default — zero shared agent secrets.
3. **Monotonic Delegation (RFC 8693):** Scopes and RFC 8707 target MCP resources only narrow across nested \`act\` chains (\`user -> agent -> sub-agent\`); silent impersonation is refused by default.
4. **Human-in-the-Loop Gate (CIBA + RFC 9396 RAR):** Pause high-risk tool calls on strict-CSP Zero-JS \`/approve/{id}\` pages.
5. **One-Way Cascade Kill Switch:** \`POST /organizations/current/agents/{id}/disable\` returns \`200 OK\`, immediately cuts off issuer & RFC 7662 introspection, and emits **CAEP \`session-revoked\` + RISC \`account-disabled\`** via SSF.
6. **Post-Quantum Default (NIST FIPS 203 & 204):** \`ML-DSA-65/87\` JWTs, \`X25519MLKEM768\` TLS 1.3, and Hybrid \`ML-KEM-768\` root sealing on \`aws-lc-rs\`.
`;

const PROMPTS = [
  {
    name: 'audit_agent_token',
    description: 'Audit an AI agent JWT for delegation chain integrity, sender constraints (DPoP/mTLS), post-quantum algorithm, and blast-radius scopes.',
    arguments: [
      { name: 'token', description: 'Compact JWT access token to inspect', required: true },
    ],
  },
];

async function handleToolCall(name, rawArgs = {}) {
  const args = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};
  switch (name) {
    case 'inspect_token': {
      const result = inspectToken(args.token);
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
    }
    case 'compute_jwk_thumbprint': {
      const result = await computeJwkThumbprint(args.jwk);
      return { content: [{ type: 'text', text: JSON.stringify(result, null, 2) }] };
    }
    case 'check_discovery': {
      const base = await resolveTargetUrl(args.base_url, { authenticated: false });
      const kind = args.kind || 'oidc';
      const suffix = kind === 'oauth'
        ? '/.well-known/oauth-authorization-server'
        : kind === 'protected-resource'
          ? '/.well-known/oauth-protected-resource'
          : '/.well-known/openid-configuration';
      const res = await fetchJson(`${base}${suffix}`);
      const doc = res.body || {};
      const summary = {
        url: `${base}${suffix}`,
        status: res.status,
        issuer: doc.issuer ?? null,
        post_quantum_algs: (doc.id_token_signing_alg_values_supported || []).filter((a) => /^ML-DSA/i.test(a)),
        dpop_algs: doc.dpop_signing_alg_values_supported || [],
        par_endpoint: doc.pushed_authorization_request_endpoint ?? null,
        ciba_endpoint: doc.backchannel_authentication_endpoint ?? null,
        authorization_servers: doc.authorization_servers ?? null,
        raw: doc,
      };
      return {
        isError: !res.ok,
        content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }],
      };
    }
    case 'check_health': {
      const base = await resolveTargetUrl(args.base_url, { authenticated: false });
      const [healthz, readyz] = await Promise.all([
        fetchJson(`${base}/healthz`),
        fetchJson(`${base}/readyz`),
      ]);
      return {
        isError: !healthz.ok || !readyz.ok,
        content: [{ type: 'text', text: JSON.stringify({ base_url: base, healthz, readyz }, null, 2) }],
      };
    }
    case 'list_agents': {
      const base = await resolveTargetUrl(args.base_url, { authenticated: true });
      const res = await fetchJson(`${base}/organizations/current/agents`, {
        method: 'GET',
        headers: authHeaders(),
      });
      return {
        isError: !res.ok,
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      };
    }
    case 'register_agent': {
      const base = await resolveTargetUrl(args.base_url, { authenticated: true });
      if (!String(args.name || '').trim()) {
        throw new Error('name is required');
      }
      // Strictly validate public JWKS (and reject any private key material) before sending over the wire
      await validatePublicJwks(args.jwks);
      const payload = {
        name: String(args.name),
        scopes: Array.isArray(args.scopes) ? args.scopes : [],
        resources: Array.isArray(args.resources) ? args.resources : [],
        mayActFor: args.may_act_for || 'sponsor',
        dpopBoundAccessTokens: args.dpop_bound_access_tokens ?? true,
        jwks: args.jwks,
      };
      if (args.sponsor_user_id) payload.sponsorUserId = String(args.sponsor_user_id);
      if (args.description !== undefined) payload.description = String(args.description);
      if (args.expires_at) payload.expiresAt = String(args.expires_at);
      const res = await fetchJson(`${base}/organizations/current/agents`, {
        method: 'POST',
        headers: authHeaders(null, 'application/json'),
        body: JSON.stringify(payload),
      });
      return {
        isError: !res.ok,
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      };
    }
    case 'disable_agent': {
      const base = await resolveTargetUrl(args.base_url, { authenticated: true });
      const rawAgentId = String(args.agent_id || '').trim();
      if (!rawAgentId) {
        throw new Error('agent_id is required');
      }
      const agentId = encodeURIComponent(rawAgentId);
      const res = await fetchJson(`${base}/organizations/current/agents/${agentId}/disable`, {
        method: 'POST',
        headers: authHeaders(null, 'application/json'),
        body: JSON.stringify({ reason: String(args.reason || 'disabled via hekatekey-mcp') }),
      });
      return {
        isError: !res.ok,
        content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
      };
    }
    default:
      throw Object.assign(new Error(`Unknown tool: ${name}`), { code: -32602 });
  }
}

export async function handleRpcMessage(msg) {
  if (!msg || typeof msg !== 'object') return null;
  const { id, method, params } = msg;

  // Notifications have no id and require no response
  if (id === undefined || id === null) {
    return null;
  }

  try {
    switch (method) {
      case 'initialize': {
        const requested = params?.protocolVersion;
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
          ? requested
          : SUPPORTED_PROTOCOL_VERSIONS[0];
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion,
            capabilities: {
              tools: { listChanged: false },
              resources: { subscribe: false, listChanged: false },
              prompts: { listChanged: false },
            },
            serverInfo: SERVER_INFO,
          },
        };
      }
      case 'ping':
        return { jsonrpc: '2.0', id, result: {} };
      case 'tools/list':
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      case 'tools/call': {
        const res = await handleToolCall(params?.name, params?.arguments);
        return { jsonrpc: '2.0', id, result: res };
      }
      case 'resources/list':
        return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
      case 'resources/read': {
        if (params?.uri === 'hekatekey://docs/agent-auth-quickstart') {
          return {
            jsonrpc: '2.0',
            id,
            result: {
              contents: [{ uri: params.uri, mimeType: 'text/markdown', text: QUICKSTART_DOC }],
            },
          };
        }
        throw Object.assign(new Error(`Unknown resource: ${params?.uri}`), { code: -32002 });
      }
      case 'prompts/list':
        return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
      case 'prompts/get': {
        if (params?.name === 'audit_agent_token') {
          const token = params?.arguments?.token || '<paste-jwt-here>';
          return {
            jsonrpc: '2.0',
            id,
            result: {
              description: 'Audit an AI agent JWT delegation chain and blast radius',
              messages: [
                {
                  role: 'user',
                  content: {
                    type: 'text',
                    text: `Use the inspect_token tool on the following JWT and evaluate: (1) human sponsor/sub vs nested RFC 8693 act chain, (2) DPoP or mTLS sender constraint, (3) post-quantum ML-DSA-65/87 signature status, and (4) scope & audience least-privilege risk.\n\nToken:\n${token}`,
                  },
                },
              ],
            },
          };
        }
        throw Object.assign(new Error(`Unknown prompt: ${params?.name}`), { code: -32602 });
      }
      default:
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Method not found: ${method}` },
        };
    }
  } catch (err) {
    if (method === 'tools/call' && err.code !== -32602) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: err.message || String(err) }],
        },
      };
    }
    return {
      jsonrpc: '2.0',
      id,
      error: { code: err.code || -32603, message: err.message || String(err) },
    };
  }
}

export function startStdioServer() {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (e) {
      process.stdout.write(JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: `Parse error: ${e.message}` },
      }) + '\n');
      return;
    }
    const response = await handleRpcMessage(parsed);
    if (response) {
      process.stdout.write(JSON.stringify(response) + '\n');
    }
  });
}

// Only start stdio loop when executed directly (including via symlinks / npx bin)
function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

if (isMainModule()) {
  startStdioServer();
}
