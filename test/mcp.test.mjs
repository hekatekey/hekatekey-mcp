import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { computeJwkThumbprint, inspectToken, handleRpcMessage, resolveTargetUrl } from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(__dirname, '..', 'src', 'index.mjs');

function makeFakeJwt(header, payload) {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const s = Buffer.alloc(64, 0xaa).toString('base64url');
  return `${h}.${p}.${s}`;
}

test('computeJwkThumbprint matches official RFC 7638 RSA vector, EC, OKP, and AKP', async () => {
  // RFC 7638 Section 3.1 official test vector
  const rsa = await computeJwkThumbprint({
    kty: 'RSA',
    e: 'AQAB',
    n: '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
    alg: 'RS256',
    kid: '2011-04-29',
  });
  assert.equal(rsa.kid, 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs');
  assert.equal(rsa.post_quantum, false);

  const ec = await computeJwkThumbprint({
    kty: 'EC',
    crv: 'P-256',
    x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
    y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  });
  assert.equal(ec.kid.length, 43);
  assert.equal(ec.post_quantum, false);

  const okp = await computeJwkThumbprint({
    kty: 'OKP',
    crv: 'Ed25519',
    x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
  });
  assert.equal(okp.kid.length, 43);

  const akp = await computeJwkThumbprint({
    kty: 'AKP',
    alg: 'ML-DSA-65',
    pub: '8J4k7h2Q0w9aP3mN6vL1xZ5cB8tR',
  });
  assert.equal(akp.kty, 'AKP');
  assert.equal(akp.post_quantum, true);
  assert.equal(akp.kid.length, 43);

  for (const forbidden of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv']) {
    await assert.rejects(
      () => computeJwkThumbprint({ kty: 'AKP', alg: 'ML-DSA-65', pub: 'abc', [forbidden]: 'leak' }),
      new RegExp(`Private JWK member "${forbidden}" is forbidden`)
    );
  }

  await assert.rejects(() => computeJwkThumbprint({ kty: 'EC', crv: 'P-256' }), /Unsupported or incomplete/);
});

test('inspectToken covers nested RFC 8693 act chain, DPoP, mTLS, PQC, warnings, and invalid tokens', () => {
  const jwt = makeFakeJwt(
    { alg: 'ML-DSA-65', typ: 'at+jwt', kid: 'test-kid' },
    {
      iss: 'https://auth.acme.com',
      sub: 'usr_ada',
      aud: 'https://mcp.acme.com/billing',
      scope: 'invoices:read',
      exp: 1900000000,
      cnf: { jkt: '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I' },
      act: {
        sub: 'agt_refund_sub',
        kind: 'agent',
        act: { sub: 'agt_triage', kind: 'agent' },
      },
    }
  );
  const out = inspectToken(`DPoP ${jwt}`, 1800000000);
  assert.equal(out.subject_sub, 'usr_ada');
  assert.equal(out.post_quantum, true);
  assert.equal(out.sender_constraint.type, 'dpop');
  assert.equal(out.delegation_act_chain.length, 2);
  assert.equal(out.delegation_act_chain[0].sub, 'agt_refund_sub');
  assert.equal(out.delegation_act_chain[1].sub, 'agt_triage');
  assert.equal(out.expired, false);
  assert.equal(out.warnings.length, 0);

  // mTLS + ML-DSA-87
  const mtlsJwt = makeFakeJwt(
    { alg: 'ML-DSA-87', typ: 'at+jwt' },
    { sub: 'usr_bob', exp: 1900000000, cnf: { 'x5t#S256': 'cert-thumbprint' } }
  );
  const mtlsOut = inspectToken(mtlsJwt, 1800000000);
  assert.equal(mtlsOut.post_quantum, true);
  assert.equal(mtlsOut.sender_constraint.type, 'mtls');
  assert.equal(mtlsOut.warnings.length, 0);

  // Expired bearer without sub + with act triggers all 3 warnings
  const badJwt = makeFakeJwt(
    { alg: 'ES256', typ: 'at+jwt' },
    { exp: 1700000000, act: { sub: 'agt_rogue' } }
  );
  const badOut = inspectToken(`Bearer ${badJwt}`, 1800000000);
  assert.equal(badOut.post_quantum, false);
  assert.equal(badOut.expired, true);
  assert.equal(badOut.sender_constraint.type, 'none (bearer)');
  assert.equal(badOut.warnings.length, 3);

  assert.throws(() => inspectToken('only.two'), /3-segment compact JWS/);
  assert.throws(() => inspectToken(`${Buffer.from('"not-an-object"').toString('base64url')}.e30.sig`), /JSON object/);
});

test('all live HTTP tools (discovery, health, list_agents, register_agent, disable_agent) and security guards', async () => {
  let lastRegisterPayload = null;
  let lastKillPayload = null;
  let lastCookie = null;
  let registerHits = 0;
  let readyStatus = 200;

  const mockServer = http.createServer((req, res) => {
    lastCookie = req.headers.cookie || null;
    if (req.method === 'GET' && req.url === '/.well-known/openid-configuration') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        issuer: 'https://auth.example.com',
        id_token_signing_alg_values_supported: ['ML-DSA-65', 'ML-DSA-87', 'ES256'],
        dpop_signing_alg_values_supported: ['ML-DSA-65', 'ES256'],
        pushed_authorization_request_endpoint: 'https://auth.example.com/oauth/par',
        backchannel_authentication_endpoint: 'https://auth.example.com/oauth/bc-authorize',
      }));
      return;
    }
    if (req.method === 'GET' && req.url === '/.well-known/oauth-authorization-server') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ issuer: 'https://auth.example.com' }));
      return;
    }
    if (req.method === 'GET' && req.url === '/.well-known/oauth-protected-resource') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ resource: 'https://mcp.example.com', authorization_servers: ['https://auth.example.com'] }));
      return;
    }
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }
    if (req.method === 'GET' && req.url === '/readyz') {
      res.writeHead(readyStatus, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ready: readyStatus === 200 }));
      return;
    }
    if (req.method === 'GET' && req.url === '/organizations/current/agents') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify([{ agentId: 'agt-1', name: 'triage-agent', status: 'active' }]));
      return;
    }
    if (req.method === 'POST' && req.url === '/organizations/current/agents') {
      registerHits++;
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        lastRegisterPayload = JSON.parse(body);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ agentId: 'agt-new', status: 'active', ...lastRegisterPayload }));
      });
      return;
    }
    if (req.method === 'POST' && req.url === '/organizations/current/agents/agt-123/disable') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        lastKillPayload = JSON.parse(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ agentId: 'agt-123', status: 'disabled', disabledReason: lastKillPayload.reason }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((r) => mockServer.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${mockServer.address().port}`;
  const prevUrl = process.env.HEKATEKEY_URL;
  const prevSession = process.env.HEKATEKEY_SESSION;
  process.env.HEKATEKEY_URL = baseUrl;
  process.env.HEKATEKEY_SESSION = 'sess-abc';

  try {
    // 1. check_discovery (oidc, oauth, protected-resource)
    const oidc = await handleRpcMessage({
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'check_discovery', arguments: { kind: 'oidc' } },
    });
    assert.equal(oidc.result.isError, false);
    const oidcBody = JSON.parse(oidc.result.content[0].text);
    assert.deepEqual(oidcBody.post_quantum_algs, ['ML-DSA-65', 'ML-DSA-87']);

    const oauth = await handleRpcMessage({
      jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'check_discovery', arguments: { kind: 'oauth' } },
    });
    assert.equal(oauth.result.isError, false);

    const prm = await handleRpcMessage({
      jsonrpc: '2.0', id: 3, method: 'tools/call',
      params: { name: 'check_discovery', arguments: { kind: 'protected-resource' } },
    });
    assert.equal(prm.result.isError, false);
    assert.deepEqual(JSON.parse(prm.result.content[0].text).authorization_servers, ['https://auth.example.com']);

    // 2. check_health (ok & degraded)
    const healthOk = await handleRpcMessage({
      jsonrpc: '2.0', id: 4, method: 'tools/call',
      params: { name: 'check_health', arguments: {} },
    });
    assert.equal(healthOk.result.isError, false);

    readyStatus = 503;
    const healthBad = await handleRpcMessage({
      jsonrpc: '2.0', id: 5, method: 'tools/call',
      params: { name: 'check_health', arguments: {} },
    });
    assert.equal(healthBad.result.isError, true);
    readyStatus = 200;

    // 3. list_agents
    const listed = await handleRpcMessage({
      jsonrpc: '2.0', id: 6, method: 'tools/call',
      params: { name: 'list_agents', arguments: {} },
    });
    assert.equal(listed.result.isError, false);
    assert.equal(lastCookie, 'hekatekey_session=sess-abc');
    assert.equal(JSON.parse(listed.result.content[0].text).body[0].agentId, 'agt-1');

    // 4. register_agent rejects private keys & empty JWKS BEFORE making HTTP request
    const badPriv = await handleRpcMessage({
      jsonrpc: '2.0', id: 7, method: 'tools/call',
      params: {
        name: 'register_agent',
        arguments: {
          name: 'leaky-agent',
          jwks: { keys: [{ kty: 'AKP', alg: 'ML-DSA-65', pub: 'abc', priv: 'secret' }] },
        },
      },
    });
    assert.equal(badPriv.result.isError, true);
    assert.match(badPriv.result.content[0].text, /Private JWK member "priv" is forbidden/);
    assert.equal(registerHits, 0);

    const emptyJwks = await handleRpcMessage({
      jsonrpc: '2.0', id: 8, method: 'tools/call',
      params: { name: 'register_agent', arguments: { name: 'empty-keys', jwks: { keys: [] } } },
    });
    assert.equal(emptyJwks.result.isError, true);
    assert.equal(registerHits, 0);

    // 5. register_agent happy path with optional fields
    const created = await handleRpcMessage({
      jsonrpc: '2.0', id: 9, method: 'tools/call',
      params: {
        name: 'register_agent',
        arguments: {
          name: 'refund-subagent',
          description: 'Handles bounded refunds',
          scopes: ['invoices:read'],
          resources: ['https://mcp.acme.com/billing'],
          jwks: { keys: [{ kty: 'AKP', alg: 'ML-DSA-65', pub: '8J4k7h2Q0w9aP3mN6vL1xZ5cB8tR' }] },
        },
      },
    });
    assert.equal(created.result.isError, false);
    assert.equal(registerHits, 1);
    assert.equal(lastRegisterPayload.name, 'refund-subagent');
    assert.equal(lastRegisterPayload.description, 'Handles bounded refunds');
    assert.equal(lastRegisterPayload.dpopBoundAccessTokens, true);
    assert.equal(lastRegisterPayload.mayActFor, 'sponsor');
    assert.equal('sponsorUserId' in lastRegisterPayload, false);

    // 6. disable_agent happy path + empty agent_id rejection
    const emptyKill = await handleRpcMessage({
      jsonrpc: '2.0', id: 10, method: 'tools/call',
      params: { name: 'disable_agent', arguments: { agent_id: '   ', reason: 'test' } },
    });
    assert.equal(emptyKill.result.isError, true);

    const killed = await handleRpcMessage({
      jsonrpc: '2.0', id: 11, method: 'tools/call',
      params: { name: 'disable_agent', arguments: { agent_id: 'agt-123', reason: 'anomalous refund volume' } },
    });
    assert.equal(killed.result.isError, false);
    assert.equal(lastKillPayload.reason, 'anomalous refund volume');

    // 7. SSRF / non-HTTP URL protocol guard
    const badProto = await handleRpcMessage({
      jsonrpc: '2.0', id: 12, method: 'tools/call',
      params: { name: 'check_health', arguments: { base_url: 'file:///etc/passwd' } },
    });
    assert.equal(badProto.result.isError, true);
    assert.match(badProto.result.content[0].text, /http:\/\/ or https:\/\//);

    // 8. Authenticated tools refuse sending session cookie to any origin other than HEKATEKEY_URL
    const foreignOrigin = await handleRpcMessage({
      jsonrpc: '2.0', id: 13, method: 'tools/call',
      params: { name: 'list_agents', arguments: { base_url: 'https://other.example.com' } },
    });
    assert.equal(foreignOrigin.result.isError, true);
    assert.match(foreignOrigin.result.content[0].text, /configured HEKATEKEY_URL origin/);

    // 9. Private / metadata IPs and URL credentials/query are refused
    const metadataProbe = await handleRpcMessage({
      jsonrpc: '2.0', id: 14, method: 'tools/call',
      params: { name: 'check_discovery', arguments: { base_url: 'http://169.254.169.254' } },
    });
    assert.equal(metadataProbe.result.isError, true);
    assert.match(metadataProbe.result.content[0].text, /private or non-public address/);

    const withCreds = await handleRpcMessage({
      jsonrpc: '2.0', id: 15, method: 'tools/call',
      params: { name: 'check_health', arguments: { base_url: 'https://user:pass@auth.example.com' } },
    });
    assert.equal(withCreds.result.isError, true);
    assert.match(withCreds.result.content[0].text, /credentials, query parameters, or fragments/);

    // 10. Null arguments do not throw unhandled TypeError
    const nullArgs = await handleRpcMessage({
      jsonrpc: '2.0', id: 16, method: 'tools/call',
      params: { name: 'list_agents', arguments: null },
    });
    assert.equal(nullArgs.result.isError, false);

    // 11. inspectToken warns on alg=none, HS256, empty signature, and future nbf
    const noneJwt = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'at+jwt' })).toString('base64url')}.${Buffer.from(JSON.stringify({ sub: 'u1', nbf: 1900000000, exp: 2000000000, cnf: { jkt: 'abc' } })).toString('base64url')}.`;
    const noneOut = inspectToken(noneJwt, 1800000000);
    assert.ok(noneOut.warnings.some((w) => /none/i.test(w)));
    assert.ok(noneOut.warnings.some((w) => /empty JWS signature/i.test(w)));
    assert.ok(noneOut.warnings.some((w) => /not valid before/i.test(w)));

    const hmacJwt = makeFakeJwt({ alg: 'HS256', typ: 'at+jwt' }, { sub: 'u1', exp: 2000000000, cnf: { jkt: 'abc' } });
    const hmacOut = inspectToken(hmacJwt, 1800000000);
    assert.ok(hmacOut.warnings.some((w) => /symmetric HMAC/i.test(w)));

    // 12. computeJwkThumbprint rejects non-string RFC 7638 members
    await assert.rejects(() => computeJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: 123 }), /Unsupported or incomplete/);

    // 13. server.json declares HEKATEKEY_SESSION and HEKATEKEY_MCP_ALLOW_LOOPBACK and matches package.json version
    const pkgJson = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    const srvJson = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'server.json'), 'utf8'));
    assert.equal(srvJson.version, pkgJson.version);
    assert.ok(srvJson.packages[0].environmentVariables.some((v) => v.name === 'HEKATEKEY_SESSION'));
    assert.ok(srvJson.packages[0].environmentVariables.some((v) => v.name === 'HEKATEKEY_MCP_ALLOW_LOOPBACK'));
    assert.ok(!srvJson.packages[0].environmentVariables.some((v) => v.name === 'HEKATEKEY_API_KEY'));

    // 14. Configured private-network HEKATEKEY_URL is allowed; same private IP from another origin is refused
    process.env.HEKATEKEY_URL = 'https://10.0.0.5:8443';
    assert.equal(
      await resolveTargetUrl(undefined, { authenticated: true }),
      'https://10.0.0.5:8443',
    );
    assert.equal(
      await resolveTargetUrl('https://10.0.0.5:8443', { authenticated: false }),
      'https://10.0.0.5:8443',
    );
    process.env.HEKATEKEY_URL = 'https://auth.example.com';
    await assert.rejects(
      () => resolveTargetUrl('https://10.0.0.5:8443', { authenticated: false }),
      /private or non-public address/,
    );
    delete process.env.HEKATEKEY_URL;
    await assert.rejects(
      () => resolveTargetUrl('https://10.0.0.5:8443', { authenticated: false }),
      /private or non-public address/,
    );
  } finally {
    if (prevUrl === undefined) delete process.env.HEKATEKEY_URL; else process.env.HEKATEKEY_URL = prevUrl;
    if (prevSession === undefined) delete process.env.HEKATEKEY_SESSION; else process.env.HEKATEKEY_SESSION = prevSession;
    mockServer.close();
  }
});

test('stdio server works via symlink entrypoint and survives malformed JSON lines', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hekatekey-mcp-test-'));
  const symlinkPath = path.join(tmpDir, 'hekatekey-mcp-link.mjs');
  fs.symlinkSync(BIN, symlinkPath);

  try {
    const child = spawn(process.execPath, [symlinkPath], { stdio: ['pipe', 'pipe', 'pipe'] });
    const responses = [];
    let buf = '';
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split('\n');
      buf = lines.pop();
      for (const l of lines) if (l.trim()) responses.push(JSON.parse(l));
    });

    child.stdin.write('{bad json\n');
    child.stdin.write(JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-06-18', clientInfo: { name: 'symlink-test', version: '1.0' } },
    }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }) + '\n');
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }) + '\n');

    for (let i = 0; i < 40 && responses.length < 4; i++) {
      await new Promise((r) => setTimeout(r, 50));
    }
    child.kill('SIGTERM');

    assert.equal(responses.length, 4);
    assert.equal(responses[0].error.code, -32700);
    assert.equal(responses[1].result.protocolVersion, '2025-06-18');
    assert.equal(responses[1].result.serverInfo.name, 'hekatekey-mcp');
    assert.deepEqual(responses[2].result, {});
    assert.equal(responses[3].result.tools.length, 7);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('resources, prompts, protocol negotiation, and error codes return valid MCP payloads', async () => {
  const initNew = await handleRpcMessage({
    jsonrpc: '2.0', id: 1, method: 'initialize',
    params: { protocolVersion: '2025-11-25' },
  });
  assert.equal(initNew.result.protocolVersion, '2025-11-25');

  const resList = await handleRpcMessage({ jsonrpc: '2.0', id: 10, method: 'resources/list' });
  assert.equal(resList.result.resources.length, 1);

  const resRead = await handleRpcMessage({
    jsonrpc: '2.0', id: 11, method: 'resources/read',
    params: { uri: 'hekatekey://docs/agent-auth-quickstart' },
  });
  assert.match(resRead.result.contents[0].text, /RFC 8693/);

  const resMissing = await handleRpcMessage({
    jsonrpc: '2.0', id: 12, method: 'resources/read',
    params: { uri: 'hekatekey://docs/nope' },
  });
  assert.equal(resMissing.error.code, -32002);

  const promptList = await handleRpcMessage({ jsonrpc: '2.0', id: 13, method: 'prompts/list' });
  assert.equal(promptList.result.prompts[0].name, 'audit_agent_token');

  const promptGet = await handleRpcMessage({
    jsonrpc: '2.0', id: 14, method: 'prompts/get',
    params: { name: 'audit_agent_token', arguments: { token: 'a.b.c' } },
  });
  assert.match(promptGet.result.messages[0].content.text, /a\.b\.c/);

  const unknownMethod = await handleRpcMessage({ jsonrpc: '2.0', id: 15, method: 'foo/bar' });
  assert.equal(unknownMethod.error.code, -32601);

  const unknownTool = await handleRpcMessage({
    jsonrpc: '2.0', id: 16, method: 'tools/call',
    params: { name: 'does_not_exist', arguments: {} },
  });
  assert.equal(unknownTool.error.code, -32602);
});
