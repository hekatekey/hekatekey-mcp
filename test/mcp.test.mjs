import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { computeJwkThumbprint, inspectToken, handleRpcMessage } from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(__dirname, '..', 'src', 'index.mjs');

function makeFakeJwt(header, payload) {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const s = Buffer.alloc(64, 0xaa).toString('base64url');
  return `${h}.${p}.${s}`;
}

test('computeJwkThumbprint supports post-quantum AKP and rejects private keys', async () => {
  const akp = await computeJwkThumbprint({
    kty: 'AKP',
    alg: 'ML-DSA-65',
    pub: '8J4k7h2Q0w9aP3mN6vL1xZ5cB8tR',
  });
  assert.equal(akp.kty, 'AKP');
  assert.equal(akp.post_quantum, true);
  assert.equal(akp.kid.length, 43);

  await assert.rejects(
    () => computeJwkThumbprint({ kty: 'AKP', alg: 'ML-DSA-65', pub: 'abc', priv: 'leak' }),
    /Private JWK member "priv" is forbidden/
  );
});

test('inspectToken extracts nested RFC 8693 act chain, DPoP binding, and ML-DSA-65', () => {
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
});

test('stdio JSON-RPC initialize, tools/list, and live mock kill-switch call', async () => {
  let receivedKillBody = null;
  let receivedCookie = null;
  const mockServer = http.createServer((req, res) => {
    receivedCookie = req.headers.cookie || null;
    if (req.method === 'POST' && req.url === '/organizations/current/agents/agt-123/disable') {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        receivedKillBody = JSON.parse(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ agentId: 'agt-123', status: 'disabled', disabledReason: receivedKillBody.reason }));
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((r) => mockServer.listen(0, '127.0.0.1', r));
  const port = mockServer.address().port;

  try {
    const child = spawn(process.execPath, [BIN], {
      env: { ...process.env, HEKATEKEY_URL: `http://127.0.0.1:${port}`, HEKATEKEY_SESSION: 'sess-xyz' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const responses = [];
    let buf = '';
    child.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split('\n');
      buf = lines.pop();
      for (const l of lines) if (l.trim()) responses.push(JSON.parse(l));
    });

    const send = (obj) => child.stdin.write(JSON.stringify(obj) + '\n');
    send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', clientInfo: { name: 'test', version: '1.0' } } });
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    send({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'disable_agent', arguments: { agent_id: 'agt-123', reason: 'anomalous refund volume' } },
    });

    for (let i = 0; i < 40 && responses.length < 3; i++) {
      await new Promise((r) => setTimeout(r, 50));
    }
    child.kill('SIGTERM');

    assert.equal(responses.length, 3);
    assert.equal(responses[0].result.serverInfo.name, 'hekatekey-mcp');
    assert.equal(responses[1].result.tools.length, 7);
    const killResult = JSON.parse(responses[2].result.content[0].text);
    assert.equal(killResult.status, 200);
    assert.equal(killResult.body.status, 'disabled');
    assert.equal(receivedKillBody.reason, 'anomalous refund volume');
    assert.equal(receivedCookie, 'hekatekey_session=sess-xyz');
  } finally {
    mockServer.close();
  }
});

test('resources and prompts handlers return valid MCP payloads', async () => {
  const resList = await handleRpcMessage({ jsonrpc: '2.0', id: 10, method: 'resources/list' });
  assert.equal(resList.result.resources.length, 1);
  const resRead = await handleRpcMessage({
    jsonrpc: '2.0',
    id: 11,
    method: 'resources/read',
    params: { uri: 'hekatekey://docs/agent-auth-quickstart' },
  });
  assert.match(resRead.result.contents[0].text, /RFC 8693/);
  const promptList = await handleRpcMessage({ jsonrpc: '2.0', id: 12, method: 'prompts/list' });
  assert.equal(promptList.result.prompts[0].name, 'audit_agent_token');
});
