import assert from 'node:assert/strict';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import express from 'express';
import { isLoopback, parseTrustedProxies, resolveTrustedProxies } from '../config.js';

test('trusted proxies are IP addresses and CIDR ranges', () => {
  assert.deepEqual(parseTrustedProxies(''), []);
  assert.deepEqual(parseTrustedProxies(' 10.213.47.1, 192.0.2.0/24,2001:db8::/64 '), [
    '10.213.47.1',
    '192.0.2.0/24',
    '2001:db8::/64',
  ]);
});

test('anything else in the trusted proxies is refused', () => {
  for (const value of [
    'true',
    '1',
    'loopback',
    'uniquelocal',
    'proxy.example',
    '10.0.0.1,',
    '10.0.0.1 10.0.0.2',
    '10.0.0.0/33',
    '10.0.0.0/',
    '10.0.0.0/8/8',
    '10.0.0.0/255.0.0.0',
    '0.0.0.0/0',
    '::/0',
    '2001:db8::/129',
    'fe80::1%eth0',
  ]) {
    assert.throws(() => parseTrustedProxies(value), /ROBIN_TOOLS_TRUSTED_PROXIES/, value);
  }
});

test('the default trusts the gateway only while the port is published on loopback', () => {
  for (const bind of ['127.0.0.1', '127.0.0.53', '::1', '[::1]', '']) {
    assert.deepEqual(resolveTrustedProxies('default', bind, '10.213.47.1'), ['10.213.47.1'], bind);
  }
  for (const bind of ['0.0.0.0', '::', '192.0.2.10', '10.213.47.1', '2001:db8::1', '1270.0.0.1']) {
    assert.deepEqual(resolveTrustedProxies('default', bind, '10.213.47.1'), [], bind);
  }
  assert.deepEqual(resolveTrustedProxies('default', '127.0.0.1', ''), []);
  assert.equal(isLoopback('127.0.0.1'), true);
  assert.equal(isLoopback('0.0.0.0'), false);
});

test('a value the owner set stands on any published address', () => {
  assert.deepEqual(resolveTrustedProxies('10.213.47.1', '0.0.0.0', '10.213.47.1'), ['10.213.47.1']);
  assert.deepEqual(resolveTrustedProxies('192.0.2.0/24', '127.0.0.1', '10.213.47.1'), [
    '192.0.2.0/24',
  ]);
  assert.deepEqual(resolveTrustedProxies('', '127.0.0.1', '10.213.47.1'), []);
  assert.throws(
    () => resolveTrustedProxies('default,10.0.0.1', '127.0.0.1', '10.213.47.1'),
    /ROBIN_TOOLS_TRUSTED_PROXIES/
  );
  assert.throws(
    () => resolveTrustedProxies('default', '127.0.0.1', 'gateway'),
    /ROBIN_TOOLS_TRUSTED_PROXIES/
  );
});

test('Express accepts every form and names the client behind the proxy only', async () => {
  const app = express();
  // Loopback is left out, so this test's own connection is an untrusted one.
  app.set('trust proxy', parseTrustedProxies('10.213.47.1,192.0.2.0/24,2001:db8::/64'));
  app.get('/', (req, res) => res.send(req.ip));
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const ip = async () => {
    const { port } = server.address() as AddressInfo;
    const response = await fetch(`http://127.0.0.1:${port}/`, {
      headers: { 'x-forwarded-for': '198.51.100.7, 10.213.47.1', connection: 'close' },
    });
    return response.text();
  };
  try {
    assert.equal(await ip(), '127.0.0.1');
    app.set('trust proxy', ['loopback', ...parseTrustedProxies('10.213.47.1')]);
    assert.equal(await ip(), '198.51.100.7');
  } finally {
    server.close();
  }
});
