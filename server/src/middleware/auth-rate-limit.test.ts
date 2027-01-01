import assert from 'node:assert/strict';
import test from 'node:test';
import bcrypt from 'bcryptjs';

// Module mocking / env vars must be set before config.js (and anything that
// imports it) is loaded, so this runs before the dynamic import below.
process.env.MODULE_PROXY_SECRET = 'test-secret';
process.env.NODE_ENV = 'test';
process.env.DEPLOYMENT_MODE = 'standalone';
process.env.ROBIN_TOOLS_AUTH_MODE = 'basic';
process.env.ROBIN_TOOLS_AUTH_USERNAME = 'admin';
process.env.ROBIN_TOOLS_AUTH_PASSWORD_HASH = bcrypt.hashSync('correct-horse-battery-staple', 10);

const { requireAuth, failedLoginClientCount, loginClientKey } = await import('./auth.js');

interface FakeResponse {
  statusCode: number | null;
  headers: Record<string, string>;
  body: unknown;
  set(name: string, value: string): FakeResponse;
  status(code: number): FakeResponse;
  json(payload: unknown): FakeResponse;
}

function fakeResponse(): FakeResponse {
  const res: FakeResponse = {
    statusCode: null,
    headers: {},
    body: undefined,
    set(name, value) {
      res.headers[name] = value;
      return res;
    },
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(payload) {
      res.body = payload;
      return res;
    },
  };
  return res;
}

function fakeRequest(
  ip: string,
  headers: Record<string, string> = {}
): { ip: string; header: (name: string) => string | undefined; moduleAdmin?: unknown } {
  const lower = Object.fromEntries(
    Object.entries(headers).map(([key, value]) => [key.toLowerCase(), value])
  );
  return { ip, header: (name: string) => lower[name.toLowerCase()] };
}

function basicAuthHeader(username: string, password: string): string {
  return `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
}

function attempt(ip: string, password: string): FakeResponse {
  const req = fakeRequest(ip, { authorization: basicAuthHeader('admin', password) });
  const res = fakeResponse();
  requireAuth(req as never, res as never, () => {});
  return res;
}

test('standalone basic auth locks out an IP after repeated failed attempts', () => {
  const ip = '203.0.113.10';
  let lastRes: FakeResponse | undefined;
  for (let i = 0; i < 10; i += 1) {
    lastRes = attempt(ip, 'wrong-password');
    assert.equal(lastRes.statusCode, 401);
  }

  // 11th attempt within the window is locked out even with correct
  // credentials, because brute-force protection blocks by source IP, not by
  // whether the guessed password happens to be right.
  const lockedRes = attempt(ip, 'correct-horse-battery-staple');
  assert.equal(lockedRes.statusCode, 429);
  assert.ok(lockedRes.headers['Retry-After']);
});

test('standalone basic auth does not lock out unrelated IPs', () => {
  const attackerIp = '203.0.113.20';
  for (let i = 0; i < 10; i += 1) {
    attempt(attackerIp, 'wrong-password');
  }

  const otherIp = '198.51.100.5';
  const res = attempt(otherIp, 'correct-horse-battery-staple');
  assert.equal(res.statusCode, null);
});

test('a successful login clears prior failed attempts for that IP', () => {
  const ip = '203.0.113.30';
  for (let i = 0; i < 5; i += 1) {
    const res = attempt(ip, 'wrong-password');
    assert.equal(res.statusCode, 401);
  }

  const successRes = attempt(ip, 'correct-horse-battery-staple');
  assert.equal(successRes.statusCode, null);

  // Failures reset after success, so this single follow-up failure should
  // not trigger lockout.
  const followUp = attempt(ip, 'wrong-password');
  assert.equal(followUp.statusCode, 401);
});

test('requests without credentials are not failed logins', () => {
  const ip = '203.0.113.40';
  for (let i = 0; i < 20; i += 1) {
    const res = fakeResponse();
    requireAuth(fakeRequest(ip) as never, res as never, () => {});
    assert.equal(res.statusCode, 401);
    assert.ok(res.headers['WWW-Authenticate']);
  }

  assert.equal(attempt(ip, 'correct-horse-battery-staple').statusCode, null);
});

test('an IPv6 client is locked out by its /64 network', () => {
  for (let i = 0; i < 10; i += 1) {
    assert.equal(
      attempt(`2001:db8:1:2::${(i + 1).toString(16)}`, 'wrong-password').statusCode,
      401
    );
  }

  // Another address of the same network is the same client.
  assert.equal(attempt('2001:db8:1:2:ffff::1', 'correct-horse-battery-staple').statusCode, 429);
  assert.equal(attempt('2001:db8:1:3::1', 'correct-horse-battery-staple').statusCode, null);
});

test('failed logins are counted per IPv4 address and per IPv6 /64 network', () => {
  assert.equal(loginClientKey('203.0.113.10'), '203.0.113.10');
  assert.equal(loginClientKey('::ffff:203.0.113.10'), '203.0.113.10');
  assert.equal(loginClientKey('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(loginClientKey('2001:DB8:1:2::1'), '2001:db8:1:2::/64');
  assert.equal(loginClientKey('unknown'), 'unknown');
});

test('clients that never return are forgotten once their window has ended', (t) => {
  // An unknown scheme is a failed login that costs no password check.
  const fail = (ip: string) =>
    requireAuth(
      fakeRequest(ip, { authorization: 'Bearer token' }) as never,
      fakeResponse() as never,
      () => {}
    );
  // An hour on, the failed logins of the tests above have expired as well.
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 60 * 60_000 });
  for (let i = 0; i < 50; i += 1) {
    fail(`192.0.2.${i + 1}`);
  }
  assert.equal(failedLoginClientCount(), 50);

  // The next failed login after the window, of anyone, removes them.
  t.mock.timers.tick(15 * 60_000 + 1);
  fail('198.51.100.77');
  assert.equal(failedLoginClientCount(), 1);
});
