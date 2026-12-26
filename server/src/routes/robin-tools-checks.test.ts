import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import { once } from 'node:events';
import type { Server } from 'node:http';
import net, { type AddressInfo } from 'node:net';
import test, { after, afterEach, before, beforeEach, mock } from 'node:test';
import express from 'express';

// Module mocking must happen before the router (and anything it imports) is
// loaded, so these env vars and mock.module() calls run first. Standalone mode
// without a login keeps the requests short.
process.env.MODULE_PROXY_SECRET = 'test-secret';
process.env.NODE_ENV = 'test';
process.env.DEPLOYMENT_MODE = 'standalone';
process.env.ROBIN_TOOLS_AUTH_MODE = 'none';

let stored: unknown[] = [];
mock.module('../db/connection.js', {
  namedExports: {
    query: async (text: string, params: unknown[]) => {
      if (!text.startsWith('INSERT INTO robin_tools_module.check_history')) {
        return { rows: [], rowCount: 0 };
      }
      stored = params;
      return { rows: [{ id: 1, result_json: JSON.parse(String(params[9])) }], rowCount: 1 };
    },
  },
});

const {
  default: router,
  connectTls,
  parseMessageInput,
  upgradeTls,
} = await import('./robin-tools.js');

let server: Server;
let txt: Record<string, string> = {};
let txtLookups: string[] = [];

const missing = () => Promise.reject(Object.assign(new Error('missing'), { code: 'ENOTFOUND' }));

before(async () => {
  const app = express();
  app.use(express.json({ limit: '512kb' }));
  app.use(router);
  server = app.listen(0);
  await once(server, 'listening');
});

after(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

beforeEach(() => {
  txt = {};
  txtLookups = [];
  stored = [];
  mock.method(dns, 'resolveTxt', (name: string) => {
    txtLookups.push(name);
    return txt[name] ? Promise.resolve([[txt[name]]]) : missing();
  });
  mock.method(dns, 'lookup', missing);
  mock.method(dns, 'resolveMx', missing);
  mock.method(dns, 'resolve4', missing);
  mock.method(dns, 'resolve6', missing);
  mock.method(dns.Resolver.prototype, 'resolve4', missing);
});

afterEach(() => mock.restoreAll());

async function post(path: string, body: unknown) {
  const response = await fetch(
    `http://127.0.0.1:${(server.address() as AddressInfo).port}${path}`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    }
  );
  return { status: response.status, body: (await response.json()) as { data: never } };
}

type Result = {
  status: string;
  summary: string;
  records: Array<{ key: string; value: string | null; explanation: string }>;
  findings: Array<{ code: string }>;
  meta?: Record<string, unknown>;
};

test('hostile message text is analysed in linear time', () => {
  // The previous pattern needed minutes for the first of these.
  for (const text of [
    'a.'.repeat(100_000),
    `${'a.'.repeat(99_999)}1`,
    'a-'.repeat(100_000),
    `${'a-'.repeat(31)}a.`.repeat(3_125),
    'a:\n'.repeat(66_666),
    `a: b\n${' c\n'.repeat(60_000)}`,
    `x${'\n \r'.repeat(66_000)}`,
    `${'a:'.repeat(99_999)}g`,
    'a@a.'.repeat(50_000),
  ]) {
    const startedAt = performance.now();
    parseMessageInput('raw', text);
    const elapsed = performance.now() - startedAt;
    assert.ok(elapsed < 5_000, `${JSON.stringify(text.slice(0, 8))} took ${elapsed}ms`);
  }
});

test('a normal message still yields its domains, headers and signatures', () => {
  const parsed = parseMessageInput(
    'raw',
    [
      'Received: from mx-1.sender.example (mx-1.sender.example [192.0.2.1])',
      '\tby in.example.net; Fri, 25 Dec 2026 10:00:00 +0000',
      'Received: from [192.0.2.2]',
      'From: Pat <pat@sender.example>',
      'DKIM-Signature: v=1; a=rsa-sha256; d=Mail.sender.example; s=key1;',
      '',
      'See https://www.shop.example/a.html and _dmarc.other.example, bad-.example or 1.2.3.',
    ].join('\r\n')
  );

  assert.equal(parsed.domain, 'sender.example');
  assert.deepEqual(parsed.headers.get('received'), [
    'from mx-1.sender.example (mx-1.sender.example [192.0.2.1]) by in.example.net; Fri, 25 Dec 2026 10:00:00 +0000',
    'from [192.0.2.2]',
  ]);
  assert.deepEqual(parsed.ips, ['192.0.2.1', '192.0.2.2']);
  assert.deepEqual(parsed.dkimSelectors, [
    { selector: 'key1', domain: 'Mail.sender.example', algorithm: 'rsa-sha256' },
  ]);
  assert.deepEqual(parsed.domains, [
    'sender.example',
    'www.shop.example',
    'mx-1.sender.example',
    'in.example.net',
    'mail.sender.example',
    'a.html',
    'other.example',
  ]);
});

test('a message with many DKIM signatures starts a bounded number of lookups', async () => {
  const value = `From: a@many.example\n${Array.from(
    { length: 500 },
    (_, index) => `DKIM-Signature: v=1; d=many.example; s=sel${index}`
  ).join('\n')}\n`;
  const { status, body } = await post('/mail-tests/message-analysis/run', { value });

  assert.equal(status, 200);
  const examined = new Set(txtLookups.filter((name) => name.startsWith('sel')));
  assert.equal(examined.size, 20);
  const { result } = body.data as { result: Result };
  assert.match(
    result.records.find((record) => record.key === 'dkim-selectors')!.explanation,
    /first 20 of 500 signatures/
  );
});

test('history keeps the findings of a message analysis, not the message', async () => {
  const value = 'From: a@history.example\nSubject: private-subject-line\n\nprivate-body-text\n';
  const { body } = await post('/mail-tests/message-analysis/run', { value });
  const { result, historyEntry } = body.data as {
    result: Result;
    historyEntry: { result: Result };
  };

  assert.ok(result.records.some((record) => record.key === 'headers'));
  const saved = String(stored[9]);
  assert.ok(!saved.includes('private-subject-line'));
  assert.ok(!saved.includes('private-body-text'));
  assert.deepEqual(historyEntry.result.findings, result.findings);
  assert.ok(result.findings.length > 0);
  assert.deepEqual(
    historyEntry.result.records.map((record) => record.key),
    result.records.map((record) => record.key).filter((key) => key !== 'headers')
  );
});

test('a repeated check asks DNS again when refresh is set', async () => {
  const run = async (refresh?: boolean) => {
    const { body } = await post('/checks/run', {
      toolKind: 'dmarc',
      targetType: 'domain',
      targetValue: 'repeat.example',
      refresh,
    });
    return (body.data as { result: Result }).result.status;
  };
  assert.equal(await run(), 'fail');
  txt['_dmarc.repeat.example'] = 'v=DMARC1; p=none';
  assert.equal(await run(), 'fail');
  assert.equal(await run(true), 'pass');
  assert.equal(await run(), 'pass');
});

test('MTA-STS does not pass on the DNS record alone', async () => {
  txt['_mta-sts.record.example'] = 'v=STSv1; id=1';
  const { body } = await post('/checks/run', {
    toolKind: 'mta-sts',
    targetType: 'domain',
    targetValue: 'record.example',
  });
  const { result } = body.data as { result: Result };
  assert.equal(result.status, 'fail');
  assert.deepEqual(
    result.findings.map((finding) => finding.code),
    ['mta_sts_broken']
  );

  const bulk = await post('/domains/bulk-check', { domains: ['record.example'] });
  const { results } = bulk.body.data as { results: Array<{ checks: { mtaSts: boolean } }> };
  assert.equal(results[0].checks.mtaSts, false);
});

test('MTA-STS does not pass with an unusable DNS record', async () => {
  for (const record of ['v=STSv1;', 'v=STSv1; id=not-valid']) {
    txt['_mta-sts.unusable.example'] = record;
    const { body } = await post('/checks/run', {
      toolKind: 'mta-sts',
      targetType: 'domain',
      targetValue: 'unusable.example',
      refresh: true,
    });
    const { result } = body.data as { result: Result & { findings: Array<{ detail: string }> } };
    assert.equal(result.status, 'fail');
    assert.match(result.findings[0].detail, /exactly one/);
  }
});

for (const [name, connect] of Object.entries({
  connectTls: (port: number) => connectTls('127.0.0.1', '127.0.0.1', port, 100),
  upgradeTls: async (port: number) => {
    const socket = net.connect(port, '127.0.0.1');
    await once(socket, 'connect');
    return upgradeTls(socket, '127.0.0.1', port, 100);
  },
})) {
  test(`${name} closes its socket when the handshake times out`, async () => {
    // Accepts the connection and never answers.
    const silent = net.createServer();
    silent.listen(0, '127.0.0.1');
    await once(silent, 'listening');
    try {
      const accepted = once(silent, 'connection');
      const attempt = assert.rejects(
        connect((silent.address() as AddressInfo).port),
        /timed out after 100ms/
      );
      const [peer] = (await accepted) as [net.Socket];
      const closed = new Promise((resolve) => peer.once('close', resolve));
      peer.on('error', () => {});
      peer.resume();
      await attempt;
      await closed;
    } finally {
      silent.close();
    }
  });
}

test('every spelling of a rate-limited path counts towards the same limit', async () => {
  // The other tests in this file run as the same administrator, so count from
  // whatever they used up: 120 more requests always reach the limit.
  const paths = ['/checks/run/', '/CHECKS/run', '/Checks/Run/'];
  const statuses: number[] = [];
  for (let index = 0; index < 121; index += 1) {
    statuses.push((await post(paths[index % paths.length], {})).status);
  }
  assert.equal(statuses[0], 400);
  assert.equal(statuses.at(-1), 429);
});
