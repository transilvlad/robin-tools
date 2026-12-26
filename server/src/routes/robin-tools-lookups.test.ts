import assert from 'node:assert/strict';
import dns from 'node:dns/promises';
import { once } from 'node:events';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { setImmediate as nextTurn } from 'node:timers/promises';
import test, { after, afterEach, before, beforeEach, mock } from 'node:test';
import express, { type NextFunction, type Request, type Response } from 'express';

// Module mocking must happen before the router (and anything it imports) is
// loaded. The signed-in user comes from a header, so tests can use several.
process.env.MODULE_PROXY_SECRET = 'test-secret';
process.env.NODE_ENV = 'test';
process.env.DEPLOYMENT_MODE = 'standalone';
process.env.ROBIN_TOOLS_AUTH_MODE = 'none';

mock.module('../middleware/auth.js', {
  namedExports: {
    requireAuth: (req: Request, _res: Response, next: NextFunction) => {
      const adminId = Number(req.header('x-test-admin'));
      req.moduleAdmin = { adminId, name: 'Test', email: 'test@example.com', role: 'editor' };
      next();
    },
  },
});

let saved: Array<{ status: unknown; findings: unknown[] }> = [];
let settings: unknown = null;
mock.module('../db/connection.js', {
  namedExports: {
    query: async (text: string, params: unknown[]) => {
      if (text.startsWith('INSERT INTO robin_tools_module.check_history')) {
        const result = JSON.parse(String(params[9])) as (typeof saved)[number];
        saved.push(result);
        return { rows: [{ id: saved.length, result_json: result }], rowCount: 1 };
      }
      return { rows: settings ? [{ value_json: settings }] : [], rowCount: 0 };
    },
  },
});

const { default: router } = await import('./robin-tools.js');

let server: Server;
let closedRequests = 0;
let zone: Record<string, unknown[]> = {};
/** Decides per lookup: false answers from the zone. */
let failure: (name: string, type: string) => Promise<never> | false = () => false;

const timeout = () =>
  Promise.reject(Object.assign(new Error('query timed out'), { code: 'ETIMEOUT' }));

function answer(type: string, name: string): Promise<never> {
  const failed = failure(name, type);
  if (failed) return failed;
  const records = zone[`${type} ${name}`];
  return records
    ? Promise.resolve(records as never)
    : Promise.reject(Object.assign(new Error(`query ${name}`), { code: 'ENOTFOUND' }));
}

before(async () => {
  const app = express();
  app.use((_req, res, next) => {
    res.once('close', () => (closedRequests += 1));
    next();
  });
  app.use(express.json());
  app.use(router);
  server = app.listen(0);
  await once(server, 'listening');
});

after(async () => {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
});

beforeEach(() => {
  zone = {};
  saved = [];
  settings = null;
  closedRequests = 0;
  failure = () => false;
  for (const [method, type] of [
    ['resolveTxt', 'TXT'],
    ['resolveMx', 'MX'],
    ['resolve4', 'A'],
    ['resolve6', 'AAAA'],
    ['resolveSrv', 'SRV'],
    ['reverse', 'PTR'],
    ['lookup', 'lookup'],
  ] as const) {
    mock.method(dns, method, ((name: string) => answer(type, name)) as never);
  }
  const resolver = dns.Resolver.prototype;
  mock.method(resolver, 'reverse', (ip: string) => answer('PTR', ip));
  mock.method(resolver, 'resolveTxt', (name: string) => answer('TXT', name));
  mock.method(resolver, 'resolve4', function (this: dns.Resolver, name: string) {
    // The confirming resolver of the settings below asks under its own name.
    return answer('A', this.getServers().includes('192.0.2.53') ? `confirm ${name}` : name);
  });
});

afterEach(() => {
  mock.timers.reset();
  mock.restoreAll();
});

type Result = {
  status: string;
  summary: string;
  findings: Array<{ code: string }>;
  records: Array<{ key: string; value: string | null; ok: boolean | null; explanation: string }>;
};
type Answer = { result: Result; historyEntry: unknown };

async function post<T>(adminId: number, path: string, body: unknown, signal?: AbortSignal) {
  const response = await fetch(
    `http://127.0.0.1:${(server.address() as AddressInfo).port}${path}`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-test-admin': String(adminId) },
      body: JSON.stringify(body),
      signal,
    }
  );
  assert.equal(response.status, 200);
  return ((await response.json()) as { data: T }).data;
}

async function until(condition: () => boolean) {
  while (!condition()) await nextTurn();
}

async function settle() {
  for (let turn = 0; turn < 50; turn += 1) await nextTurn();
}

test('two bulk checks of dead domains neither delay nor falsify another user', async (t) => {
  // Time stands still, so no lookup times out until the test says so.
  mock.timers.enable({ apis: ['setTimeout'] });
  t.after(() => mock.timers.reset());
  let deadLookups = 0;
  failure = (name, type) => {
    if (!name.includes('dead')) return false;
    // The A and AAAA queries for a policy host run together as one lookup.
    if (type !== 'AAAA') deadLookups += 1;
    return new Promise<never>(() => {});
  };
  zone = {
    'TXT healthy.example': [['v=spf1 ip4:192.0.2.1 -all']],
    'TXT _dmarc.healthy.example': [['v=DMARC1; p=reject']],
  };

  const leaving = new AbortController();
  const bulk = [1, 2].map((request) =>
    post(
      101,
      '/domains/bulk-check',
      { domains: Array.from({ length: 100 }, (_, index) => `dead${index}.r${request}.example`) },
      leaving.signal
    ).catch((error: Error) => error.name)
  );
  await until(() => deadLookups >= 60);
  await settle();
  assert.equal(deadLookups, 60, 'one user has a bounded number of lookups in flight');

  for (const toolKind of ['spf', 'dmarc']) {
    const { result, historyEntry } = await post<Answer>(102, '/checks/run', {
      toolKind,
      targetType: 'domain',
      targetValue: 'healthy.example',
      refresh: true,
    });
    assert.equal(result.status, 'pass', result.summary);
    assert.ok(historyEntry);
  }
  assert.equal(deadLookups, 60, 'the other user did not have to wait for a timeout');
  assert.deepEqual(
    saved.map(({ status }) => status),
    ['pass', 'pass']
  );

  const closed = closedRequests;
  leaving.abort();
  assert.deepEqual(await Promise.all(bulk), ['AbortError', 'AbortError']);
  await until(() => closedRequests === closed + 2);
  mock.timers.tick(3_000);
  await settle();
  assert.equal(deadLookups, 60, 'waiting lookups are dropped when their request ends');
});

const domainTools = ['mx', 'spf', 'dmarc', 'dkim', 'mta-sts', 'tlsrpt', 'dane', 'bimi', 'a', 'srv'];
for (const [toolKind, targetType, targetValue] of [
  ...domainTools.map((tool) => [tool, 'domain', `${tool}.unanswered.example`]),
  ['fcrdns', 'ip', '192.0.2.10'],
  ['ptr', 'ip', '192.0.2.11'],
  ['rbl', 'ip', '192.0.2.12'],
  ['dbl', 'domain', 'dbl.unanswered.example'],
  ['mail-server-test', 'domain', 'host.unanswered.example'],
]) {
  test(`a failed lookup makes the ${toolKind} check an error, not a finding`, async () => {
    const run = () => post<Answer>(103, '/checks/run', { toolKind, targetType, targetValue });
    failure = timeout;
    const failed = await run();
    assert.equal(failed.result.status, 'error');
    assert.match(failed.result.summary, /could not be checked/);
    assert.match(failed.result.records[0].value ?? '', /timed out/);
    assert.deepEqual(failed.result.findings, []);
    assert.equal(failed.historyEntry, null);
    assert.deepEqual(saved, []);

    // Not cached: the next check without `refresh` sees the real answer.
    failure = () => false;
    const answered = await run();
    assert.doesNotMatch(answered.result.summary, /could not be checked/);
    assert.ok(answered.historyEntry);
    assert.equal(saved.length, 1);
  });
}

test('bulk checks report failed lookups per target', async () => {
  failure = (name) => (name.includes('dead') || name === '192.0.2.20' ? timeout() : false);
  type Domains = {
    results: Array<{
      checks: Record<string, boolean | null>;
      issues: Array<{ code: string }>;
      unchecked: Record<string, string>;
    }>;
  };
  const [dead, empty] = (
    await post<Domains>(104, '/domains/bulk-check', {
      domains: ['dead.example', 'empty.example'],
      selector: 'key1',
    })
  ).results;
  assert.deepEqual([...new Set(Object.values(dead.checks))], [null]);
  assert.deepEqual(dead.issues, []);
  assert.deepEqual(Object.keys(dead.unchecked).sort(), [
    'bimi',
    'dane',
    'dkim',
    'dmarc',
    'mta-sts',
    'mx',
    'spf',
    'tlsrpt',
  ]);
  assert.deepEqual([...new Set(Object.values(empty.checks))], [false]);
  assert.deepEqual(empty.unchecked, {});
  assert.equal(empty.issues.length, 4);

  const { results } = await post<{ results: Array<{ issues: unknown[]; unchecked: unknown }> }>(
    104,
    '/ips/bulk-check',
    { ips: ['192.0.2.20', '192.0.2.21'] }
  );
  assert.deepEqual(results[0].issues, []);
  assert.match(String(results[0].unchecked), /timed out/);
  assert.equal(results[1].issues.length, 1);
  assert.equal(results[1].unchecked, null);
});

test('a message analysis with failed lookups says so and is not saved', async () => {
  const value =
    'From: a@analysis.example\nDKIM-Signature: v=1; d=analysis.example; s=key1\n' +
    'Received: from x [192.0.2.30]\n\nbody';
  failure = timeout;
  const { result, historyEntry } = await post<Answer>(105, '/mail-tests/message-analysis/run', {
    value,
  });
  assert.equal(historyEntry, null);
  assert.deepEqual(saved, []);
  assert.notEqual(result.status, 'pass');
  assert.deepEqual(
    result.findings.filter(({ code }) => /mx_|spf_|dmarc_missing|dkim_missing|listed/.test(code)),
    []
  );
  const unchecked = result.records.find(({ key }) => key === 'unchecked')?.value ?? '';
  for (const check of ['MX of', 'SPF of', 'DKIM selector key1', 'RBL:', 'DBL:']) {
    assert.ok(unchecked.includes(check), check);
  }
});

test('a blocklist that does not answer is neither clear nor listed', async () => {
  const provider = (id: string) => ({ id, zone: `${id}.example`, label: id, enabled: true });
  settings = {
    rblProviders: [provider('up'), provider('down')],
    dblProviders: [],
    resolvers: [],
    confirmResolvers: ['192.0.2.53'],
    timeoutMs: 5000,
    concurrency: 2,
    serverPorts: [25],
  };
  const run = async () =>
    (await post<Answer>(106, '/reputation/rbl/run', { targets: ['192.0.2.40'] })).result;

  failure = (name) => (name.endsWith('down.example') ? timeout() : false);
  const partial = await run();
  assert.equal(partial.status, 'warning');
  assert.match(partial.summary, /across 1 lookups\. 1 of 2 lookups could not be checked/);
  assert.match(partial.records[1].value ?? '', /A: could not be checked/);

  // The primary resolver sees a listing, and the confirming one does not answer.
  zone['A 40.2.0.192.up.example'] = ['127.0.0.2'];
  failure = (name) => (name.startsWith('confirm ') || name.includes('down') ? timeout() : false);
  const unconfirmed = await run();
  assert.equal(unconfirmed.status, 'error');
  assert.match(unconfirmed.records[0].value ?? '', /could not be confirmed/);
});

test('the SPF check of an IP evaluates exists, ptr and macros', async () => {
  zone = {
    'TXT exists.example': [['v=spf1 exists:%{ir}.%{v}.allow.%{d} -all']],
    'A 7.2.0.192.in-addr.allow.exists.example': ['127.0.0.2'],
    'TXT ptr.example': [['v=spf1 ptr -all']],
    'PTR 192.0.2.7': ['forged.ptr.example', 'mail.ptr.example.'],
    'A mail.ptr.example': ['192.0.2.7'],
    'PTR 192.0.2.8': ['forged.ptr.example', 'notptr.example'],
    'A notptr.example': ['192.0.2.8'],
    'TXT include.example': [['v=spf1 include:%{i}.senders.example -all']],
    'TXT 192.0.2.7.senders.example': [['v=spf1 ip4:192.0.2.7 -all']],
    'TXT 192.0.2.8.senders.example': [['v=spf1 -all']],
    'TXT sender.example': [['v=spf1 ip4:192.0.2.7 exists:%{l}.users.example -all']],
  };
  const check = async (domain: string, focusIp?: string) => {
    const { result } = await post<Answer>(108, '/checks/run', {
      toolKind: 'spf',
      targetType: 'domain',
      targetValue: domain,
      focusIp,
    });
    return [result.status, ...result.findings.map(({ code }) => code)];
  };
  for (const domain of ['exists.example', 'ptr.example', 'include.example']) {
    assert.deepEqual(await check(domain, '192.0.2.7'), ['pass'], domain);
    assert.deepEqual(
      await check(domain, '192.0.2.8'),
      ['warning', 'spf_missing_for_ip'],
      `${domain} does not cover the other IP`
    );
    assert.deepEqual(await check(domain), ['pass'], `${domain} without an IP`);
  }

  // The answer for another IP depends on the sender address, which a check does not have.
  assert.deepEqual(await check('sender.example', '192.0.2.7'), ['pass']);
  assert.deepEqual(await check('sender.example', '192.0.2.8'), ['warning', 'spf_ip_undetermined']);
});

test('the SPF check names the terms it did not evaluate', async () => {
  zone = { 'TXT terms.example': [['v=spf1 ip4:192.0.2.1 exists:%{i}.allow.example ptr -all']] };
  const run = async (focusIp?: string) =>
    (
      await post<Answer>(109, '/checks/run', {
        toolKind: 'spf',
        targetType: 'domain',
        targetValue: 'terms.example',
        focusIp,
      })
    ).result;
  const record = (result: Result, key: string) =>
    result.records.find((entry) => entry.key === key)!;

  assert.match(
    record(await run(), 'spf-authorized').explanation,
    /exists:%\{i\}\.allow\.example, ptr/
  );

  failure = (_name, type) => (type === 'PTR' ? timeout() : false);
  const undetermined = await run('192.0.2.9');
  assert.equal(undetermined.status, 'warning');
  assert.equal(record(undetermined, 'spf-focus-ip').ok, null);
  assert.match(record(undetermined, 'spf-focus-ip').explanation, /: ptr\./);
});
