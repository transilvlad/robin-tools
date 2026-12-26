import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import dns from 'node:dns/promises';
import https from 'node:https';
import { PassThrough } from 'node:stream';
import test, { afterEach, beforeEach, mock } from 'node:test';
import {
  checkSpfIp,
  flattenSpf,
  getDomainDnsRecords,
  ipMatchesSpf,
  isMtaStsDnsValid,
  LookupFailedError,
  parseMtaStsMode,
  resolveFcrdns,
  resolvePtrHost,
  runInLookupScope,
  timedLookup,
} from './sender-enrichment.js';

// Answers by "TYPE name"; a name that is not here does not exist.
let zone: Record<string, unknown[] | Error> = {};
let lookups: string[] = [];

function answer(type: string, name: string): Promise<never> {
  lookups.push(`${type} ${name}`);
  const records = zone[`${type} ${name}`];
  if (records instanceof Error) return Promise.reject(records);
  if (records) return Promise.resolve(records as never);
  return Promise.reject(Object.assign(new Error(`query ${name}`), { code: 'ENOTFOUND' }));
}

const timeout = () => Object.assign(new Error('query timed out'), { code: 'ETIMEOUT' });
const spf = (record: string) => [[record]];

beforeEach(() => {
  zone = {};
  lookups = [];
  mock.method(dns, 'resolveTxt', (name: string) => answer('TXT', name));
  mock.method(dns, 'resolveMx', (name: string) => answer('MX', name));
  mock.method(dns, 'resolve4', (name: string) => answer('A', name));
  mock.method(dns, 'resolve6', (name: string) => answer('AAAA', name));
  mock.method(dns, 'lookup', (name: string) => answer('lookup', name));
  mock.method(dns.Resolver.prototype, 'reverse', (ip: string) => answer('PTR', ip));
});

afterEach(() => mock.restoreAll());

test('SPF terms are read without their qualifier', async () => {
  zone = {
    'TXT qualified.example': spf('v=spf1 +a:www.example ~mx:mail.example ?ip4:192.0.2.9 -all'),
    'A www.example': ['192.0.2.1'],
    'MX mail.example': [{ priority: 10, exchange: 'mx1.example' }],
    'A mx1.example': ['192.0.2.2'],
    'AAAA mx1.example': ['2001:db8::2'],
  };
  const result = await flattenSpf('qualified.example');

  assert.equal(result.permerror, false);
  assert.deepEqual(result.ipv4, ['192.0.2.1/32', '192.0.2.2/32', '192.0.2.9/32']);
  assert.deepEqual(result.ipv6, ['2001:db8::2/128']);
});

test('an SPF term with a minus refuses its range, and the first match decides', async () => {
  zone = {
    'TXT refused.example': spf(
      'v=spf1 -ip4:192.0.2.7 ip4:192.0.2.0/28 include:partner.example ip4:198.51.100.5 -all'
    ),
    'TXT partner.example': spf('v=spf1 -ip4:198.51.100.5 ip4:198.51.100.6 -all'),
  };
  const { ipv4, rules } = await flattenSpf('refused.example');

  assert.deepEqual(ipv4, ['192.0.2.0/28', '198.51.100.6/32', '198.51.100.5/32']);
  assert.equal(ipMatchesSpf('192.0.2.7', rules), false);
  assert.equal(ipMatchesSpf('192.0.2.8', rules), true);
  // A refusal inside an include only means that the include does not match.
  assert.equal(ipMatchesSpf('198.51.100.5', rules), true);
  assert.equal(ipMatchesSpf('203.0.113.1', rules), false);
});

test('SPF a and mx terms keep their prefix lengths', async () => {
  zone = {
    'TXT prefixes.example': spf('v=spf1 a/24 mx:mail.example/25//64 a:six.example//48 -all'),
    'A prefixes.example': ['192.0.2.10'],
    'MX mail.example': [{ priority: 10, exchange: 'mx1.example' }],
    'A mx1.example': ['198.51.100.10'],
    'AAAA mx1.example': ['2001:db8:1::10'],
    'AAAA six.example': ['2001:db8:2::10'],
  };
  const { ipv4, ipv6, rules, permerror } = await flattenSpf('prefixes.example');

  assert.equal(permerror, false);
  assert.deepEqual(ipv4, ['192.0.2.10/24', '198.51.100.10/25']);
  assert.deepEqual(ipv6, ['2001:db8:1::10/64', '2001:db8:2::10/48']);
  assert.equal(ipMatchesSpf('192.0.2.200', rules), true);
  assert.equal(ipMatchesSpf('2001:db8:2:9::1', rules), true);

  for (const term of ['a/33', 'mx//129', 'ip4:192.0.2.1/33', 'ip4:2001:db8::1', 'a:', 'a/x']) {
    zone['TXT malformed.example'] = spf(`v=spf1 ${term} -all`);
    assert.equal((await flattenSpf('malformed.example', { refresh: true })).permerror, true, term);
  }
});

test('SPF counts one lookup per term and at most ten hosts per mx term', async () => {
  const hosts = (count: number) =>
    Array.from({ length: count }, (_, index) => ({ priority: 10, exchange: `mx${index}.example` }));
  for (let index = 0; index < 11; index += 1) zone[`A mx${index}.example`] = [`192.0.2.${index}`];
  zone['TXT many.example'] = spf('v=spf1 mx a:mx0.example a:mx1.example a:mx2.example -all');
  zone['MX many.example'] = hosts(10);
  const many = await flattenSpf('many.example');
  assert.equal(many.permerror, false);
  assert.equal(many.ipv4.length, 10);

  zone['MX many.example'] = hosts(11);
  assert.equal((await flattenSpf('many.example', { refresh: true })).permerror, true);

  zone['A x.example'] = ['127.0.0.2'];
  zone['TXT ten.example'] = spf(`v=spf1 ${'exists:x.example '.repeat(9)}ptr -all`);
  assert.equal((await flattenSpf('ten.example')).permerror, false);
  zone['TXT eleven.example'] = spf(`v=spf1 ${'exists:x.example '.repeat(10)}ptr -all`);
  assert.equal((await flattenSpf('eleven.example')).permerror, true);
});

test('SPF follows a redirect last and stops at all', async () => {
  zone = {
    'TXT redirect.example': spf('v=spf1 redirect=target.example ip4:192.0.2.1'),
    'TXT target.example': spf('v=spf1 ip4:192.0.2.2 ~all ip4:192.0.2.3'),
    'TXT both.example': spf('v=spf1 redirect=target.example ip4:192.0.2.4 -all'),
    'TXT open.example': spf('v=spf1 -ip4:192.0.2.5 +all'),
  };
  assert.deepEqual((await flattenSpf('redirect.example')).ipv4, ['192.0.2.1/32', '192.0.2.2/32']);
  assert.deepEqual((await flattenSpf('both.example')).ipv4, ['192.0.2.4/32']);
  const { rules } = await flattenSpf('open.example');
  assert.equal(ipMatchesSpf('192.0.2.5', rules), false);
  assert.equal(ipMatchesSpf('2001:db8::1', rules), true);
});

test('an SPF include matches only when its record gives a pass', async () => {
  zone = {
    'TXT outer.example': spf('v=spf1 include:soft.example ~include:pass.example -all'),
    'TXT soft.example': spf('v=spf1 ~ip4:192.0.2.1 ?ip4:192.0.2.2 ip4:192.0.2.3 -all'),
    'TXT pass.example': spf('v=spf1 ip4:192.0.2.4 ~ip4:192.0.2.5 -all'),
  };
  const { ipv4, rules, permerror } = await flattenSpf('outer.example');
  assert.equal(permerror, false);
  assert.deepEqual(ipv4, ['192.0.2.3/32', '192.0.2.4/32']);
  assert.deepEqual(
    [1, 2, 3, 4, 5].map((host) => ipMatchesSpf(`192.0.2.${host}`, rules)),
    [false, false, true, true, false]
  );
});

test('SPF counts repeated includes and finds loops', async () => {
  zone['TXT leaf.example'] = spf('v=spf1 ip4:192.0.2.1 -all');
  zone['TXT ten.repeat.example'] = spf(`v=spf1 ${'include:leaf.example '.repeat(10)}-all`);
  assert.equal((await flattenSpf('ten.repeat.example')).permerror, false);
  zone['TXT eleven.repeat.example'] = spf(`v=spf1 ${'include:leaf.example '.repeat(11)}-all`);
  assert.equal((await flattenSpf('eleven.repeat.example')).permerror, true);

  zone['TXT self.example'] = spf('v=spf1 include:SELF.example. ip4:192.0.2.1 -all');
  zone['TXT a.loop.example'] = spf('v=spf1 include:b.loop.example -all');
  zone['TXT b.loop.example'] = spf('v=spf1 redirect=a.loop.example');
  lookups = [];
  for (const domain of ['self.example', 'a.loop.example']) {
    assert.equal((await flattenSpf(domain)).permerror, true, domain);
  }
  assert.equal(lookups.length, 3, 'a loop is found without asking again');
});

test('SPF allows two lookups that find nothing', async () => {
  zone['A one-family.example'] = ['192.0.2.1'];
  zone['A no-hosts.example'] = [];
  zone['TXT two.void.example'] = spf(
    'v=spf1 a:gone1.example mx:gone2.example a:one-family.example a:%{i}.example -all'
  );
  assert.equal((await flattenSpf('two.void.example')).permerror, false);
  zone['TXT three.void.example'] = spf(
    'v=spf1 a:gone1.example mx:gone2.example a:no-hosts.example -all'
  );
  assert.equal((await flattenSpf('three.void.example')).permerror, true);

  // A failed lookup is not a void one.
  zone['A no-hosts.example'] = timeout();
  const failed = await flattenSpf('three.void.example', { refresh: true });
  assert.equal(failed.permerror, false);
  assert.match(failed.lookupError ?? '', /timed out/);
});

test('SPF macros expand as in RFC 7208', async () => {
  const domain = 'email.example.com';
  const expanded = async (spec: string, ip: string) => {
    zone[`TXT ${domain}`] = spf(`v=spf1 exists:${spec} -all`);
    lookups = [];
    await flattenSpf(domain, { refresh: true }, ip);
    return lookups[1];
  };
  for (const [spec, name] of [
    ['%{d}', 'email.example.com'],
    ['%{d4}', 'email.example.com'],
    ['%{d2}', 'example.com'],
    ['%{D1}', 'com'],
    ['%{dr}', 'com.example.email'],
    ['%{d2r}', 'example.email'],
    ['%{o}.%%x', 'email.example.com.%x'],
    ['%{ir}.%{v}._spf.%{d2}', '3.2.0.192.in-addr._spf.example.com'],
    ['%{i}.%{d2-}', '192.0.2.3.email.example.com'],
  ]) {
    assert.equal(await expanded(spec, '192.0.2.3'), `A ${name}`, spec);
  }
  assert.equal(
    await expanded('%{ir}.%{v}._spf.%{d2}', '2001:db8::cb01'),
    `A 1.0.b.c.${'0.'.repeat(20)}8.b.d.0.1.0.0.2.ip6._spf.example.com`
  );
  // Labels on the left go when the name is longer than 253 characters.
  const long = await expanded(`${'%{d}.'.repeat(20)}end.example`, '192.0.2.3');
  assert.ok(long.length <= 'A '.length + 253 && long.endsWith('.email.example.com.end.example'));

  for (const spec of ['%{l}.example', '%{s}', '%{h}', '%{p}.example']) {
    assert.equal(await expanded(spec, '192.0.2.3'), undefined, spec);
  }
});

test('SPF for an IP stops at the first match, and counts void lookups up to there', async () => {
  const check = async (record: string, ip = '192.0.2.7') => {
    zone['TXT ip.example'] = spf(record);
    const { rules, permerror, lookupError } = await flattenSpf('ip.example', { refresh: true }, ip);
    if (lookupError) return 'failed';
    return permerror ? 'permerror' : ipMatchesSpf(ip, rules);
  };
  zone['A 192.0.2.7.listed.example'] = ['127.0.0.2'];
  zone['A 192.0.2.8.listed.example'] = timeout();
  const voids = 'exists:%{i}.gone1.example exists:%{i}.gone2.example';
  assert.equal(await check(`v=spf1 ${voids} ip4:192.0.2.7 exists:%{i}.gone3.example -all`), true);
  assert.equal(
    await check(`v=spf1 ${voids} exists:%{i}.gone3.example ip4:192.0.2.7 -all`),
    'permerror'
  );
  assert.equal(await check(`v=spf1 ${voids} ptr -all`), 'permerror');
  assert.equal(await check('v=spf1 -exists:%{i}.listed.example +all'), false);
  assert.equal(await check('v=spf1 -exists:%{i}.listed.example +all', '192.0.2.9'), true);
  assert.equal(await check('v=spf1 exists:%{i}.listed.example -all', '192.0.2.8'), 'failed');

  // An unresolved term matters only when it could change the answer.
  assert.equal(await check('v=spf1 exists:%{l}.x.example ip4:192.0.2.7 -all'), true);
  assert.equal(await check('v=spf1 -exists:%{l}.x.example ip4:192.0.2.7 -all'), null);
  assert.equal(await check('v=spf1 -exists:%{l}.x.example -all'), false);
  assert.equal(await check('v=spf1 redirect=%{l}.x.example'), null);
});

test('the SPF check of an IP evaluates every term that depends on it', async () => {
  const check = async (record: string, ip = '192.0.2.3') => {
    zone['TXT check.example'] = spf(record);
    const options = { refresh: true };
    const { covered, permerror } = await checkSpfIp(
      'check.example',
      ip,
      await flattenSpf('check.example', options),
      options
    );
    return permerror ? 'permerror' : covered;
  };
  const voids = [1, 2, 3].map((index) => `exists:%{i}.gone${index}.example`).join(' ');
  assert.equal(await check(`v=spf1 ${voids} ip4:192.0.2.3 -all`), 'permerror');
  assert.equal(await check('v=spf1 include:%{i}.no.example ip4:192.0.2.0/24 -all'), 'permerror');
  assert.equal(await check(`v=spf1 ip4:192.0.2.3 ${voids} -all`), true);

  // An IPv4-mapped address is the IPv4 address (RFC 7208 §5).
  zone['A 192.0.2.4.listed.example'] = ['127.0.0.2'];
  assert.equal(await check('v=spf1 ip4:192.0.2.3 -all', '::ffff:192.0.2.3'), true);
  assert.equal(await check('v=spf1 exists:%{i}.listed.example -all', '::ffff:192.0.2.4'), true);
});

test('a name SPF cannot look up is no match, or an error where a record is needed', async () => {
  const bad = Object.assign(new Error('queryA EBADNAME'), { code: 'EBADNAME' });
  const long = `${'x'.repeat(64)}.example`;
  for (const type of ['A', 'AAAA', 'MX', 'TXT']) zone[`${type} ${long}`] = bad;
  zone['A 192.0.2.3 .example'] = bad;
  zone['MX mail.example'] = [{ priority: 10, exchange: long }];
  zone['PTR 192.0.2.3'] = [`${'x'.repeat(64)}.names.example`];
  zone[`A ${'x'.repeat(64)}.names.example`] = bad;
  const check = async (record: string) => {
    zone['TXT bad.example'] = spf(record);
    const options = { refresh: true };
    const { rules, permerror, lookupError } = await flattenSpf('bad.example', options, '192.0.2.3');
    assert.equal(lookupError, null, record);
    return permerror ? 'permerror' : ipMatchesSpf('192.0.2.3', rules);
  };
  // Nothing was asked, so these are not void lookups either.
  const terms = `exists:${long} exists:%{i}%_.example a:${long} mx:${long} mx:mail.example`;
  assert.equal(await check(`v=spf1 ${terms} ip4:192.0.2.3 -all`), true);
  assert.equal(await check(`v=spf1 ${terms} -all`), false);
  assert.equal(await check('v=spf1 ptr:names.example -all'), false);
  assert.equal(await check(`v=spf1 include:${long} ip4:192.0.2.3 -all`), 'permerror');
  assert.equal(await check(`v=spf1 redirect=${long}`), 'permerror');
});

test('an SPF result with a failed reverse lookup is not cached', async () => {
  zone['TXT ptr.uncached.example'] = spf('v=spf1 ptr -all');
  zone['A mx.ptr.uncached.example'] = ['192.0.2.77'];
  zone['PTR 192.0.2.77'] = timeout();
  const covered = async () =>
    ipMatchesSpf('192.0.2.77', (await flattenSpf('ptr.uncached.example', {}, '192.0.2.77')).rules);
  assert.equal(await covered(), null);
  zone['PTR 192.0.2.77'] = ['mx.ptr.uncached.example'];
  assert.equal(await covered(), true);
});

test('an SPF ptr term checks ten confirmed host names of the IP', async () => {
  zone['TXT ptr.example'] = spf('v=spf1 ptr:Hosts.example -all');
  const covered = async (ip: string) => {
    const { rules } = await flattenSpf('ptr.example', { refresh: true }, ip);
    return ipMatchesSpf(ip, rules);
  };
  const names = (count: number) => Array.from({ length: count }, (_, i) => `n${i}.other.example`);
  zone['A mx.hosts.example'] = ['192.0.2.1', '192.0.2.2', '192.0.2.3'];
  zone['AAAA hosts.example'] = ['2001:db8::1'];
  zone['PTR 192.0.2.1'] = [...names(9), 'MX.hosts.example'];
  zone['PTR 192.0.2.2'] = [...names(10), 'mx.hosts.example'];
  zone['PTR 192.0.2.3'] = ['nothosts.example'];
  zone['PTR 192.0.2.4'] = ['mx.hosts.example'];
  zone['PTR 192.0.2.5'] = timeout();
  zone['PTR 2001:db8::1'] = ['hosts.example'];
  assert.equal(await covered('192.0.2.1'), true);
  assert.equal(await covered('2001:db8::1'), true);
  for (const last of [2, 3, 4, 6]) assert.equal(await covered(`192.0.2.${last}`), false, `${last}`);
  assert.equal(await covered('192.0.2.5'), null, 'reverse DNS did not answer');
});

test('an SPF record with an invalid term anywhere is an error', async () => {
  zone['TXT target.example'] = spf('v=spf1 ip4:192.0.2.1 -all');
  const check = async (record: string) => {
    zone['TXT terms.example'] = spf(record);
    return (await flattenSpf('terms.example', { refresh: true })).permerror;
  };
  for (const record of [
    'v=spf1 ipv4:192.0.2.1 -all',
    'v=spf1 -all ipv4:192.0.2.1',
    'v=spf1 redirect=target.example redirect=target.example',
    'v=spf1 exp=a.example exp=b.example -all',
    'v=spf1 redirect=',
    'v=spf1 +redirect=target.example',
    'v=spf1 include -all',
    'v=spf1 include: -all',
    'v=spf1 ip4 -all',
    'v=spf1 all:x',
    'v=spf1 a,mx -all',
    'v=spf1 192.0.2.1 -all',
    'v=spf10 ip4:192.0.2.1 -all',
    'v=spf1;ip4:192.0.2.1 -all',
    'v=spf1 exists:%{x}.example -all',
    'v=spf1 exists:%{i0}.example -all',
    'v=spf1 include:%i.example -all',
    'v=spf1 a:%{c}.example -all',
    'v=spf1 ptr/24 -all',
    'v=spf1 redirect=%{d',
  ]) {
    assert.equal(await check(record), true, record);
  }
  for (const record of [
    'v=spf1',
    'V=SPF1 IP4:192.0.2.1 -ALL',
    'v=spf1  ip4:192.0.2.1  -all ',
    'v=spf1 unknown=x unknown=y exp=a.example redirect=target.example',
    'v=spf1 ptr exists:%{i}.example a:target.example/24 -all',
  ]) {
    assert.equal(await check(record), false, record);
  }

  zone['TXT terms.example'] = [['v=spf10 -all'], ['v=spf1 ip4:192.0.2.1 -all']];
  assert.equal((await flattenSpf('terms.example', { refresh: true })).permerror, false);
  const { spfRecord } = await getDomainDnsRecords('terms.example', { refresh: true });
  assert.equal(spfRecord, 'v=spf1 ip4:192.0.2.1 -all');
});

test('a snapshot is cached unless a lookup failed, and refresh asks again', async () => {
  zone['TXT _dmarc.cached.example'] = timeout();
  assert.equal((await getDomainDnsRecords('cached.example')).dmarcRecord, null);

  zone['TXT _dmarc.cached.example'] = [['v=DMARC1; p=none']];
  const second = await getDomainDnsRecords('cached.example');
  assert.equal(second.dmarcRecord, 'v=DMARC1; p=none', 'the failed lookup was not cached');

  zone['TXT _dmarc.cached.example'] = [['v=DMARC1; p=reject']];
  assert.equal(await getDomainDnsRecords('cached.example'), second);
  const refreshed = await getDomainDnsRecords('cached.example', { refresh: true });
  assert.equal(refreshed.dmarcRecord, 'v=DMARC1; p=reject');
  assert.equal(await getDomainDnsRecords('cached.example'), refreshed);
});

test('a failed SPF lookup is not cached', async () => {
  zone['TXT spf.example'] = timeout();
  assert.equal((await flattenSpf('spf.example')).permerror, true);
  zone['TXT spf.example'] = spf('v=spf1 ip4:192.0.2.1 -all');
  assert.deepEqual((await flattenSpf('spf.example')).ipv4, ['192.0.2.1/32']);
});

test('reverse DNS caches answers, not failures', async () => {
  zone['PTR 192.0.2.50'] = timeout();
  await assert.rejects(resolveFcrdns('192.0.2.50'), LookupFailedError);
  await assert.rejects(resolvePtrHost('192.0.2.50'), LookupFailedError);
  zone['PTR 192.0.2.50'] = ['host.example'];
  zone['A host.example'] = timeout();
  await assert.rejects(resolveFcrdns('192.0.2.50'), LookupFailedError);
  zone['A host.example'] = ['192.0.2.50'];
  assert.equal(await resolveFcrdns('192.0.2.50'), 'host.example');

  zone['PTR 192.0.2.50'] = ['renamed.example'];
  assert.equal(await resolvePtrHost('192.0.2.50'), 'host.example');
  assert.equal(await resolvePtrHost('192.0.2.50', { refresh: true }), 'renamed.example');
});

/** A lookup that runs until the test finishes it. */
function heldLookups() {
  const running: Array<{ user: string; finish: () => void }> = [];
  const active = (user: string) => running.filter((entry) => entry.user === user).length;
  const request = (user: string, count: number, signal = new AbortController().signal) =>
    runInLookupScope(user, signal, () =>
      Array.from({ length: count }, () =>
        timedLookup(
          () =>
            new Promise<string>((resolve) => {
              const entry = {
                user,
                finish: () => {
                  running.splice(running.indexOf(entry), 1);
                  resolve('done');
                },
              };
              running.push(entry);
            }),
          60_000,
          user
        ).catch((error: Error) => error.message)
      )
    );
  const finishAll = async () => {
    while (running.length > 0) {
      for (const entry of [...running]) entry.finish();
      await settle();
    }
  };
  return { running, active, request, finishAll };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));

test('lookups are limited per request, per user and for all users', async () => {
  const { running, active, request, finishAll } = heldLookups();
  const results = [request('one', 100)];
  await settle();
  assert.equal(active('one'), 40);
  results.push(request('one', 100));
  await settle();
  assert.equal(active('one'), 60);

  for (const user of ['two', 'three', 'four']) results.push(request(user, 50), request(user, 50));
  await settle();
  assert.equal(running.length, 200);
  assert.equal(active('four'), 20);

  // Someone who has nothing running gets the next free slots.
  results.push(request('late', 5));
  await settle();
  assert.equal(active('late'), 0);
  for (const entry of running.filter(({ user }) => user === 'one').slice(0, 5)) entry.finish();
  await settle();
  assert.equal(active('late'), 5);

  await finishAll();
  assert.deepEqual([...new Set(await Promise.all(results.flat()))], ['done']);
});

test('waiting lookups of an ended request are dropped, and a full queue refuses', async () => {
  const { active, request, finishAll } = heldLookups();
  const ending = new AbortController();
  const dropped = request('one', 100, ending.signal);
  await settle();
  ending.abort();
  await settle();
  assert.equal(active('one'), 40);
  const next = request('one', 20);
  await settle();
  assert.equal(active('one'), 60);

  const flood = request('one', 2_010);
  const other = request('two', 1);
  await settle();
  assert.equal(active('two'), 1);
  await finishAll();
  const count = (messages: string[], pattern: RegExp) =>
    messages.filter((message) => pattern.test(message)).length;
  assert.equal(count(await Promise.all(dropped), /cancelled: the request has ended/), 60);
  assert.equal(count(await Promise.all(flood), /refused: too many DNS lookups/), 10);
  assert.deepEqual(await Promise.all(other), ['done']);
  assert.equal(count(await Promise.all(next), /^done$/), 20);
  assert.match((await Promise.all(request('one', 1, ending.signal)))[0], /cancelled/);
});

test('a lookup that hangs times out and frees its slot', async () => {
  const stuck = Array.from({ length: 150 }, () =>
    timedLookup(() => new Promise<never>(() => {}), 20, 'stuck').catch(
      (error: Error) => error.message
    )
  );
  assert.deepEqual([...new Set(await Promise.all(stuck))], ['stuck timed out after 20ms']);
  assert.equal(await timedLookup(async () => 'free', 60_000, 'after'), 'free');
});

test('MTA-STS needs exactly one DNS record with one valid id', () => {
  const valid = 'v=STSv1; id=20260101T000000;';
  for (const records of [
    [valid],
    ['v=STSv1;id=1'],
    ['v=STSv1; id=1; ext=value'],
    [valid, 'v=STSv10; id=2', 'something else'],
  ]) {
    assert.equal(isMtaStsDnsValid(records), true, records.join(' | '));
  }
  for (const records of [
    [],
    ['v=STSv1'],
    ['v=STSv1;'],
    ['v=STSv1; id='],
    ['v=STSv1; id=2026-01-01'],
    [`v=STSv1; id=${'1'.repeat(33)}`],
    ['v=STSv1; ext=value'],
    ['v=STSv1; id=1; id=2'],
    ['v=STSv1 id=1'],
    ['v=stsv1; id=1'],
    [valid, valid],
    [valid, 'v=STSv1; ext=value'],
  ]) {
    assert.equal(isMtaStsDnsValid(records), false, records.join(' | '));
  }
});

test('an MTA-STS policy is only accepted when a sender could use it', () => {
  const policy = 'version: STSv1\r\nmode: enforce\r\nmx: *.example.com\r\nmax_age: 604800\r\n';
  assert.equal(parseMtaStsMode(policy), 'enforce');
  assert.equal(parseMtaStsMode(policy.replaceAll('\r\n', '\n')), 'enforce');
  assert.equal(parseMtaStsMode(policy.replace('enforce', 'testing')), 'testing');
  assert.equal(parseMtaStsMode('version: STSv1\nmode: none\nmax_age: 86400'), 'none');

  for (const broken of [
    null,
    '<html>mode: enforce</html>',
    policy.replace('version: STSv1\r\n', ''),
    policy.replace('enforce', 'strict'),
    policy.replace('mx: *.example.com\r\n', ''),
    policy.replace('604800', 'a week'),
    policy.replace('604800', '31557601'),
  ]) {
    assert.equal(parseMtaStsMode(broken), null, String(broken));
  }
});

test('reading a hostile MTA-STS policy takes linear time', () => {
  const startedAt = performance.now();
  assert.equal(parseMtaStsMode('\n'.repeat(256 * 1024)), null);
  assert.ok(performance.now() - startedAt < 5_000);
});

function mockPolicyServer(
  respond: (response: PassThrough) => void,
  statusCode: number,
  headers: Record<string, string> = {}
) {
  return mock.method(https, 'request', ((
    _options: https.RequestOptions,
    onResponse: (response: unknown) => void
  ) =>
    Object.assign(new EventEmitter(), {
      setTimeout() {},
      destroy() {},
      end() {
        const response = new PassThrough();
        onResponse(Object.assign(response, { statusCode, headers }));
        respond(response);
      },
    })) as never);
}

test('an MTA-STS policy needs status 200', async () => {
  const policy = 'version: STSv1\nmode: enforce\nmx: mx.example\nmax_age: 86400\n';
  zone['A mta-sts.status.example'] = ['8.8.8.8'];
  for (const [statusCode, mode] of [
    [200, 'enforce'],
    [203, null],
    [206, null],
  ] as const) {
    const request = mockPolicyServer((response) => response.end(policy), statusCode);
    const snapshot = await getDomainDnsRecords('status.example', { refresh: true });
    assert.equal(snapshot.mtaStsPolicyMode, mode, String(statusCode));
    request.mock.restore();
  }
});

test('an MTA-STS redirect is refused', async () => {
  zone['A mta-sts.moved.example'] = ['8.8.8.8'];
  zone['A elsewhere.example'] = ['8.8.4.4'];
  const request = mockPolicyServer((response) => response.end(), 301, {
    location: 'https://elsewhere.example/policy',
  });
  const snapshot = await getDomainDnsRecords('moved.example');

  assert.equal(snapshot.mtaStsPolicyText, null);
  assert.equal(request.mock.callCount(), 1);
  assert.ok(!lookups.includes('A elsewhere.example'));
});

test('a policy server that breaks off mid-body does not hang the check', async () => {
  zone['A mta-sts.cut.example'] = ['8.8.8.8'];
  mockPolicyServer((response) => {
    response.write('version: STSv1');
    response.destroy();
  }, 200);
  assert.equal((await getDomainDnsRecords('cut.example')).mtaStsPolicyText, null);
});
