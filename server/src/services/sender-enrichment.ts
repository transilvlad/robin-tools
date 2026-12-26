/**
 * Sender enrichment for DMARC source IPs.
 *
 * Given a source IP from a DMARC aggregate report and the report's domain,
 * derive a meaningful classification using:
 *
 *   1. Forward-Confirmed Reverse DNS (FCrDNS) — PTR lookup, then re-resolve
 *      the result and check the original IP appears. Bare PTR records can
 *      be controlled by the IP owner so they aren't trustworthy alone.
 *
 *   2. Live SPF expansion — recursively resolve the report domain's SPF
 *      record (include / redirect / a / mx / ip4 / ip6 / exists / ptr) and
 *      check whether the source IP is covered. Honors RFC 7208's 10-DNS-
 *      lookup ceiling so we don't hand-wave permerror as authorized.
 *
 *   3. Public Suffix List org-domain alignment — using the `psl` package
 *      to compare the FCrDNS-verified hostname against the report domain.
 *      Subdomains and sister hostnames within the same registered org
 *      domain count as own infrastructure.
 *
 *   4. Aggregated DMARC counts from the report itself — pass/fail
 *      disposition, DKIM verdict, SPF verdict — to fill in the
 *      forwarder vs. suspicious-forwarder bucket when the IP isn't in
 *      the report domain's SPF.
 *
 * Buckets returned (highest precedence first):
 *
 *   - own_server            : FCrDNS host shares an org domain with report domain
 *   - authorized            : source IP is in the report domain's SPF
 *   - forwarder             : DKIM-aligned pass + SPF doesn't authorize this IP
 *   - suspicious_forwarder  : forwarder pattern but DKIM failed
 *   - unknown               : none of the above; surface for manual review
 *
 * All lookups have short timeouts and answers are cached in-process; lookups
 * that failed are not. Classification never throws — it degrades gracefully to "unknown" when DNS is
 * misbehaving. A check must report a failed lookup as LookupFailedError, never as a missing record.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import dns from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';
import psl from 'psl';
import { NonPublicTargetError, resolvePublicHttpsTarget } from './network-safety.js';
import { isRawDnsMiss, resolveTlsaRecordStrings } from './dns-records.js';
import ipaddrLib from 'ipaddr.js';
import { logger } from '../logger.js';

export type SenderClassification =
  | 'own_server'
  | 'authorized'
  | 'forwarder'
  | 'suspicious_forwarder'
  | 'misconfigured'
  | 'unknown'
  | 'trusted'
  | 'suspicious'
  | 'spoofing';

// ──────────────────────────────────────────────────────────────────────
// Tunables
// ──────────────────────────────────────────────────────────────────────
const DNS_TIMEOUT_MS = 3000;
// RFC 7208 §4.6.4, also the most hosts one mx term may name and one ptr term checks
const SPF_LOOKUP_LIMIT = 10;
const SPF_VOID_LOOKUP_LIMIT = 2; // RFC 7208 §4.6.4
// Three users at their limit still leave room for a fourth.
const MAX_CONCURRENT_LOOKUPS = 200;
const MAX_CONCURRENT_LOOKUPS_PER_USER = 60;
const MAX_CONCURRENT_LOOKUPS_PER_REQUEST = 40;
const MAX_QUEUED_LOOKUPS_PER_USER = 2_000;
const PTR_CACHE_TTL_MS = 6 * 60 * 60_000;
const SPF_CACHE_TTL_MS = 60 * 60_000;
const NEG_CACHE_TTL_MS = 60 * 60_000;
const PTR_RESOLVER_SERVERS = (process.env.ROBIN_PTR_RESOLVERS ?? '')
  .split(',')
  .map((server) => server.trim())
  .filter(Boolean);

export function createRequestDeadline(timeoutMs: number, now = Date.now()): number {
  return now + timeoutMs;
}

export function remainingRequestTime(deadline: number, now = Date.now()): number {
  return Math.max(0, deadline - now);
}

// ──────────────────────────────────────────────────────────────────────
// Types
// ──────────────────────────────────────────────────────────────────────
export interface DmarcCounts {
  /** Sum of `count` from the DMARC records for this (domain, source_ip) tuple. */
  total: number;
  /** Records where aligned SPF or aligned DKIM passed (actual DMARC pass). */
  pass: number;
  /** Records where `policy_evaluated.dkim = pass`. */
  dkimPass: number;
  /** Records where `policy_evaluated.spf = pass`. */
  spfPass: number;
}

export interface SenderEnrichmentInput {
  sourceIp: string;
  reportDomain: string;
  counts: DmarcCounts;
}

export interface SenderEnrichmentResult {
  classification: SenderClassification;
  confidence: number; // 0..1
  /** First PTR hostname seen for the source IP, even when FCrDNS fails. */
  ptrHost: string | null;
  /** FCrDNS-verified hostname; null when PTR is missing or fails FCrDNS. */
  rdnsHost: string | null;
  /** True iff `rdnsHost` shares an organizational domain with `reportDomain`. */
  rdnsAlignsWithDomain: boolean;
  /** Whether the IP appears in `reportDomain`'s SPF record. */
  spfAuthorized: boolean;
  /** Reason string suitable for the `notes` column. */
  reason: string;
}

export interface CacheEntry<T> {
  value: T;
  expires: number;
}

/** One SPF mechanism, in record order: the first rule that matches an IP decides. */
export type SpfRule = { qualifier: SpfQualifier } & (
  | { range: string }
  | { include: SpfRule[] }
  /** A term whose answer needs the client IP, the sender address or the HELO name, or a failed PTR lookup. */
  | { unresolved: string }
);
type SpfQualifier = '+' | '-' | '~' | '?';

export interface FlattenedSpf {
  ipv4: string[];
  ipv6: string[];
  rules: SpfRule[];
  permerror: boolean;
  /** Why a lookup failed, so the result may differ next time; null when all were answered. */
  lookupError: string | null;
}

export interface LookupOptions {
  /** Ask DNS again instead of answering from the cache. */
  refresh?: boolean;
}

// ──────────────────────────────────────────────────────────────────────
// Caches (in-process; short-lived)
// ──────────────────────────────────────────────────────────────────────
const ptrCache = new Map<string, CacheEntry<string[] | null>>();
const fcrdnsCache = new Map<string, CacheEntry<string | null>>();
const spfCache = new Map<string, CacheEntry<FlattenedSpf>>();
const ptrResolver = typeof dns.Resolver === 'function' ? new dns.Resolver() : null;

if (ptrResolver && PTR_RESOLVER_SERVERS.length > 0) {
  ptrResolver.setServers(PTR_RESOLVER_SERVERS);
}

function cacheGet<T>(map: Map<string, CacheEntry<T>>, key: string): T | undefined {
  const entry = map.get(key);
  if (!entry) return undefined;
  if (entry.expires < Date.now()) {
    map.delete(key);
    return undefined;
  }
  return entry.value;
}

function cacheSet<T>(map: Map<string, CacheEntry<T>>, key: string, value: T, ttlMs: number) {
  map.set(key, { value, expires: Date.now() + ttlMs });
}

// These caches are keyed by DMARC source IPs and report domains — not a
// bounded, server-trusted identity space — so an entry that's looked up
// once and never again (e.g. a one-off spoofed/hostile sender) would
// otherwise sit in memory forever; cacheGet() only evicts a key when THAT
// key is read again after expiry. Sweep all four periodically so the maps
// can't grow unboundedly over a long-running process.
const CACHE_SWEEP_INTERVAL_MS = 15 * 60_000;
let cacheSweepTimer: NodeJS.Timeout | null = null;

export function sweepExpired<T>(map: Map<string, CacheEntry<T>>, now: number): void {
  for (const [key, entry] of map) {
    if (entry.expires < now) {
      map.delete(key);
    }
  }
}

export function sweepSenderEnrichmentCaches(now = Date.now()): void {
  sweepExpired(ptrCache, now);
  sweepExpired(fcrdnsCache, now);
  sweepExpired(spfCache, now);
  sweepExpired(dnsSnapshotCache, now);
}

export function startSenderEnrichmentCacheSweep(): void {
  if (cacheSweepTimer) {
    return;
  }
  cacheSweepTimer = setInterval(() => sweepSenderEnrichmentCaches(), CACHE_SWEEP_INTERVAL_MS);
  cacheSweepTimer.unref();
}

export function stopSenderEnrichmentCacheSweep(): void {
  if (cacheSweepTimer) {
    clearInterval(cacheSweepTimer);
    cacheSweepTimer = null;
  }
}

// ──────────────────────────────────────────────────────────────────────
// Generic timed DNS wrappers
// ──────────────────────────────────────────────────────────────────────
export async function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      p,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** A lookup got no answer: it failed, timed out, was refused or was cancelled. */
export class LookupFailedError extends Error {
  readonly code?: string;

  constructor(message: string, cause?: unknown) {
    super(message, { cause });
    const code = typeof cause === 'object' && cause ? (cause as { code?: unknown }).code : null;
    if (typeof code === 'string') this.code = code;
  }
}

/** The lookups of one request. */
interface LookupScope {
  user: string;
  signal?: AbortSignal;
  active: number;
  waiting: Array<{ label: string; start: () => void; cancel: (error: Error) => void }>;
}

const lookupScopes = new AsyncLocalStorage<LookupScope>();
const unscopedLookups: LookupScope = { user: '', active: 0, waiting: [] };
// The scopes with waiting lookups; the one that was served last comes last.
const waitingScopes = new Set<LookupScope>();
const activeLookupsByUser = new Map<string, number>();
let activeLookups = 0;

/**
 * Runs `work` as one request of `user`. When `signal` fires, lookups that still
 * wait are dropped and further ones are refused.
 */
export function runInLookupScope<T>(user: string, signal: AbortSignal, work: () => T): T {
  const scope: LookupScope = { user, signal, active: 0, waiting: [] };
  signal.addEventListener(
    'abort',
    () => {
      waitingScopes.delete(scope);
      for (const { label, cancel } of scope.waiting.splice(0)) cancel(cancelledLookup(label));
    },
    { once: true }
  );
  return lookupScopes.run(scope, work);
}

/** True once the request that runs this code has ended. */
export function lookupsCancelled(): boolean {
  return lookupScopes.getStore()?.signal?.aborted ?? false;
}

function cancelledLookup(label: string): LookupFailedError {
  return new LookupFailedError(`${label} cancelled: the request has ended`);
}

function activeLookupsOf(user: string): number {
  return activeLookupsByUser.get(user) ?? 0;
}

function mayStartLookup(scope: LookupScope): boolean {
  return (
    activeLookups < MAX_CONCURRENT_LOOKUPS &&
    scope.active < MAX_CONCURRENT_LOOKUPS_PER_REQUEST &&
    activeLookupsOf(scope.user) < MAX_CONCURRENT_LOOKUPS_PER_USER
  );
}

function countLookup(scope: LookupScope, change: 1 | -1): void {
  activeLookups += change;
  scope.active += change;
  const ofUser = activeLookupsOf(scope.user) + change;
  if (ofUser > 0) {
    activeLookupsByUser.set(scope.user, ofUser);
  } else {
    activeLookupsByUser.delete(scope.user);
  }
}

/** Gives free slots to the users with the fewest running lookups, their requests in turn. */
function startWaitingLookups(): void {
  for (;;) {
    let next: LookupScope | undefined;
    for (const scope of waitingScopes) {
      if (
        mayStartLookup(scope) &&
        (!next || activeLookupsOf(scope.user) < activeLookupsOf(next.user))
      ) {
        next = scope;
      }
    }
    const lookup = next?.waiting.shift();
    if (!next || !lookup) return;
    waitingScopes.delete(next);
    if (next.waiting.length > 0) waitingScopes.add(next);
    countLookup(next, 1);
    lookup.start();
  }
}

/** Waits until `scope` may run one more lookup, and counts that lookup as running. */
async function takeLookupSlot(scope: LookupScope, label: string): Promise<void> {
  if (scope.signal?.aborted) throw cancelledLookup(label);
  if (mayStartLookup(scope)) {
    countLookup(scope, 1);
    return;
  }
  let waitingOfUser = 0;
  for (const other of waitingScopes) {
    if (other.user === scope.user) waitingOfUser += other.waiting.length;
  }
  if (waitingOfUser >= MAX_QUEUED_LOOKUPS_PER_USER) {
    throw new LookupFailedError(`${label} refused: too many DNS lookups are waiting`);
  }
  await new Promise<void>((start, cancel) => {
    scope.waiting.push({ label, start, cancel });
    waitingScopes.add(scope);
  });
}

/**
 * Runs one DNS lookup with a timeout, within the limits per request, per user
 * and for all users. The timeout starts with the lookup, not while it waits for
 * its turn. Rejects with the resolver's error when there is no such record and
 * with LookupFailedError when there was no answer. Do not nest calls: a waiting
 * inner lookup would hold two slots.
 */
export async function timedLookup<T>(
  lookup: () => Promise<T>,
  ms: number,
  label: string
): Promise<T> {
  const scope = lookupScopes.getStore() ?? unscopedLookups;
  await takeLookupSlot(scope, label);
  try {
    return await withTimeout(lookup(), ms, label);
  } catch (error) {
    if (isRawDnsMiss(error) || error instanceof NonPublicTargetError) throw error;
    throw new LookupFailedError((error as Error).message || `${label} failed`, error);
  } finally {
    countLookup(scope, -1);
    startWaitingLookups();
  }
}

/** Remembers why a lookup got no answer, as opposed to answering that there is no such record. */
type LookupStatus = { error: string | null };

function noteLookupError(status: LookupStatus, error: unknown): void {
  if (!isRawDnsMiss(error)) {
    status.error ??= (error as Error).message;
  }
}

// ──────────────────────────────────────────────────────────────────────
// FCrDNS
// ──────────────────────────────────────────────────────────────────────

/**
 * Returns normalized PTR candidates for `ip`.
 */
async function resolvePtrCandidates(
  ip: string,
  status: LookupStatus,
  options: LookupOptions
): Promise<string[]> {
  const cached = options.refresh ? undefined : cacheGet(ptrCache, ip);
  if (cached !== undefined) return cached ?? [];

  try {
    const ptrs = await timedLookup(
      () => ptrResolver?.reverse(ip) ?? dns.reverse(ip),
      DNS_TIMEOUT_MS,
      `PTR ${ip}`
    );
    if (!ptrs.length) {
      cacheSet(ptrCache, ip, null, NEG_CACHE_TTL_MS);
      return [];
    }
    const hosts = [
      ...new Set(
        ptrs.map((candidate) => candidate.replace(/\.$/, '').toLowerCase()).filter(Boolean)
      ),
    ];
    cacheSet(ptrCache, ip, hosts, PTR_CACHE_TTL_MS);
    return hosts;
  } catch (err) {
    logger.debug?.('PTR lookup error', { ip, err: (err as Error).message });
    noteLookupError(status, err);
    if (isRawDnsMiss(err)) {
      cacheSet(ptrCache, ip, null, NEG_CACHE_TTL_MS);
    }
  }

  return [];
}

/** The first PTR hostname of `ip`, or null without one. Rejects when the lookup failed. */
export async function resolvePtrHost(
  ip: string,
  options: LookupOptions = {}
): Promise<string | null> {
  const status: LookupStatus = { error: null };
  const hosts = await resolvePtrCandidates(ip, status, options);
  if (status.error) throw new LookupFailedError(status.error);
  return hosts[0] ?? null;
}

/**
 * Returns the FCrDNS-verified hostname for `ip`, or null if there is no PTR
 * record or re-resolving the PTR result doesn't include the original IP.
 * Rejects when a failed lookup leaves that open.
 */
export async function resolveFcrdns(
  ip: string,
  options: LookupOptions = {}
): Promise<string | null> {
  const cached = options.refresh ? undefined : cacheGet(fcrdnsCache, ip);
  if (cached !== undefined) return cached;

  let host: string | null = null;
  const status: LookupStatus = { error: null };
  for (const candidate of await resolvePtrCandidates(ip, status, options)) {
    try {
      if (await hostHasIp(candidate, ip)) {
        host = candidate;
        break;
      }
    } catch (err) {
      // try the next PTR candidate
      noteLookupError(status, err);
    }
  }

  if (!host && status.error) throw new LookupFailedError(status.error);
  cacheSet(fcrdnsCache, ip, host, host ? PTR_CACHE_TTL_MS : NEG_CACHE_TTL_MS);
  return host;
}

async function hostHasIp(host: string, ip: string): Promise<boolean> {
  const addresses = isIPv6(ip)
    ? await timedLookup(() => dns.resolve6(host), DNS_TIMEOUT_MS, `AAAA ${host}`)
    : await timedLookup(() => dns.resolve4(host), DNS_TIMEOUT_MS, `A ${host}`);
  return addresses.some((address) => normalizeIp(address) === normalizeIp(ip));
}

function normalizeIp(ip: string): string {
  try {
    return ipaddrLib.parse(ip).toNormalizedString();
  } catch {
    return ip;
  }
}

function isIPv6(ip: string): boolean {
  try {
    return ipaddrLib.parse(ip).kind() === 'ipv6';
  } catch {
    return ip.includes(':');
  }
}

// ──────────────────────────────────────────────────────────────────────
// SPF expansion
// ──────────────────────────────────────────────────────────────────────

const SPF_VERSION = /^v=spf1(?: |$)/i;
const SPF_MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
// Terms that cost a DNS lookup when evaluated (RFC 7208 §4.6.4). redirect= is
// counted where it is followed.
const SPF_LOOKUP_MECHANISMS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);

// A host name in which every % starts a valid macro (RFC 7208 §7.1). The macros c, r
// and t are for explanations only.
const SPF_DOMAIN_SPEC = /^(?:[^%]|%[%_-]|%\{[slodiphv](?:0*[1-9]\d*)?r?[.\-+,/_=]*\})+$/i;
const SPF_MACRO = /%(?:([%_-])|\{([a-z])(\d*)(r?)([.\-+,/_=]*)\})/gi;

/** Splits a mechanism into qualifier, name and argument: `~mx:host/24` is `~`, `mx`, `host/24`. */
function parseSpfMechanism(term: string) {
  const match = /^([+\-~?]?)([a-z0-9]+)(?:(:)(.*)|(\/.*))?$/i.exec(term);
  if (!match || !SPF_MECHANISMS.has(match[2].toLowerCase())) return null;
  return {
    qualifier: (match[1] || '+') as SpfQualifier,
    name: match[2].toLowerCase(),
    hasColon: match[3] !== undefined,
    argument: match[4] ?? match[5] ?? '',
  };
}

/**
 * The mechanisms and the redirect of an SPF record, or null when a term
 * anywhere in it is invalid (RFC 7208 §4.6).
 */
function parseSpfRecord(record: string) {
  const mechanisms: Array<NonNullable<ReturnType<typeof parseSpfMechanism>>> = [];
  const modifiers = new Map<string, string>();
  for (const term of record.split(/\s+/).slice(1).filter(Boolean)) {
    const modifier = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(term);
    if (modifier) {
      const name = modifier[1].toLowerCase();
      // Unknown modifiers are ignored; these two may appear once (§6).
      if (name !== 'redirect' && name !== 'exp') continue;
      if (modifiers.has(name) || !modifier[2]) return null;
      if (name === 'redirect' && !SPF_DOMAIN_SPEC.test(modifier[2])) return null;
      modifiers.set(name, modifier[2]);
      continue;
    }

    const mechanism = parseSpfMechanism(term);
    if (!mechanism) return null;
    const { name, argument, hasColon } = mechanism;
    const valid =
      name === 'all'
        ? !argument && !hasColon
        : name === 'ip4' || name === 'ip6'
          ? hasColon && parseSpfIpArgument(argument, name === 'ip4' ? 4 : 6) !== null
          : name === 'a' || name === 'mx'
            ? Boolean(parseSpfHostArgument(argument)) && (!hasColon || !/^(?:\/|$)/.test(argument))
            : name === 'ptr'
              ? hasColon
                ? SPF_DOMAIN_SPEC.test(argument)
                : !argument
              : hasColon && SPF_DOMAIN_SPEC.test(argument);
    if (!valid) return null;
    mechanisms.push(mechanism);
  }
  return { mechanisms, redirect: modifiers.get('redirect') ?? null };
}

/** Splits the `host/24//64` argument of an a or mx term; null when it is malformed. */
function parseSpfHostArgument(argument: string) {
  const match = /^([^/]*)(?:\/(\d{1,3}))?(?:\/\/(\d{1,3}))?$/.exec(argument);
  if (!match || (match[1] && !SPF_DOMAIN_SPEC.test(match[1]))) return null;
  const prefix4 = Number(match[2] ?? 32);
  const prefix6 = Number(match[3] ?? 128);
  return prefix4 <= 32 && prefix6 <= 128 ? { host: match[1], prefix4, prefix6 } : null;
}

/** The CIDR range of an ip4 or ip6 term; null when it is malformed. */
function parseSpfIpArgument(argument: string, family: 4 | 6): string | null {
  const max = family === 4 ? 32 : 128;
  const match = /^([^/]+)(?:\/(\d{1,3}))?$/.exec(argument);
  if (!match || net.isIP(match[1]) !== family || Number(match[2] ?? max) > max) return null;
  return `${match[1]}/${match[2] ?? max}`;
}

/** What the SPF macros stand for; a macro without a value cannot be expanded. */
type SpfMacroValues = Partial<Record<string, string>>;

/** The values of the `i` and `v` macros (RFC 7208 §7.3). */
function spfIpMacros(ip: string): SpfMacroValues {
  const parsed = ipaddrLib.parse(ip);
  if (parsed.kind() === 'ipv4') return { i: parsed.toString(), v: 'in-addr' };
  const hex = parsed.toByteArray().map((byte) => byte.toString(16).padStart(2, '0'));
  return { i: [...hex.join('')].join('.'), v: 'ip6' };
}

/** Expands the macros of a host name (RFC 7208 §7); null when one of them has no value. */
function expandSpfMacros(spec: string, values: SpfMacroValues): string | null {
  let complete = true;
  const host = spec.replace(
    SPF_MACRO,
    (
      _macro,
      literal: string,
      letter: string,
      digits: string,
      reverse: string,
      delimiters: string
    ) => {
      if (literal) return literal === '%' ? '%' : literal === '_' ? ' ' : '%20';
      const value = values[letter.toLowerCase()];
      if (value === undefined) {
        complete = false;
        return '';
      }
      let parts = [''];
      for (const char of value) {
        if ((delimiters || '.').includes(char)) parts.push('');
        else parts[parts.length - 1] += char;
      }
      if (reverse) parts.reverse();
      if (digits) parts = parts.slice(-Number(digits));
      return parts.join('.');
    }
  );
  if (!complete) return null;
  // A name that became too long loses labels on the left.
  let name = host;
  while (name.length > 253 && name.includes('.')) name = name.slice(name.indexOf('.') + 1);
  return name;
}

/** The name cannot exist, for example because a label is too long. Asking again cannot help. */
function isInvalidDnsName(error: unknown): boolean {
  return (error as { code?: unknown }).code === 'EBADNAME';
}

function noteSpfLookupError(status: LookupStatus, error: unknown): void {
  if (!isInvalidDnsName(error)) noteLookupError(status, error);
}

/**
 * Whether a host name of `ip` that resolves back to it is `target` or below it (RFC 7208
 * §5.5), with the number of void lookups. `matches` is null when a failed lookup leaves that open.
 */
async function evaluateSpfPtr(
  ip: string,
  target: string,
  options: LookupOptions
): Promise<{ matches: boolean | null; voidLookups: number }> {
  const status: LookupStatus = { error: null };
  const domain = target.toLowerCase().replace(/\.$/, '');
  const hosts = await resolvePtrCandidates(ip, status, options);
  const voidLookups = hosts.length === 0 && !status.error ? 1 : 0;
  for (const host of hosts.slice(0, SPF_LOOKUP_LIMIT)) {
    if (host !== domain && !host.endsWith(`.${domain}`)) continue;
    try {
      if (await hostHasIp(host, ip)) return { matches: true, voidLookups };
    } catch (err) {
      noteSpfLookupError(status, err);
    }
  }
  return { matches: status.error ? null : false, voidLookups };
}

/** The rules of a term that matches every address. */
function matchEveryIp(qualifier: SpfQualifier): SpfRule[] {
  return [
    { qualifier, range: '0.0.0.0/0' },
    { qualifier, range: '::/0' },
  ];
}

/** The terms that were not evaluated. */
export function unresolvedSpfTerms(rules: SpfRule[]): string[] {
  const terms = rules.flatMap((rule) =>
    'unresolved' in rule
      ? [rule.unresolved]
      : 'include' in rule
        ? unresolvedSpfTerms(rule.include)
        : []
  );
  return [...new Set(terms)];
}

/**
 * Whether a match authorizes the IP. An include matches only when its record
 * gives a pass (RFC 7208 §5.2). In the domain's own record a softfail or neutral
 * term counts as well: the operator declared the IP.
 */
function spfAuthorizes(rule: SpfRule, included: boolean): boolean {
  return included ? rule.qualifier === '+' : rule.qualifier !== '-';
}

function collectAuthorizedRanges(
  rules: SpfRule[],
  included = false,
  ranges = new Set<string>()
): Set<string> {
  for (const rule of rules) {
    if (!spfAuthorizes(rule, included)) continue;
    if ('range' in rule) {
      ranges.add(rule.range);
    } else if ('include' in rule) {
      collectAuthorizedRanges(rule.include, true, ranges);
    }
  }
  return ranges;
}

/**
 * Recursively expand `domain`'s SPF record into ordered rules and an explicit
 * list of authorized IPv4 / IPv6 CIDRs. Honors the RFC 7208 10-lookup ceiling.
 *
 * Returns `{ permerror: true }` when:
 *   - no SPF (TXT) record exists
 *   - the lookup limit is exceeded, or an mx term names more than ten hosts
 *   - more than two lookups found nothing
 *   - a record includes or redirects to itself, directly or through others
 *   - a term is unknown, malformed or a repeated redirect
 *   - a record could not be read; `lookupError` then says why, unless its name is
 *     invalid. In a, mx, exists and ptr terms an invalid name is no match.
 *
 * exists, ptr and terms with macros can depend on the message. With `ip` they are
 * evaluated for that address, and expansion stops at the term that matches it.
 * What then still depends on the sender address or HELO name, and without `ip` on
 * the address, becomes an unresolved rule.
 *
 * `permerror=true` MUST NOT be treated as "authorized" — fall through to
 * other classification signals.
 */
export async function flattenSpf(
  domain: string,
  options: LookupOptions = {},
  ip?: string
): Promise<FlattenedSpf> {
  const cacheKey = ip ? `${domain} ${ip}` : domain;
  const cached = options.refresh ? undefined : cacheGet(spfCache, cacheKey);
  if (cached) return cached;

  const status: LookupStatus = { error: null };
  let lookupCount = 0;
  let voidLookupCount = 0;
  let ptrLookupFailed = false;
  let permerror = false;
  // The sender's domain is the checked one; its local part and the HELO name are unknown.
  const macros: SpfMacroValues = { o: domain, ...(ip ? spfIpMacros(ip) : {}) };

  // `parents` are the records that led here, to find loops.
  async function expand(d: string, parents: string[]): Promise<SpfRule[]> {
    const rules: SpfRule[] = [];
    const name = d.toLowerCase().replace(/\.$/, '');
    if (parents.includes(name)) permerror = true;
    if (permerror) return rules;
    const path = [...parents, name];
    const expandHost = (spec: string) => expandSpfMacros(spec, { ...macros, d: name });

    let txts: string[][];
    try {
      txts = await timedLookup(() => dns.resolveTxt(d), DNS_TIMEOUT_MS, `TXT ${d}`);
    } catch (err) {
      noteSpfLookupError(status, err);
      permerror = true;
      return rules;
    }

    const flatTxts = txts.map((parts) => parts.join('')).filter((s) => SPF_VERSION.test(s));
    // 0 = no SPF (treat as permerror so we don't mis-classify);
    // >1 = invalid (RFC 7208 §3.1) → permerror
    const record = flatTxts.length === 1 ? parseSpfRecord(flatTxts[0]) : null;
    if (!record) {
      permerror = true;
      return rules;
    }

    for (const { name: mechanism, qualifier, argument, hasColon } of record.mechanisms) {
      if (ip && rules.some((rule) => ipMatchesSpfRule(ip, rule))) return rules;
      const unresolved = { qualifier, unresolved: `${mechanism}${hasColon ? ':' : ''}${argument}` };
      if (SPF_LOOKUP_MECHANISMS.has(mechanism) && ++lookupCount > SPF_LOOKUP_LIMIT) {
        permerror = true;
        return rules;
      }

      if (mechanism === 'all') {
        if (qualifier === '+') rules.push(...matchEveryIp(qualifier));
        // Nothing after `all` is evaluated, redirect included (RFC 7208 §5.1).
        return rules;
      } else if (mechanism === 'ip4' || mechanism === 'ip6') {
        const range = parseSpfIpArgument(argument, mechanism === 'ip4' ? 4 : 6);
        if (range) rules.push({ qualifier, range });
      } else if (mechanism === 'a' || mechanism === 'mx') {
        const target = parseSpfHostArgument(argument);
        if (!target) continue;
        const host = target.host ? expandHost(target.host) : d;
        if (host === null) {
          rules.push(unresolved);
          continue;
        }
        let hosts = [host];
        if (mechanism === 'mx') {
          const mxDomain = hosts[0];
          try {
            const mx = await timedLookup(
              () => dns.resolveMx(mxDomain),
              DNS_TIMEOUT_MS,
              `MX ${mxDomain}`
            );
            if (mx.length === 0) voidLookupCount += 1;
            hosts = mx
              .map((entry) => entry.exchange)
              .filter((exchange) => !NULL_MX_EXCHANGES.has(exchange));
          } catch (err) {
            noteSpfLookupError(status, err);
            if (isRawDnsMiss(err)) voidLookupCount += 1;
            hosts = []; // MX missing is not fatal
          }
          if (hosts.length > SPF_LOOKUP_LIMIT) {
            permerror = true;
            return rules;
          }
        }
        for (const host of hosts) {
          const ranges = await resolveHostRanges(host, target, status);
          if (ranges?.length === 0) voidLookupCount += 1;
          for (const range of ranges ?? []) rules.push({ qualifier, range });
        }
      } else if (mechanism === 'exists') {
        const host = expandHost(argument);
        if (host === null) {
          rules.push(unresolved);
          continue;
        }
        try {
          // An A lookup, for IPv6 clients too (RFC 7208 §5.7).
          const a = await timedLookup(() => dns.resolve4(host), DNS_TIMEOUT_MS, `A ${host}`);
          if (a.length === 0) voidLookupCount += 1;
          else rules.push(...matchEveryIp(qualifier));
        } catch (err) {
          noteSpfLookupError(status, err);
          if (isRawDnsMiss(err)) voidLookupCount += 1;
        }
      } else if (mechanism === 'ptr') {
        const target = expandHost(argument || name);
        if (!ip || target === null) {
          rules.push(unresolved);
          continue;
        }
        const { matches, voidLookups } = await evaluateSpfPtr(ip, target, options);
        voidLookupCount += voidLookups;
        if (matches === null) {
          ptrLookupFailed = true;
          rules.push(unresolved);
        } else if (matches) rules.push(...matchEveryIp(qualifier));
      } else if (mechanism === 'include') {
        const target = expandHost(argument);
        if (target === null) {
          rules.push(unresolved);
          continue;
        }
        rules.push({ qualifier, include: await expand(target, path) });
        if (permerror) return rules;
      }
      if (voidLookupCount > SPF_VOID_LOOKUP_LIMIT) {
        permerror = true;
        return rules;
      }
    }
    if (ip && rules.some((rule) => ipMatchesSpfRule(ip, rule))) return rules;

    if (record.redirect !== null) {
      if (++lookupCount > SPF_LOOKUP_LIMIT) {
        permerror = true;
        return rules;
      }
      const target = expandHost(record.redirect);
      if (target === null) {
        rules.push({ qualifier: '+', unresolved: `redirect=${record.redirect}` });
      } else {
        rules.push(...(await expand(target, path)));
      }
    }
    return rules;
  }

  const rules = await expand(domain, []);
  const ranges = [...collectAuthorizedRanges(rules)];

  const result: FlattenedSpf = {
    ipv4: ranges.filter((range) => !range.includes(':')),
    ipv6: ranges.filter((range) => range.includes(':')),
    rules,
    permerror,
    lookupError: status.error,
  };
  if (!status.error && !ptrLookupFailed) {
    cacheSet(spfCache, cacheKey, result, permerror ? NEG_CACHE_TTL_MS : SPF_CACHE_TTL_MS);
  }
  return result;
}

// ──────────────────────────────────────────────────────────────────────
// Live DNS snapshot for the issue/health UI
// ──────────────────────────────────────────────────────────────────────

// Default selectors scanned when we have no other hint about which DKIM
// keys a domain publishes. Order doesn't matter — we resolve in parallel
// and persist whatever responds. Anything not in this list will need to
// be discovered later from DMARC report dkim_selector hints.
const DEFAULT_DKIM_SELECTORS = [
  'default',
  'google',
  'k1',
  'k2',
  'k3',
  's1',
  's2',
  'mail',
  'dkim',
  'smtpapi',
  'mailgun',
  'sendgrid',
  'postmark',
  'mandrill',
  'ml',
];

export interface DomainDnsSnapshot {
  spfRecord: string | null;
  spfAuthorized: { ipv4: string[]; ipv6: string[] };
  spfRules: SpfRule[];
  spfPermerror: boolean;
  dmarcRecord: string | null;
  dkimRecords: Record<string, string>;
  mxHosts: string[];
  hasNullMx: boolean;
  daneRecords: Record<string, string[]>;
  /** The published records, one per line, whether valid or not. */
  mtaStsDnsRecord: string | null;
  /** True when senders would use the DNS record. */
  mtaStsDnsValid: boolean;
  mtaStsPolicyText: string | null;
  /** Mode of the retrieved policy; null when there is none or it cannot be parsed. */
  mtaStsPolicyMode: MtaStsMode | null;
  tlsRptRecord: string | null;
  bimiRecord: string | null;
  /** Why a record could not be checked, by check. Its value above is then unknown, not missing. */
  lookupErrors: Partial<Record<SnapshotCheck, string>>;
  checkedAt: Date;
}

export type SnapshotCheck = 'mx' | 'spf' | 'dmarc' | 'mta-sts' | 'tlsrpt' | 'dane' | 'bimi';

const dnsSnapshotCache = new Map<string, CacheEntry<DomainDnsSnapshot>>();

async function resolveMatchingTxt(
  name: string,
  pattern: RegExp,
  status: LookupStatus
): Promise<string[]> {
  try {
    const all = await timedLookup(() => dns.resolveTxt(name), DNS_TIMEOUT_MS, `TXT ${name}`);
    return all.map((parts) => parts.join('')).filter((record) => pattern.test(record));
  } catch (err) {
    noteLookupError(status, err);
    return [];
  }
}

/**
 * True when senders would use the MTA-STS records of a domain: exactly one
 * starts with `v=STSv1;`, and it has one valid id (RFC 8461 §3.1).
 */
export function isMtaStsDnsValid(records: string[]): boolean {
  const candidates = records.filter((record) => /^v=STSv1[ \t]*;/.test(record));
  if (candidates.length !== 1) return false;
  const fields = candidates[0].split(';').slice(1);
  if (!fields.at(-1)?.trim()) fields.pop();
  const parsed = fields.map((field) =>
    /^([a-z0-9][a-z0-9_.-]{0,31})[ \t]*=[ \t]*([\x21-\x3a\x3c\x3e-\x7e]+)$/i.exec(field.trim())
  );
  const ids = parsed.filter((field) => field?.[1].toLowerCase() === 'id');
  return parsed.every(Boolean) && ids.length === 1 && /^[a-z0-9]{1,32}$/i.test(ids[0]?.[2] ?? '');
}

// RFC 7505 "null MX" is a domain's explicit declaration that it accepts no
// mail at all: a single MX record pointing at the DNS root. Node's resolver
// normalizes the root name to an empty string, though some resolvers/tools
// (e.g. `dig`) render it as a literal "." — treat either as the sentinel, and
// never surface it as if it were a real mail host (probed, counted, etc.).
const NULL_MX_EXCHANGES = new Set(['', '.']);

async function resolveMxHosts(
  domain: string,
  status: LookupStatus
): Promise<{ hosts: string[]; hasNullMx: boolean }> {
  try {
    const records = await timedLookup(() => dns.resolveMx(domain), DNS_TIMEOUT_MS, `MX ${domain}`);
    const exchanges = [...new Set(records.map((record) => record.exchange.toLowerCase()))].sort();
    const hasNullMx = exchanges.some((exchange) => NULL_MX_EXCHANGES.has(exchange));
    return {
      hosts: exchanges.filter((exchange) => !NULL_MX_EXCHANGES.has(exchange)),
      hasNullMx,
    };
  } catch (err) {
    noteLookupError(status, err);
    return { hosts: [], hasNullMx: false };
  }
}

async function resolveTlsaRecords(mxHost: string, status: LookupStatus): Promise<string[]> {
  try {
    return await timedLookup(
      () => resolveTlsaRecordStrings(`_25._tcp.${mxHost}`, DNS_TIMEOUT_MS),
      DNS_TIMEOUT_MS,
      `TLSA _25._tcp.${mxHost}`
    );
  } catch (err) {
    noteLookupError(status, err);
    return [];
  }
}

// Redirects are refused: RFC 8461 §3.3 forbids following them for a policy.
async function fetchPublicHttpsText(
  urlValue: string,
  ms: number,
  dnsStatus: LookupStatus,
  serverStatus: LookupStatus
): Promise<string | null> {
  try {
    let deadline = 0;
    const { url, addresses } = await timedLookup(
      () => {
        deadline = createRequestDeadline(ms);
        return resolvePublicHttpsTarget(urlValue);
      },
      ms,
      'MTA-STS target resolution'
    );
    const address = addresses[0];

    return await new Promise<string | null>((resolve) => {
      let settled = false;
      const finish = (value: string | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(deadlineTimer);
        resolve(value);
      };
      const request = https.request(
        {
          protocol: 'https:',
          hostname: address,
          family: net.isIP(address),
          port: 443,
          path: `${url.pathname}${url.search}`,
          method: 'GET',
          servername: net.isIP(url.hostname) ? undefined : url.hostname,
          rejectUnauthorized: true,
          headers: {
            Host: url.hostname,
            'User-Agent': 'RobinAdmin/1.0',
            Accept: 'text/plain',
          },
        },
        (response) => {
          // Any other status is a failure to senders (RFC 8461 §3.3).
          if (response.statusCode !== 200) {
            response.resume();
            finish(null);
            return;
          }

          const chunks: Buffer[] = [];
          let size = 0;
          response.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > 256 * 1024) {
              request.destroy(new Error('Response is too large'));
              return;
            }
            chunks.push(chunk);
          });
          response.on('end', () => finish(Buffer.concat(chunks).toString('utf8')));
          // Closed before the end: the server broke off in the middle of the body.
          response.once('close', () => {
            if (settled) return;
            serverStatus.error = 'The policy server closed the connection early';
            finish(null);
          });
        }
      );

      const remaining = Math.max(1, remainingRequestTime(deadline));
      const deadlineTimer = setTimeout(
        () => request.destroy(new Error('Request deadline exceeded')),
        remaining
      );
      request.setTimeout(Math.min(ms, remaining), () =>
        request.destroy(new Error('Request timed out'))
      );
      request.once('error', (error) => {
        serverStatus.error = error.message;
        finish(null);
      });
      request.end();
    });
  } catch (err) {
    // A host with a private address is an answer: senders cannot use it.
    if (!(err instanceof NonPublicTargetError)) noteLookupError(dnsStatus, err);
    return null;
  }
}

const MTA_STS_MODES = ['enforce', 'testing', 'none'] as const;
export type MtaStsMode = (typeof MTA_STS_MODES)[number];
const MTA_STS_MAX_AGE_LIMIT = 31_557_600; // RFC 8461 §3.2

/** The mode of an MTA-STS policy, or null when a sender could not use the policy. */
export function parseMtaStsMode(policyText: string | null): MtaStsMode | null {
  if (!policyText) return null;
  const fields = new Map<string, string>();
  for (const line of policyText.split('\n')) {
    const separator = line.indexOf(':');
    if (separator <= 0) continue;
    const key = line.slice(0, separator).trim();
    // Only mx may repeat; the first of any other repeated field counts.
    if (!fields.has(key)) fields.set(key, line.slice(separator + 1).trim());
  }

  const mode = MTA_STS_MODES.find((candidate) => candidate === fields.get('mode'));
  const maxAge = fields.get('max_age') ?? '';
  if (
    !mode ||
    fields.get('version') !== 'STSv1' ||
    !/^\d{1,10}$/.test(maxAge) ||
    Number(maxAge) > MTA_STS_MAX_AGE_LIMIT ||
    (mode !== 'none' && !fields.get('mx'))
  ) {
    return null;
  }
  return mode;
}

async function resolveDkimTxt(
  selector: string,
  domain: string,
  status: LookupStatus
): Promise<string | null> {
  try {
    const all = await timedLookup(
      () => dns.resolveTxt(`${selector}._domainkey.${domain}`),
      DNS_TIMEOUT_MS,
      `TXT ${selector}._domainkey.${domain}`
    );
    if (!all.length) return null;
    return all[0].join('');
  } catch (err) {
    noteLookupError(status, err);
    return null;
  }
}

/**
 * Resolves the live SPF + DMARC + observed DKIM records for `domain` and
 * returns them as a snapshot suitable for persisting to domain_health
 * and embedding in issue evidence. Cached for SPF_CACHE_TTL_MS so a
 * batch of issue creates for the same domain doesn't re-hit DNS, unless a
 * lookup failed. `refresh` skips the cache for a check that is repeated.
 *
 * Missing records come back as `null`. A record whose lookup failed is `null`
 * too, with the reason in `lookupErrors`: callers must not report it missing.
 */
export async function getDomainDnsRecords(
  domain: string,
  options: LookupOptions = {}
): Promise<DomainDnsSnapshot> {
  const cached = options.refresh ? undefined : cacheGet(dnsSnapshotCache, domain);
  if (cached) return cached;
  const newStatus = (): LookupStatus => ({ error: null });
  const status = {
    mx: newStatus(),
    spf: newStatus(),
    dmarc: newStatus(),
    'mta-sts': newStatus(),
    tlsrpt: newStatus(),
    dane: newStatus(),
    bimi: newStatus(),
  } satisfies Record<SnapshotCheck, LookupStatus>;
  const dkimStatus = newStatus();
  const policyServerStatus = newStatus();

  const [
    spfFlat,
    spfTxts,
    dmarcTxts,
    { hosts: mxHosts, hasNullMx },
    mtaStsTxts,
    tlsRptTxts,
    bimiTxts,
    mtaStsPolicyText,
    dkimTxts,
  ] = await Promise.all([
    flattenSpf(domain, options),
    resolveMatchingTxt(domain, SPF_VERSION, status.spf),
    resolveMatchingTxt(`_dmarc.${domain}`, /^v=dmarc1/i, status.dmarc),
    resolveMxHosts(domain, status.mx),
    resolveMatchingTxt(`_mta-sts.${domain}`, /^v=stsv1/i, status['mta-sts']),
    resolveMatchingTxt(`_smtp._tls.${domain}`, /^v=tlsrptv1/i, status.tlsrpt),
    resolveMatchingTxt(`default._bimi.${domain}`, /^v=bimi1/i, status.bimi),
    fetchPublicHttpsText(
      `https://mta-sts.${domain}/.well-known/mta-sts.txt`,
      DNS_TIMEOUT_MS,
      status['mta-sts'],
      policyServerStatus
    ),
    Promise.all(
      DEFAULT_DKIM_SELECTORS.map(async (sel) => ({
        sel,
        txt: await resolveDkimTxt(sel, domain, dkimStatus),
      }))
    ),
  ]);
  status.spf.error ??= spfFlat.lookupError;

  const dkimRecords: Record<string, string> = {};
  for (const r of dkimTxts) {
    if (r.txt) dkimRecords[r.sel] = r.txt;
  }

  const daneEntries = await Promise.all(
    mxHosts.map(async (mxHost) => [mxHost, await resolveTlsaRecords(mxHost, status.dane)] as const)
  );
  status.dane.error ??= status.mx.error;
  const daneRecords = Object.fromEntries(daneEntries.filter(([, records]) => records.length > 0));

  const snapshot: DomainDnsSnapshot = {
    spfRecord: spfTxts[0] ?? null,
    spfAuthorized: { ipv4: spfFlat.ipv4, ipv6: spfFlat.ipv6 },
    spfRules: spfFlat.rules,
    spfPermerror: spfFlat.permerror,
    dmarcRecord: dmarcTxts[0] ?? null,
    dkimRecords,
    mxHosts,
    hasNullMx,
    daneRecords,
    mtaStsDnsRecord: mtaStsTxts.join('\n') || null,
    mtaStsDnsValid: isMtaStsDnsValid(mtaStsTxts),
    mtaStsPolicyText,
    mtaStsPolicyMode: parseMtaStsMode(mtaStsPolicyText),
    tlsRptRecord: tlsRptTxts[0] ?? null,
    bimiRecord: bimiTxts[0] ?? null,
    lookupErrors: Object.fromEntries(
      Object.entries(status).flatMap(([check, { error }]) => (error ? [[check, error]] : []))
    ),
    checkedAt: new Date(),
  };
  if (![...Object.values(status), dkimStatus, policyServerStatus].some(({ error }) => error)) {
    cacheSet(dnsSnapshotCache, domain, snapshot, SPF_CACHE_TTL_MS);
  }
  return snapshot;
}

/** The ranges of a host's addresses, or null when none are known: a lookup failed or the name is invalid. */
async function resolveHostRanges(
  host: string,
  prefixes: { prefix4: number; prefix6: number },
  status: LookupStatus
): Promise<string[] | null> {
  const ranges: string[] = [];
  const own: LookupStatus = { error: null };
  let invalid = false;
  try {
    const a = await timedLookup(() => dns.resolve4(host), DNS_TIMEOUT_MS, `A ${host}`);
    ranges.push(...a.map((ip) => `${ip}/${prefixes.prefix4}`));
  } catch (err) {
    invalid = isInvalidDnsName(err);
    noteSpfLookupError(own, err);
  }
  try {
    const aaaa = await timedLookup(() => dns.resolve6(host), DNS_TIMEOUT_MS, `AAAA ${host}`);
    ranges.push(...aaaa.map((ip) => `${ip}/${prefixes.prefix6}`));
  } catch (err) {
    invalid = isInvalidDnsName(err);
    noteSpfLookupError(own, err);
  }
  status.error ??= own.error;
  return ranges.length === 0 && (own.error || invalid) ? null : ranges;
}

function rangeContains(range: string, ip: ipaddrLib.IPv4 | ipaddrLib.IPv6): boolean {
  try {
    const [network, prefix] = ipaddrLib.parseCIDR(range);
    // ipaddr.js's `match` accepts a parsed range + prefix length.
    return network.kind() === ip.kind() && ip.match([network as never, prefix]);
  } catch {
    return false; // malformed CIDR
  }
}

/** Whether `ip` matches the rule; null when that depends on an unresolved term. */
function ipMatchesSpfRule(ip: string, rule: SpfRule): boolean | null {
  if ('unresolved' in rule) return null;
  if ('include' in rule) return ipMatchesSpf(ip, rule.include, true);
  try {
    return rangeContains(rule.range, ipaddrLib.parse(ip));
  } catch {
    return false;
  }
}

/**
 * True if `ip` is authorized by the expanded SPF rules: the first rule that
 * matches decides, and an include matches when its own rules give a pass.
 * Null when an unresolved term before that could decide otherwise.
 */
export function ipMatchesSpf(ip: string, rules: SpfRule[], included = false): boolean | null {
  const possible = new Set<boolean>();
  let matched = false;
  for (const rule of rules) {
    const matches = ipMatchesSpfRule(ip, rule);
    if (matches !== false) possible.add(spfAuthorizes(rule, included));
    if (matches) {
      matched = true;
      break;
    }
  }
  if (!matched) possible.add(false);
  return possible.size === 1 ? possible.has(true) : null;
}

/**
 * Whether the SPF record of `domain`, already expanded into `spf`, covers `ip`. The
 * record is expanded again for that IP when a term depends on it. `covered` is null
 * when it cannot be told; `unresolved` then names the terms. Rejects when a lookup failed.
 */
export async function checkSpfIp(
  domain: string,
  ip: string,
  spf: Pick<FlattenedSpf, 'rules' | 'permerror'>,
  options: LookupOptions = {}
): Promise<{ covered: boolean | null; permerror: boolean; unresolved: string[] }> {
  // An IPv4-mapped IPv6 address is treated as the IPv4 address (RFC 7208 §5).
  const client = ipaddrLib.process(ip).toString();
  let { rules, permerror } = spf;
  // Even when another term covers the IP: a term before it can make the record invalid.
  if (!permerror && unresolvedSpfTerms(rules).length > 0) {
    const evaluated = await flattenSpf(domain, options, client);
    if (evaluated.lookupError) throw new LookupFailedError(evaluated.lookupError);
    ({ rules, permerror } = evaluated);
  }
  return { covered: ipMatchesSpf(client, rules), permerror, unresolved: unresolvedSpfTerms(rules) };
}

// ──────────────────────────────────────────────────────────────────────
// Org-domain alignment via PSL
// ──────────────────────────────────────────────────────────────────────

/**
 * True if `host` shares an organizational domain (per the Public Suffix
 * List) with `reportDomain`. This is the "relaxed alignment" rule used
 * by DMARC itself — `mta1.example.com` and `bounces.example.com` both
 * align with `example.com`, but `mta1.example.net` does not.
 */
export function hostAlignsWithDomain(host: string, reportDomain: string): boolean {
  if (!host) return false;
  const hostOrg = psl.get(host.toLowerCase());
  const domainOrg = psl.get(reportDomain.toLowerCase());
  return !!hostOrg && !!domainOrg && hostOrg === domainOrg;
}

// ──────────────────────────────────────────────────────────────────────
// Classification
// ──────────────────────────────────────────────────────────────────────

const FORWARDER_HINT_PATTERNS = [
  /(^|\.)mailman(?:[0-9]+)?\./i,
  /(^|\.)listserv\./i,
  /\.lists\./i,
  /\.fwd\./i,
  /\.forward\./i,
  /(^|\.)protection\.outlook\.com$/i,
  /(^|\.)googlemail\.com$/i,
];

function looksLikeForwarderHost(host: string | null): boolean {
  if (!host) return false;
  return FORWARDER_HINT_PATTERNS.some((re) => re.test(host));
}

/**
 * Compute classification + confidence for a single source IP.
 */
export async function enrichSender(input: SenderEnrichmentInput): Promise<SenderEnrichmentResult> {
  const { sourceIp, reportDomain, counts } = input;
  const safeTotal = Math.max(counts.total, 1);
  const dkimPassRate = counts.dkimPass / safeTotal;
  const spfPassRate = counts.spfPass / safeTotal;

  // Lookups in parallel — failures degrade gracefully.
  const [ptrHost, rdnsHost, spfFlat] = await Promise.all([
    resolvePtrHost(sourceIp).catch(() => null),
    resolveFcrdns(sourceIp).catch(() => null),
    flattenSpf(reportDomain).catch(() => ({ rules: [], permerror: true })),
  ]);

  const displayHost = rdnsHost ?? ptrHost;
  const aligns = rdnsHost ? hostAlignsWithDomain(rdnsHost, reportDomain) : false;
  const inSpf = await checkSpfIp(reportDomain, sourceIp, spfFlat).then(
    ({ covered, permerror }) => !permerror && covered === true,
    () => false
  );

  // Precedence:
  //   own_server > authorized > forwarder > suspicious_forwarder > unknown
  if (rdnsHost && aligns) {
    return {
      classification: 'own_server',
      confidence: 0.95,
      ptrHost,
      rdnsHost,
      rdnsAlignsWithDomain: true,
      spfAuthorized: inSpf,
      reason: `FCrDNS host ${rdnsHost} shares org-domain with ${reportDomain}`,
    };
  }

  if (inSpf) {
    return {
      classification: 'authorized',
      confidence: 0.9,
      ptrHost,
      rdnsHost,
      rdnsAlignsWithDomain: false,
      spfAuthorized: true,
      reason: `Source IP listed in ${reportDomain}'s SPF record`,
    };
  }

  // Forwarder territory: DKIM-aligned pass without SPF authorization.
  // We trust `dkim = pass` from the report's `policy_evaluated`, since
  // the receiving MTA has already verified the signature.
  if (dkimPassRate >= 0.8 && counts.dkimPass > 0) {
    return {
      classification: 'forwarder',
      confidence: dkimPassRate,
      ptrHost,
      rdnsHost,
      rdnsAlignsWithDomain: false,
      spfAuthorized: false,
      reason: looksLikeForwarderHost(displayHost)
        ? `DKIM-pass without SPF; PTR ${displayHost} matches a known forwarder pattern`
        : `DKIM-pass without SPF — likely compliant forwarder`,
    };
  }

  // Some DKIM passes but mostly fails — looks like a forwarder that's
  // mangling messages, or something pretending to be one.
  if (dkimPassRate > 0 && dkimPassRate < 0.8) {
    return {
      classification: 'suspicious_forwarder',
      confidence: 1 - dkimPassRate,
      ptrHost,
      rdnsHost,
      rdnsAlignsWithDomain: false,
      spfAuthorized: false,
      reason: `Partial DKIM-pass (${(dkimPassRate * 100).toFixed(0)}%) without SPF — broken forwarder or impersonation`,
    };
  }

  // Forwarder-shaped hostname with no DKIM evidence — still suspicious
  // (we don't have proof either way), bucket as such for review.
  if (looksLikeForwarderHost(displayHost) && counts.dkimPass === 0) {
    return {
      classification: 'suspicious_forwarder',
      confidence: 0.6,
      ptrHost,
      rdnsHost,
      rdnsAlignsWithDomain: false,
      spfAuthorized: false,
      reason: `PTR ${displayHost} looks like a forwarder but DKIM never passed`,
    };
  }

  return {
    classification: 'unknown',
    confidence: 0.5,
    ptrHost,
    rdnsHost,
    rdnsAlignsWithDomain: false,
    spfAuthorized: false,
    reason: spfFlat.permerror
      ? `Could not resolve SPF for ${reportDomain}; SPF unauthorized; SPF pass-rate ${(spfPassRate * 100).toFixed(0)}%, DKIM pass-rate ${(dkimPassRate * 100).toFixed(0)}%`
      : `Not in ${reportDomain}'s SPF, no DKIM pass, no FCrDNS alignment`,
  };
}
