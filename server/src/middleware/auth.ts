import { createHash, timingSafeEqual } from 'node:crypto';
import bcrypt from 'bcryptjs';
import type { NextFunction, Request, Response } from 'express';
import ipaddr from 'ipaddr.js';
import { config } from '../config.js';
import { query } from '../db/connection.js';
import { logger } from '../logger.js';
import {
  createIdentityVerifier,
  createPostgresReplayStore,
  identityRequestBody,
  pinnedIdentityTrust,
  ReplayStoreUnavailableError,
} from '../services/module-identity-protocol.js';

// Constant-time comparison: hashing first guarantees equal-length buffers so
// timingSafeEqual never short-circuits on a length mismatch, avoiding a
// timing side-channel that could otherwise leak information about the secret.
function safeSecretEquals(a: string, b: string): boolean {
  const hashedA = createHash('sha256').update(a).digest();
  const hashedB = createHash('sha256').update(b).digest();
  return timingSafeEqual(hashedA, hashedB);
}

export type ModuleAdminRole = 'viewer' | 'editor' | 'admin';

export interface ModuleAdminContext {
  adminId: number;
  uid?: string;
  /** The verified principal; API keys share adminId 0 and differ only here. */
  sub?: string;
  name: string;
  email: string;
  role: ModuleAdminRole;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace -- required by Express's own Request augmentation pattern
  namespace Express {
    interface Request {
      moduleAdmin?: ModuleAdminContext;
    }
  }
}

// Standalone mode has exactly one operator account, so it is modeled as a
// fixed admin context rather than a row looked up from a database.
const STANDALONE_ADMIN: ModuleAdminContext = {
  adminId: 1,
  name: 'Robin Tools',
  email: 'standalone@robin-tools.local',
  role: 'admin',
};

// Basic Auth has no built-in brute-force protection, so failed login
// attempts are throttled per source IP: after MAX_FAILED_ATTEMPTS failures
// within the window, further attempts are rejected with 429 until the
// window resets, regardless of whether the credentials would be correct.
const LOGIN_ATTEMPT_WINDOW_MS = 15 * 60_000;
const MAX_FAILED_ATTEMPTS = 10;
const FAILED_ATTEMPT_SWEEP_INTERVAL_MS = 60_000;
const failedAttempts = new Map<string, { count: number; resetAt: number }>();
let nextFailedAttemptSweep = 0;

// An IPv6 client has a whole /64 to send from, so its network is counted, not
// each address.
export function loginClientKey(ip: string): string {
  try {
    const address = ipaddr.process(ip);
    return address.kind() === 'ipv6'
      ? `${(address as ipaddr.IPv6).parts
          .slice(0, 4)
          .map((part) => part.toString(16))
          .join(':')}::/64`
      : address.toString();
  } catch {
    return ip;
  }
}

function clientIp(req: Request): string {
  return loginClientKey(req.ip ?? req.socket?.remoteAddress ?? 'unknown');
}

/** The clients with failed logins on record. */
export function failedLoginClientCount(): number {
  return failedAttempts.size;
}

function isLockedOut(ip: string): number | null {
  const bucket = failedAttempts.get(ip);
  if (!bucket) {
    return null;
  }
  if (bucket.resetAt <= Date.now()) {
    failedAttempts.delete(ip);
    return null;
  }
  if (bucket.count >= MAX_FAILED_ATTEMPTS) {
    return bucket.resetAt;
  }
  return null;
}

function recordFailedAttempt(ip: string): void {
  const now = Date.now();
  // A client that never returns would stay on record for good: every client
  // behind a trusted proxy has an entry of its own.
  if (now >= nextFailedAttemptSweep) {
    nextFailedAttemptSweep = now + FAILED_ATTEMPT_SWEEP_INTERVAL_MS;
    for (const [client, bucket] of failedAttempts) {
      if (bucket.resetAt <= now) {
        failedAttempts.delete(client);
      }
    }
  }
  const current = failedAttempts.get(ip);
  const bucket =
    !current || current.resetAt <= now
      ? { count: 0, resetAt: now + LOGIN_ATTEMPT_WINDOW_MS }
      : current;
  bucket.count += 1;
  failedAttempts.set(ip, bucket);
}

function clearFailedAttempts(ip: string): void {
  failedAttempts.delete(ip);
}

function requireStandaloneAuth(req: Request, res: Response, next: NextFunction): void {
  if (config.standaloneAuth.mode === 'none') {
    req.moduleAdmin = STANDALONE_ADMIN;
    next();
    return;
  }

  const ip = clientIp(req);

  const requestCredentials = () => {
    res.set('WWW-Authenticate', 'Basic realm="Robin Tools", charset="UTF-8"');
    res.status(401).json({
      success: false,
      error: 'Authentication required',
    });
  };
  const unauthorized = () => {
    recordFailedAttempt(ip);
    requestCredentials();
  };

  const lockedUntil = isLockedOut(ip);
  if (lockedUntil !== null) {
    res.set('Retry-After', String(Math.max(1, Math.ceil((lockedUntil - Date.now()) / 1000))));
    res.status(429).json({
      success: false,
      error: 'Too many failed login attempts. Try again later.',
    });
    return;
  }

  const header = (req.header('authorization') ?? '').trim();
  if (!header) {
    // Browsers ask without credentials first, so this is not a login attempt.
    requestCredentials();
    return;
  }
  const schemeEnd = header.indexOf(' ');
  if (schemeEnd <= 0 || header.slice(0, schemeEnd).toLowerCase() !== 'basic') {
    unauthorized();
    return;
  }

  const encodedCredentials = header.slice(schemeEnd + 1).trimStart();
  if (!encodedCredentials) {
    unauthorized();
    return;
  }

  let decoded: string;
  try {
    decoded = Buffer.from(encodedCredentials, 'base64').toString('utf8');
  } catch {
    unauthorized();
    return;
  }

  const separatorIndex = decoded.indexOf(':');
  if (separatorIndex < 0) {
    unauthorized();
    return;
  }

  const username = decoded.slice(0, separatorIndex);
  const password = decoded.slice(separatorIndex + 1);

  if (!config.standaloneAuth.passwordHash) {
    // Misconfiguration: basic auth requested but no hash configured. Fail
    // closed rather than silently accepting any credentials.
    unauthorized();
    return;
  }

  if (
    !safeSecretEquals(username, config.standaloneAuth.username) ||
    !bcrypt.compareSync(password, config.standaloneAuth.passwordHash)
  ) {
    unauthorized();
    return;
  }

  clearFailedAttempts(ip);
  req.moduleAdmin = STANDALONE_ADMIN;
  next();
}

// Assertion IDs are kept in the database, so every replica refuses an assertion used on another.
export const MODULE_IDENTITY_REPLAY_TABLE = 'robin_tools_module.module_identity_replay';
let verifyIdentity: ReturnType<typeof createIdentityVerifier> | undefined;
async function requireModuleAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
  const secret = req.header('x-robin-module-secret');
  if (!secret || !safeSecretEquals(secret, config.proxySecret)) {
    res.status(401).json({
      success: false,
      error: 'Unauthorized module request',
    });
    return;
  }

  try {
    verifyIdentity ??= createIdentityVerifier(
      pinnedIdentityTrust(config.moduleIdentityTrust),
      'robin-tools',
      undefined,
      createPostgresReplayStore(query, MODULE_IDENTITY_REPLAY_TABLE)
    );
    req.moduleAdmin = await verifyIdentity(
      req.get('x-robin-module-identity') ?? '',
      req.method,
      req.originalUrl,
      identityRequestBody(req),
      (name) => req.get(name)
    );
  } catch (error) {
    if (error instanceof ReplayStoreUnavailableError) {
      logger.warn('Refused a signed module request while its identity could not be checked', {
        error: error.message,
      });
      res.status(503).json({
        success: false,
        error: 'Module identity cannot be checked while the database is unavailable',
      });
      return;
    }
    res.status(401).json({
      success: false,
      error: 'Invalid signed module identity',
    });
    return;
  }

  next();
}

export async function requireAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
  if (config.deploymentMode === 'standalone') {
    requireStandaloneAuth(req, res, next);
    return;
  }

  await requireModuleAuth(req, res, next);
}
