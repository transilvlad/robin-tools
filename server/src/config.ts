import net from 'node:net';

export type DeploymentMode = 'module' | 'standalone';
export type StandaloneAuthMode = 'none' | 'basic';

export interface Config {
  postgres: {
    host: string;
    port: number;
    database: string;
    user: string;
    password: string;
  };
  port: number;
  nodeEnv: string;
  logLevel: string;
  proxySecret: string;
  moduleIdentityTrust: string;
  allowPrivateNetworkDiagnostics: boolean;
  /** Days to keep check history; 0 keeps it until it is deleted by hand. */
  historyRetentionDays: number;
  deploymentMode: DeploymentMode;
  /** Reverse proxies, besides loopback, whose X-Forwarded-For names the client in standalone mode. */
  trustedProxies: string[];
  standaloneAuth: {
    mode: StandaloneAuthMode;
    username: string;
    passwordHash: string;
  };
}

function getEnv(key: string, fallback?: string): string {
  const value = process.env[key];
  if (value !== undefined) {
    return value;
  }
  if (fallback !== undefined) {
    return fallback;
  }
  throw new Error(`Missing required environment variable: ${key}`);
}

function getEnvInt(key: string, fallback: number): number {
  const value = process.env[key];
  if (!value) {
    return fallback;
  }
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Invalid integer environment variable: ${key}`);
  }
  return parsed;
}

function getHistoryRetentionDays(): number {
  const key = 'ROBIN_TOOLS_HISTORY_RETENTION_DAYS';
  const value = (process.env[key] ?? '').trim();
  // Rows are deleted by this number, so a typo must not turn into another one.
  if (value && !/^\d{1,5}$/.test(value)) {
    throw new Error(`Invalid integer environment variable: ${key}`);
  }
  return Number(value);
}

// Only addresses and ranges: `true` or a hop count would let any client pick the
// address that its failed logins are counted against.
export function parseTrustedProxies(value: string): string[] {
  if (!value.trim()) {
    return [];
  }
  return value.split(',').map((item) => {
    const proxy = item.trim();
    const [address, prefix, ...rest] = proxy.split('/');
    const family = address.includes('%') ? 0 : net.isIP(address);
    const validPrefix =
      prefix === undefined ||
      (/^[1-9]\d{0,2}$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128));
    if (!family || !validPrefix || rest.length > 0) {
      throw new Error(
        `Invalid ROBIN_TOOLS_TRUSTED_PROXIES entry "${proxy}": use IP addresses or CIDR ranges`
      );
    }
    return proxy;
  });
}

// The Compose files send `default` when the owner set nothing. The gateway of the
// container's network is then trusted only while the port is published on
// loopback: on any other address Docker can pass outside connections through the
// gateway, and each could name the address its failed logins are counted against.
export function resolveTrustedProxies(
  value: string,
  bindAddress: string,
  gateway: string
): string[] {
  if (value.trim() !== 'default') {
    return parseTrustedProxies(value);
  }
  return isLoopback(bindAddress) ? parseTrustedProxies(gateway) : [];
}

export function isLoopback(address: string): boolean {
  const value = address.trim().replace(/^\[|\]$/g, '');
  return value === '' || value === '::1' || (net.isIPv4(value) && value.startsWith('127.'));
}

function getDeploymentMode(): DeploymentMode {
  const value = (process.env.DEPLOYMENT_MODE ?? 'module').toLowerCase();
  return value === 'standalone' ? 'standalone' : 'module';
}

function getStandaloneAuthMode(): StandaloneAuthMode {
  const value = (process.env.ROBIN_TOOLS_AUTH_MODE ?? 'basic').toLowerCase();
  return value === 'none' ? 'none' : 'basic';
}

export const config: Config = {
  postgres: {
    host: process.env.DB_HOST ?? getEnv('POSTGRES_HOST', 'postgres-backend'),
    port: getEnvInt('DB_PORT', getEnvInt('POSTGRES_PORT', 5432)),
    database: process.env.DB_NAME ?? getEnv('POSTGRES_DB', 'robin'),
    user: process.env.DB_USER ?? getEnv('POSTGRES_USER', 'robin'),
    password: process.env.DB_PASSWORD ?? getEnv('POSTGRES_PASSWORD', 'robin'),
  },
  port: getEnvInt('PORT', 3003),
  nodeEnv: getEnv('NODE_ENV', 'production'),
  logLevel: getEnv('LOG_LEVEL', 'info'),
  proxySecret: getEnv('MODULE_PROXY_SECRET', 'dev-secret-change-in-production'),
  moduleIdentityTrust: getEnv('ROBIN_ADMIN_IDENTITY_TRUST_JSON', ''),
  allowPrivateNetworkDiagnostics: ['1', 'true', 'yes'].includes(
    (process.env.ROBIN_TOOLS_ALLOW_PRIVATE_PROBES ?? '').toLowerCase()
  ),
  historyRetentionDays: getHistoryRetentionDays(),
  deploymentMode: getDeploymentMode(),
  trustedProxies: resolveTrustedProxies(
    getEnv('ROBIN_TOOLS_TRUSTED_PROXIES', ''),
    getEnv('ROBIN_TOOLS_BIND_ADDRESS', ''),
    getEnv('ROBIN_TOOLS_GATEWAY', '')
  ),
  standaloneAuth: {
    mode: getStandaloneAuthMode(),
    username: getEnv('ROBIN_TOOLS_AUTH_USERNAME', 'admin'),
    passwordHash: getEnv('ROBIN_TOOLS_AUTH_PASSWORD_HASH', ''),
  },
};
