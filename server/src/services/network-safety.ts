import dns from 'node:dns/promises';
import net from 'node:net';
import ipaddr from 'ipaddr.js';
import { isRawDnsMiss } from './dns-records.js';

type LookupAll = (
  hostname: string,
  options: { all: true; verbatim: true }
) => Promise<Array<{ address: string; family: number }>>;

/** The target was resolved, but it may not be contacted. */
export class NonPublicTargetError extends Error {}

/**
 * The A and AAAA addresses of a host. Unlike dns.lookup, which has four threads
 * for the whole process, names that do not answer cannot hold up other lookups.
 */
export async function resolveAddressRecords(hostname: string): Promise<string[]> {
  const answers = await Promise.allSettled([dns.resolve4(hostname), dns.resolve6(hostname)]);
  const addresses = answers.flatMap((answer) =>
    answer.status === 'fulfilled' ? answer.value : []
  );
  if (addresses.length > 0) return addresses;
  const errors = answers.flatMap((answer) => (answer.status === 'rejected' ? [answer.reason] : []));
  if (errors.length === 0) return [];
  throw errors.find((error) => !isRawDnsMiss(error)) ?? errors[0];
}

const lookupAddressRecords: LookupAll = async (hostname) =>
  (await resolveAddressRecords(hostname)).map((address) => ({
    address,
    family: net.isIP(address),
  }));

export function isPrivateOrLocalIp(ip: string): boolean {
  try {
    const parsed = ipaddr.parse(ip);
    return parsed.range() !== 'unicast';
  } catch {
    return true;
  }
}

export function publicProbeAddresses(addresses: string[]): string[] {
  return [...new Set(addresses)].filter((address) => !isPrivateOrLocalIp(address));
}

export async function resolvePublicAddresses(
  hostname: string,
  lookup: LookupAll = lookupAddressRecords
): Promise<string[]> {
  const addresses = net.isIP(hostname)
    ? [hostname]
    : (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address);

  if (addresses.length === 0 || addresses.some(isPrivateOrLocalIp)) {
    throw new NonPublicTargetError(
      'Target does not resolve exclusively to public unicast addresses'
    );
  }

  return publicProbeAddresses(addresses);
}

export async function resolvePublicHttpsTarget(
  urlValue: string,
  lookup?: LookupAll
): Promise<{ url: URL; addresses: string[] }> {
  const url = new URL(urlValue);
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    (url.port && url.port !== '443')
  ) {
    throw new Error('Target must be an unauthenticated HTTPS URL on port 443');
  }

  return {
    url,
    addresses: await resolvePublicAddresses(url.hostname, lookup),
  };
}
