import { isIP } from 'node:net';

/** An IPv4-mapped address as canonical IPv6 writes it (`::ffff:7f00:1`). */
const IPV4_MAPPED_HEX = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/;

/**
 * One IP address in the one form it is compared in, or `undefined` when it is
 * not a single IP address.
 *
 * IPv4 stays as is. IPv6 is written in canonical form, the form Node reports a
 * socket's peer in (lowercase, no leading zeros, the longest run of zero
 * groups as `::`), and an IPv4-mapped address in either written form
 * (`::ffff:192.0.2.5` or `::ffff:c000:205`) becomes plain IPv4. A zone id
 * (`fe80::1%eth0`) is not accepted.
 */
export function canonicalAddress(address: string): string | undefined {
  const family = isIP(address);
  if (family === 4) return address;
  if (family !== 6) return undefined;
  let canonical: string;
  try {
    canonical = new URL(`http://[${address}]/`).hostname.slice(1, -1);
  } catch {
    return undefined;
  }
  const mapped = IPV4_MAPPED_HEX.exec(canonical);
  if (!mapped) return canonical;
  const high = parseInt(mapped[1] ?? '', 16);
  const low = parseInt(mapped[2] ?? '', 16);
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}
