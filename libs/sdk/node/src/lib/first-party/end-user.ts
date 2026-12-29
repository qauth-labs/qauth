import { FirstPartyError } from './errors.js';

/**
 * The end user's address (ADR-017 Decision 7, #717): every user of a backend
 * reaches the authorization server from the backend's address, so each
 * challenge request names the user's own in the signed client assertion. The
 * SDK derives it from what the backend itself saw: the peer of the app's
 * connection, and the chain of the proxies the backend operates. No free-form
 * address is accepted.
 *
 * Addresses are parsed here rather than with `node:net`, so the subpath runs
 * on any runtime with WebCrypto and `fetch`.
 */

/** The client assertion claim that carries the address. */
export const END_USER_IP_CLAIM = 'qauth_end_user_ip';

/** The longest address literal: an IPv4-mapped IPv6 address in full. */
const MAX_ADDRESS_LENGTH = 45;

/**
 * Where the user's app connected from, as this backend saw it.
 *
 * @experimental
 */
export interface EndUser {
  /**
   * The address of the TCP peer of the app's request, such as Node's
   * `req.socket.remoteAddress`. The key is required, so an app never forgets
   * the address the server's abuse limits count by.
   */
  readonly peerAddress: string | undefined;
  /**
   * The request's `X-Forwarded-For` header, or headers in order. Read only
   * when the peer is one of `trustedProxies`.
   */
  readonly forwardedFor?: string | readonly string[] | undefined;
  /**
   * The proxies this backend operates in front of itself: addresses and CIDR
   * ranges, such as `10.0.0.0/8`. Every other entry of the chain was written
   * by someone else. A range that trusts every address is refused.
   */
  readonly trustedProxies?: readonly string[];
}

/** An address as its bytes: 4 for IPv4, 16 for IPv6. */
type AddressBytes = readonly number[];

/** The bytes of a dotted-decimal IPv4 address, with no leading zeros. */
function parseIPv4(text: string): number[] | undefined {
  const parts = text.split('.');
  if (parts.length !== 4) return undefined;
  const bytes: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return undefined;
    const value = Number(part);
    if (value > 255) return undefined;
    bytes.push(value);
  }
  return bytes;
}

/** The bytes of a run of IPv6 groups, whose last may be an IPv4 address when `last`. */
function parseGroups(text: string, last: boolean): number[] | undefined {
  if (text === '') return [];
  const groups = text.split(':');
  const bytes: number[] = [];
  for (const [index, group] of groups.entries()) {
    if (last && index === groups.length - 1 && group.includes('.')) {
      const tail = parseIPv4(group);
      if (tail === undefined) return undefined;
      bytes.push(...tail);
      continue;
    }
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return undefined;
    const value = Number.parseInt(group, 16);
    bytes.push(value >> 8, value & 0xff);
  }
  return bytes;
}

/** The bytes of an IPv6 address, without a zone id. */
function parseIPv6(text: string): number[] | undefined {
  const halves = text.split('::');
  if (halves.length > 2) return undefined;
  const head = parseGroups(halves[0] ?? '', halves.length === 1);
  if (head === undefined) return undefined;
  if (halves.length === 1) return head.length === 16 ? head : undefined;
  const tail = parseGroups(halves[1] ?? '', true);
  // `::` stands for at least one group.
  if (tail === undefined || head.length + tail.length > 14) return undefined;
  return [
    ...head,
    ...Array<number>(16 - head.length - tail.length).fill(0),
    ...tail,
  ];
}

/** Whether `bytes` is an IPv4-mapped IPv6 address, `::ffff:0:0/96`. */
const isMapped = (bytes: AddressBytes): boolean =>
  bytes.length === 16 &&
  bytes.slice(0, 10).every((byte) => byte === 0) &&
  bytes[10] === 0xff &&
  bytes[11] === 0xff;

/**
 * The bytes of `text`, an IPv4-mapped IPv6 address as its IPv4 address;
 * `undefined` for anything else than one address literal. A zone id
 * (`fe80::1%eth0`) names an interface of this host, not an address of the
 * user, and is refused.
 */
function parseAddress(text: string): AddressBytes | undefined {
  if (text.length === 0 || text.length > MAX_ADDRESS_LENGTH) return undefined;
  const bytes = text.includes(':') ? parseIPv6(text) : parseIPv4(text);
  return bytes !== undefined && isMapped(bytes) ? bytes.slice(12) : bytes;
}

/** The one text form of an address: dotted decimal, or RFC 5952 for IPv6. */
function formatAddress(bytes: AddressBytes): string {
  if (bytes.length === 4) return bytes.join('.');
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2)
    groups.push(((bytes[i] ?? 0) << 8) | (bytes[i + 1] ?? 0));
  // RFC 5952: the longest run of two or more zero groups, the first of equals.
  let start = -1;
  let length = 1;
  for (let i = 0; i < 8; i += 1) {
    let end = i;
    while (end < 8 && groups[end] === 0) end += 1;
    if (end - i > length) {
      start = i;
      length = end - i;
    }
    if (end > i) i = end;
  }
  const hex = (part: number[]) =>
    part.map((group) => group.toString(16)).join(':');
  return start === -1
    ? hex(groups)
    : `${hex(groups.slice(0, start))}::${hex(groups.slice(start + length))}`;
}

/** A trusted address or range. */
interface Range {
  readonly bytes: AddressBytes;
  readonly bits: number;
}

function parseRange(entry: unknown): Range | undefined {
  if (typeof entry !== 'string') return undefined;
  const slash = entry.indexOf('/');
  const text = slash === -1 ? entry : entry.slice(0, slash);
  const bytes = parseAddress(text);
  if (bytes === undefined) return undefined;
  const most = bytes.length * 8;
  if (slash === -1) return { bytes, bits: most };
  const prefix = entry.slice(slash + 1);
  if (!/^(?:0|[1-9][0-9]{0,2})$/.test(prefix)) return undefined;
  // A prefix of an IPv4-mapped range counts from the start of the IPv6 address.
  const mapped = text.includes(':') && bytes.length === 4;
  const bits = Number(prefix) - (mapped ? 96 : 0);
  // `/0` would trust every address, and so take whatever the header says.
  return bits < 1 || bits > most ? undefined : { bytes, bits };
}

function inRange(address: AddressBytes, range: Range): boolean {
  if (address.length !== range.bytes.length) return false;
  for (let bit = 0; bit < range.bits; bit += 8) {
    const index = bit / 8;
    const left = range.bits - bit;
    const mask = left >= 8 ? 0xff : (0xff << (8 - left)) & 0xff;
    if (((address[index] ?? 0) & mask) !== ((range.bytes[index] ?? 0) & mask))
      return false;
  }
  return true;
}

/**
 * The end user's address, in its canonical form (ADR-017 Decision 7): the peer
 * address, unless it is one of `trustedProxies`; then the first address of the
 * forwarded chain, read from the right, that is not one of them, the walk
 * Fastify's `trustProxy` makes. When every address of the chain is trusted, the
 * farthest one. A trusted peer that sent no chain hides the user, so it is
 * refused rather than taken for the user.
 */
export function endUserIp(endUser: EndUser): string {
  if (
    typeof endUser !== 'object' ||
    endUser === null ||
    Array.isArray(endUser)
  ) {
    throw new FirstPartyError('invalid_end_user', { reason: 'missing' });
  }
  const { peerAddress, forwardedFor, trustedProxies = [] } = endUser;
  if (!Array.isArray(trustedProxies)) {
    throw new FirstPartyError('invalid_end_user', {
      reason: 'trusted_proxies',
    });
  }
  const ranges = trustedProxies.map((entry) => {
    const range = parseRange(entry);
    if (range === undefined) {
      throw new FirstPartyError('invalid_end_user', {
        reason: 'trusted_proxies',
      });
    }
    return range;
  });
  const isTrusted = (address: AddressBytes) =>
    ranges.some((range) => inRange(address, range));

  const peer =
    typeof peerAddress === 'string' ? parseAddress(peerAddress) : undefined;
  if (peer === undefined) {
    throw new FirstPartyError('invalid_end_user', { reason: 'peer_address' });
  }
  if (!isTrusted(peer)) return formatAddress(peer);

  const headers =
    typeof forwardedFor === 'string' ? [forwardedFor] : (forwardedFor ?? []);
  if (
    !Array.isArray(headers) ||
    !headers.every((header) => typeof header === 'string')
  ) {
    throw new FirstPartyError('invalid_end_user', { reason: 'forwarded_for' });
  }
  const chain = headers.flatMap((header: string) => header.split(','));
  for (let i = chain.length - 1; i >= 0; i -= 1) {
    const address = parseAddress((chain[i] ?? '').trim());
    if (address === undefined) break;
    if (!isTrusted(address) || i === 0) return formatAddress(address);
  }
  throw new FirstPartyError('invalid_end_user', { reason: 'forwarded_for' });
}
