import { BlockList, isIPv4, isIPv6 } from 'node:net';

/**
 * Whether an address is one `qauth cimd validate` may fetch a document from
 * without a server (#604): a public unicast address, as QAuth's egress client
 * requires of a client's URL (ADR-019 Decision 8). QAuth never fetches a
 * client's metadata document from any other, not even for a development
 * client, so neither does the CLI: the finding it prints is the one the
 * server would answer.
 *
 * - IPv4: every address outside the special-purpose ranges (RFC 6890 and its
 *   updates): this network, private, shared, loopback, link-local (the cloud
 *   metadata endpoints with it), the IETF protocol block, documentation,
 *   6to4 relay, benchmarking, multicast, reserved and broadcast.
 * - IPv6: only global unicast (`2000::/3`), outside its documentation,
 *   protocol-assignment (Teredo among them) and 6to4 ranges. So every form
 *   that carries an IPv4 address (mapped, NAT64) is refused too, as are
 *   loopback, link-local, unique-local and multicast.
 *
 * QAuth's server keeps its own list (`libs/server/egress`); this one is the
 * CLI's, which may not depend on a server library.
 */

const IPV4_NOT_PUBLIC: readonly (readonly [string, number])[] = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

const IPV6_NOT_PUBLIC: readonly (readonly [string, number])[] = [
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
];

const notPublic = new BlockList();
for (const [network, prefix] of IPV4_NOT_PUBLIC)
  notPublic.addSubnet(network, prefix, 'ipv4');
for (const [network, prefix] of IPV6_NOT_PUBLIC)
  notPublic.addSubnet(network, prefix, 'ipv6');

const globalUnicast = new BlockList();
globalUnicast.addSubnet('2000::', 3, 'ipv6');

/** Whether `address`, an IP literal, is a public unicast address. Anything else is not. */
export function isPublicAddress(address: string): boolean {
  if (isIPv4(address)) return !notPublic.check(address, 'ipv4');
  if (isIPv6(address)) {
    return (
      globalUnicast.check(address, 'ipv6') && !notPublic.check(address, 'ipv6')
    );
  }
  return false;
}
