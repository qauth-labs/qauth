import { isIPv4, isIPv6 } from 'node:net';

/**
 * A MaxMind DB writer for tests (format 2.0): just enough to build the small
 * files the reader's tests (`helpers/mmdb.ts`, #660) and the device
 * location's read, with networks that do not overlap. Its encoders are
 * exported, so a test can write a record by hand that no well-formed file
 * holds.
 */

/** A value the data section holds. */
export type MmdbValue =
  | string
  | number
  | bigint
  | boolean
  | readonly MmdbValue[]
  | { readonly [key: string]: MmdbValue };

/** One network of the tree, with the record its addresses find. */
export interface MmdbEntry {
  /** A CIDR network, such as `192.0.2.0/24` or `2001:db8::/32`. */
  readonly network: string;
  readonly data: MmdbValue;
}

export interface MmdbFile {
  readonly ipVersion: 4 | 6;
  readonly recordSize?: 24 | 28 | 32;
  readonly databaseType?: string;
  readonly entries: readonly MmdbEntry[];
  /** Overrides of the metadata map, merged over the one the writer builds. */
  readonly metadata?: { readonly [key: string]: MmdbValue };
}

const MARKER = Buffer.concat([
  Buffer.from([0xab, 0xcd, 0xef]),
  Buffer.from('MaxMind.com'),
]);

/** The control byte(s) of a field of `type` and `size`. */
export function controlBytes(type: number, size: number): Buffer {
  const sizeBytes: number[] = [];
  let sizeBits: number;
  if (size < 29) sizeBits = size;
  else if (size < 285) {
    sizeBits = 29;
    sizeBytes.push(size - 29);
  } else if (size < 65_821) {
    sizeBits = 30;
    const rest = size - 285;
    sizeBytes.push(rest >> 8, rest & 0xff);
  } else {
    sizeBits = 31;
    const rest = size - 65_821;
    sizeBytes.push((rest >> 16) & 0xff, (rest >> 8) & 0xff, rest & 0xff);
  }
  return type <= 7
    ? Buffer.from([(type << 5) | sizeBits, ...sizeBytes])
    : Buffer.from([sizeBits, type - 7, ...sizeBytes]);
}

/** The big-endian bytes of `value`, without leading zero bytes. */
function minimalBytes(value: bigint): Buffer {
  const bytes: number[] = [];
  let rest = value;
  while (rest > 0n) {
    bytes.unshift(Number(rest & 0xffn));
    rest >>= 8n;
  }
  return Buffer.from(bytes);
}

/** A pointer field (type 1) to `offset` in its section, in the form of its smallest size. */
export function pointerBytes(offset: number): Buffer {
  if (offset < 2048) return Buffer.from([0x20 | (offset >> 8), offset & 0xff]);
  if (offset < 526_336) {
    const rest = offset - 2048;
    return Buffer.from([0x28 | (rest >> 16), (rest >> 8) & 0xff, rest & 0xff]);
  }
  const rest = offset - 526_336;
  return Buffer.from([
    0x30 | (rest >> 24),
    (rest >> 16) & 0xff,
    (rest >> 8) & 0xff,
    rest & 0xff,
  ]);
}

/** Encode `value`: a whole number as uint32 (or uint64 beyond), a fraction as a double. */
export function encodeValue(value: MmdbValue): Buffer {
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([controlBytes(2, bytes.length), bytes]);
  }
  if (typeof value === 'boolean') return controlBytes(14, value ? 1 : 0);
  if (typeof value === 'bigint') {
    const bytes = minimalBytes(value);
    return Buffer.concat([controlBytes(9, bytes.length), bytes]);
  }
  if (typeof value === 'number') {
    if (Number.isInteger(value) && value >= 0 && value <= 0xffff_ffff) {
      const bytes = minimalBytes(BigInt(value));
      return Buffer.concat([controlBytes(6, bytes.length), bytes]);
    }
    const bytes = Buffer.alloc(8);
    bytes.writeDoubleBE(value);
    return Buffer.concat([controlBytes(3, 8), bytes]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([
      controlBytes(11, value.length),
      ...value.map(encodeValue),
    ]);
  }
  const entries = Object.entries(value);
  return Buffer.concat([
    controlBytes(7, entries.length),
    ...entries.flatMap(([key, member]) => [
      encodeValue(key),
      encodeValue(member),
    ]),
  ]);
}

/** The bits of `network` from the root of a tree of `ipVersion`, and its prefix length. */
function networkBits(network: string, ipVersion: 4 | 6): readonly number[] {
  const [address, length] = network.split('/') as [string, string];
  const prefix = Number(length);
  let bytes: number[];
  if (isIPv4(address)) {
    bytes = address.split('.').map(Number);
    if (ipVersion === 6)
      return [...new Array<number>(96).fill(0), ...bitsOf(bytes, prefix)];
  } else if (isIPv6(address) && ipVersion === 6) {
    const [head, tail = ''] = address.split('::') as [string, string?];
    const groups = (part: string) => (part === '' ? [] : part.split(':'));
    const missing = 8 - groups(head).length - groups(tail).length;
    bytes = [
      ...groups(head),
      ...new Array<string>(missing).fill('0'),
      ...groups(tail),
    ].flatMap((group) => {
      const value = parseInt(group, 16);
      return [value >> 8, value & 0xff];
    });
  } else {
    throw new Error(`not a network of an IPv${ipVersion} tree: ${network}`);
  }
  return bitsOf(bytes, prefix);
}

function bitsOf(bytes: readonly number[], prefix: number): number[] {
  const bits: number[] = [];
  for (let i = 0; i < prefix; i++)
    bits.push(((bytes[i >> 3] as number) >> (7 - (i & 7))) & 1);
  return bits;
}

type TreeRecord =
  | { readonly kind: 'empty' }
  | { readonly kind: 'node'; readonly index: number }
  | { readonly kind: 'data'; readonly offset: number };

/** The bytes of a MaxMind DB file holding `file`'s networks. */
export function buildMmdb(file: MmdbFile): Buffer {
  const recordSize = file.recordSize ?? 24;
  const nodes: [TreeRecord, TreeRecord][] = [
    [{ kind: 'empty' }, { kind: 'empty' }],
  ];
  const records: Buffer[] = [];
  let dataLength = 0;
  for (const entry of file.entries) {
    const encoded = encodeValue(entry.data);
    const offset = dataLength;
    records.push(encoded);
    dataLength += encoded.length;
    const bits = networkBits(entry.network, file.ipVersion);
    let node = 0;
    bits.forEach((bit, i) => {
      const pair = nodes[node] as [TreeRecord, TreeRecord];
      if (i === bits.length - 1) {
        pair[bit] = { kind: 'data', offset };
        return;
      }
      const record = pair[bit] as TreeRecord;
      if (record.kind === 'node') {
        node = record.index;
        return;
      }
      if (record.kind === 'data')
        throw new Error(`overlapping networks: ${entry.network}`);
      nodes.push([{ kind: 'empty' }, { kind: 'empty' }]);
      pair[bit] = { kind: 'node', index: nodes.length - 1 };
      node = nodes.length - 1;
    });
  }
  const nodeCount = nodes.length;
  const valueOf = (record: TreeRecord): number =>
    record.kind === 'empty'
      ? nodeCount
      : record.kind === 'node'
        ? record.index
        : nodeCount + 16 + record.offset;
  const tree = Buffer.alloc(((recordSize * 2) / 8) * nodeCount);
  nodes.forEach(([left, right], index) => {
    const l = valueOf(left);
    const r = valueOf(right);
    if (recordSize === 24) {
      tree.writeUIntBE(l, index * 6, 3);
      tree.writeUIntBE(r, index * 6 + 3, 3);
    } else if (recordSize === 28) {
      const at = index * 7;
      tree.writeUIntBE(l & 0xff_ffff, at, 3);
      tree[at + 3] = ((l >>> 24) << 4) | (r >>> 24);
      tree.writeUIntBE(r & 0xff_ffff, at + 4, 3);
    } else {
      tree.writeUInt32BE(l, index * 8);
      tree.writeUInt32BE(r, index * 8 + 4);
    }
  });
  const metadata = encodeValue({
    node_count: nodeCount,
    record_size: recordSize,
    ip_version: file.ipVersion,
    database_type: file.databaseType ?? 'QAuth-Test',
    languages: ['en'],
    binary_format_major_version: 2,
    binary_format_minor_version: 0,
    build_epoch: 1_765_929_600n,
    description: { en: 'A test database' },
    ...file.metadata,
  });
  return Buffer.concat([tree, Buffer.alloc(16), ...records, MARKER, metadata]);
}

/** A file whose search tree finds `data`, raw bytes, for every address of `ipVersion`. */
export function buildRawMmdb(ipVersion: 4 | 6, data: Buffer): Buffer {
  // One node whose two records both point to the start of the data section.
  const tree = Buffer.alloc(6);
  tree.writeUIntBE(1 + 16, 0, 3);
  tree.writeUIntBE(1 + 16, 3, 3);
  const metadata = encodeValue({
    node_count: 1,
    record_size: 24,
    ip_version: ipVersion,
    database_type: 'QAuth-Test',
    binary_format_major_version: 2,
    binary_format_minor_version: 0,
    build_epoch: 1_765_929_600n,
  });
  return Buffer.concat([tree, Buffer.alloc(16), data, MARKER, metadata]);
}
