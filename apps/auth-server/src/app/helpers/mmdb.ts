import { isIPv4, isIPv6 } from 'node:net';

/**
 * A READER OF MAXMIND DB FILES (`.mmdb`, format 2.0), for the offline address
 * lookups of the device code entry (#660; ADR-020 §3): the approximate
 * location and the network of the address a device authorization came from.
 *
 * The format is MaxMind's open file format, which the free databases QAuth
 * documents ship in (DB-IP's IP to City Lite and IP to ASN Lite, under CC BY
 * 4.0; MaxMind's GeoLite). It is read here rather than with a package: the
 * code entry needs one lookup of one address, the format is small, and the
 * reader runs on a file the operator chose, so it trusts nothing in it. Every
 * offset is bounds-checked, nesting, the number of values and the bytes of
 * text one lookup decodes are bounded, a pointer to a pointer is refused, and
 * maps are built without a prototype. A malformed file or record throws {@link MmdbError};
 * nothing here reads the network.
 */

/** The bytes that open the metadata section: `\xAB\xCD\xEF` and `MaxMind.com`. */
const METADATA_MARKER = Buffer.concat([
  Buffer.from([0xab, 0xcd, 0xef]),
  Buffer.from('MaxMind.com', 'ascii'),
]);

/** The metadata section, marker included, is at most this long. */
const METADATA_MAX_BYTES = 128 * 1024;

/** The zero bytes between the search tree and the data section. */
const DATA_SECTION_SEPARATOR_BYTES = 16;

/** How deep one decode may nest maps, arrays and pointers. */
const MAX_DEPTH = 512;

/** How many values one decode may produce. */
const MAX_VALUES = 65_536;

/**
 * How many bytes of strings and byte arrays one decode may copy out: far
 * more than any record of the databases QAuth reads holds, and too few for a
 * file whose pointers name one long string many times to exhaust memory.
 */
const MAX_DECODED_BYTES = 1024 * 1024;

/** The record sizes the reader takes: those every known database uses. */
const RECORD_SIZES = [24, 28, 32] as const;

/** A malformed file, or a record that cannot be decoded. */
export class MmdbError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MmdbError';
  }
}

/** What the reader takes from a file's metadata. */
export interface MmdbMetadata {
  readonly nodeCount: number;
  readonly recordSize: (typeof RECORD_SIZES)[number];
  readonly ipVersion: 4 | 6;
  /** What each record describes, as the file names it, e.g. `DBIP-ASN-Lite (compat=GeoLite2-ASN)`. */
  readonly databaseType: string;
  /** When the file was built, in epoch seconds. */
  readonly buildEpoch: number;
}

/** An open database: its metadata, and the lookup of one address. */
export interface MmdbReader {
  readonly metadata: MmdbMetadata;
  /**
   * The record of the network `address` falls in, or `undefined` when the
   * database holds none for it, or `address` is no IP address it can hold
   * (an IPv6 address in an IPv4 database). An IPv4-mapped IPv6 address is
   * looked up as its IPv4 address.
   *
   * @throws {MmdbError} when the record cannot be decoded
   */
  lookup(address: string): unknown;
}

/** Where a decode reads: the whole buffer, pointers relative to `base`, values before `end`. */
interface Section {
  readonly base: number;
  readonly end: number;
}

/** What one decode has spent of its bounds. */
interface Budget {
  values: number;
  bytes: number;
}

/** Spend `size` bytes of `budget` on a string or a byte array. */
function spendBytes(budget: Budget, size: number): void {
  budget.bytes += size;
  if (budget.bytes > MAX_DECODED_BYTES)
    throw new MmdbError('the record holds too many bytes');
}

/**
 * Open a database from its bytes.
 *
 * @throws {MmdbError} when the bytes are not a MaxMind DB file of format 2
 *   with a record size and an IP version the reader takes
 */
export function openMmdb(buffer: Buffer): MmdbReader {
  const markerAt = buffer.lastIndexOf(METADATA_MARKER);
  if (markerAt < 0 || buffer.length - markerAt > METADATA_MAX_BYTES) {
    throw new MmdbError('no MaxMind DB metadata section');
  }
  const metadataStart = markerAt + METADATA_MARKER.length;
  const [raw] = decode(
    buffer,
    { base: metadataStart, end: buffer.length },
    metadataStart,
    0,
    {
      values: 0,
      bytes: 0,
    }
  );
  const metadata = metadataOf(raw);
  const treeSize = ((metadata.recordSize * 2) / 8) * metadata.nodeCount;
  const dataStart = treeSize + DATA_SECTION_SEPARATOR_BYTES;
  if (dataStart > markerAt)
    throw new MmdbError('the search tree runs past the data section');
  const data: Section = { base: dataStart, end: markerAt };

  const recordOf = (node: number, bit: number): number => {
    switch (metadata.recordSize) {
      case 24: {
        const at = node * 6 + bit * 3;
        return buffer.readUIntBE(at, 3);
      }
      case 28: {
        // The middle byte holds the top four bits of both records: the high
        // nibble the left record's, the low nibble the right record's.
        const at = node * 7;
        const middle = buffer[at + 3] as number;
        return bit === 0
          ? (middle >> 4) * 0x1000000 + buffer.readUIntBE(at, 3)
          : (middle & 0x0f) * 0x1000000 + buffer.readUIntBE(at + 4, 3);
      }
      case 32:
        return buffer.readUInt32BE(node * 8 + bit * 4);
    }
  };

  // The node the IPv4 addresses start at in an IPv6 tree: 96 zero bits down
  // from the root (`::/96`). Found once.
  let ipv4Start: number | undefined;
  const ipv4StartNode = (): number => {
    if (ipv4Start !== undefined) return ipv4Start;
    let node = 0;
    for (let i = 0; i < 96 && node < metadata.nodeCount; i++)
      node = recordOf(node, 0);
    ipv4Start = node;
    return node;
  };

  return Object.freeze({
    metadata,
    lookup(address: string): unknown {
      const bytes = addressBytes(address);
      if (bytes === undefined) return undefined;
      if (bytes.length === 16 && metadata.ipVersion === 4) return undefined;
      let node =
        bytes.length === 4 && metadata.ipVersion === 6 ? ipv4StartNode() : 0;
      const bits = bytes.length * 8;
      for (let i = 0; i < bits && node < metadata.nodeCount; i++) {
        const bit = ((bytes[i >> 3] as number) >> (7 - (i & 7))) & 1;
        node = recordOf(node, bit);
      }
      if (node === metadata.nodeCount) return undefined;
      if (node < metadata.nodeCount) {
        throw new MmdbError('the search tree ends in a node, not in a record');
      }
      const offset = node - metadata.nodeCount - DATA_SECTION_SEPARATOR_BYTES;
      if (offset < 0)
        throw new MmdbError(
          'a search tree record points before the data section'
        );
      const [value] = decode(buffer, data, data.base + offset, 0, {
        values: 0,
        bytes: 0,
      });
      return value;
    },
  });
}

/** The address as 4 or 16 bytes; an IPv4-mapped IPv6 address as its 4. */
function addressBytes(address: string): Uint8Array | undefined {
  if (isIPv4(address)) return Uint8Array.from(address.split('.').map(Number));
  if (!isIPv6(address)) return undefined;
  const bytes = ipv6Bytes(address);
  if (bytes === undefined) return undefined;
  const mapped =
    bytes.slice(0, 10).every((byte) => byte === 0) &&
    bytes[10] === 0xff &&
    bytes[11] === 0xff;
  return mapped ? bytes.slice(12) : bytes;
}

/** The 16 bytes of an IPv6 address `node:net` accepts, with or without a zone. */
function ipv6Bytes(address: string): Uint8Array | undefined {
  const plain = address.split('%')[0] as string;
  let text = plain;
  const tail: number[] = [];
  // A dotted IPv4 tail (`::ffff:192.0.2.1`) is its two last groups.
  const lastColon = text.lastIndexOf(':');
  const last = text.slice(lastColon + 1);
  if (isIPv4(last)) {
    tail.push(...last.split('.').map(Number));
    text = `${text.slice(0, lastColon + 1)}0:0`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return undefined;
  const groupsOf = (half: string) => (half === '' ? [] : half.split(':'));
  const head = groupsOf(halves[0] as string);
  const rest = halves.length === 2 ? groupsOf(halves[1] as string) : [];
  const missing = 8 - head.length - rest.length;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) return undefined;
  const groups = [...head, ...Array<string>(missing).fill('0'), ...rest];
  const bytes = new Uint8Array(16);
  for (const [index, group] of groups.entries()) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return undefined;
    const value = Number.parseInt(group, 16);
    bytes[index * 2] = value >> 8;
    bytes[index * 2 + 1] = value & 0xff;
  }
  if (tail.length === 4) bytes.set(tail, 12);
  return bytes;
}

/** The metadata map, checked. */
function metadataOf(raw: unknown): MmdbMetadata {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new MmdbError('the metadata is not a map');
  }
  const map = raw as Record<string, unknown>;
  const integer = (key: string): number => {
    const value = map[key];
    if (
      typeof value !== 'number' ||
      !Number.isSafeInteger(value) ||
      value < 0
    ) {
      throw new MmdbError(`the metadata's ${key} is not an unsigned integer`);
    }
    return value;
  };
  if (integer('binary_format_major_version') !== 2) {
    throw new MmdbError('only format 2 of the MaxMind DB format is read');
  }
  const recordSize = integer('record_size');
  if (!(RECORD_SIZES as readonly number[]).includes(recordSize)) {
    throw new MmdbError(`a record size of ${recordSize} bits is not read`);
  }
  const ipVersion = integer('ip_version');
  if (ipVersion !== 4 && ipVersion !== 6)
    throw new MmdbError('the IP version is not 4 or 6');
  const databaseType = map['database_type'];
  if (typeof databaseType !== 'string')
    throw new MmdbError('the metadata names no database type');
  const buildEpoch = map['build_epoch'];
  return {
    nodeCount: integer('node_count'),
    recordSize: recordSize as MmdbMetadata['recordSize'],
    ipVersion,
    databaseType,
    buildEpoch:
      typeof buildEpoch === 'number'
        ? buildEpoch
        : typeof buildEpoch === 'bigint'
          ? Number(buildEpoch)
          : 0,
  };
}

/** `count` bytes at `at`, or an error when they run past the section. */
function need(section: Section, at: number, count: number): void {
  if (at < 0 || count < 0 || at + count > section.end) {
    throw new MmdbError('a field runs past its section');
  }
}

/** An unsigned big-endian integer of `size` bytes: a number while it is safe, else a bigint. */
function unsigned(buffer: Buffer, at: number, size: number): number | bigint {
  if (size <= 6) return size === 0 ? 0 : buffer.readUIntBE(at, size);
  let value = 0n;
  for (let i = 0; i < size; i++)
    value = (value << 8n) | BigInt(buffer[at + i] as number);
  return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : value;
}

/**
 * Decode the field at `at`: its value and where the next field starts.
 *
 * @throws {MmdbError} for a field that runs past its section, an unknown or
 *   deprecated type, a size its type does not take, a pointer to a pointer,
 *   a map key that is no string, or a decode past its bounds
 */
function decode(
  buffer: Buffer,
  section: Section,
  at: number,
  depth: number,
  budget: Budget
): [unknown, number] {
  if (depth > MAX_DEPTH) throw new MmdbError('the record nests too deep');
  budget.values += 1;
  if (budget.values > MAX_VALUES)
    throw new MmdbError('the record holds too many values');
  need(section, at, 1);
  const control = buffer[at] as number;
  let next = at + 1;
  let type = control >> 5;

  if (type === 1) {
    // A pointer: 001SSVVV, its value relative to the section's base.
    const sizeBits = (control >> 3) & 0x3;
    const high = control & 0x7;
    need(section, next, sizeBits + 1);
    let pointer: number;
    if (sizeBits === 0) pointer = high * 0x100 + (buffer[next] as number);
    else if (sizeBits === 1)
      pointer = high * 0x10000 + buffer.readUInt16BE(next) + 2048;
    else if (sizeBits === 2)
      pointer = high * 0x1000000 + buffer.readUIntBE(next, 3) + 526_336;
    else pointer = buffer.readUInt32BE(next);
    next += sizeBits + 1;
    const target = section.base + pointer;
    need(section, target, 1);
    if ((buffer[target] as number) >> 5 === 1) {
      throw new MmdbError('a pointer points to a pointer');
    }
    const [value] = decode(buffer, section, target, depth + 1, budget);
    return [value, next];
  }

  if (type === 0) {
    need(section, next, 1);
    type = 7 + (buffer[next] as number);
    next += 1;
    if (type < 8) throw new MmdbError('an extended type names a basic type');
  }

  let size = control & 0x1f;
  if (size >= 29) {
    const extra = size - 28;
    need(section, next, extra);
    size =
      size === 29
        ? 29 + (buffer[next] as number)
        : size === 30
          ? 285 + buffer.readUInt16BE(next)
          : 65_821 + buffer.readUIntBE(next, 3);
    next += extra;
  }

  switch (type) {
    case 2: {
      // UTF-8 string
      need(section, next, size);
      spendBytes(budget, size);
      return [buffer.toString('utf8', next, next + size), next + size];
    }
    case 3: {
      // double
      if (size !== 8) throw new MmdbError('a double is not 8 bytes');
      need(section, next, 8);
      return [buffer.readDoubleBE(next), next + 8];
    }
    case 4: {
      // bytes
      need(section, next, size);
      spendBytes(budget, size);
      return [Uint8Array.from(buffer.subarray(next, next + size)), next + size];
    }
    case 5:
    case 6:
    case 9:
    case 10: {
      // unsigned 16-, 32-, 64- and 128-bit integers
      const max = type === 5 ? 2 : type === 6 ? 4 : type === 9 ? 8 : 16;
      if (size > max)
        throw new MmdbError('an unsigned integer is longer than its type');
      need(section, next, size);
      return [unsigned(buffer, next, size), next + size];
    }
    case 7: {
      // map: `size` pairs of a string key and a value
      const map: Record<string, unknown> = Object.create(null) as Record<
        string,
        unknown
      >;
      for (let i = 0; i < size; i++) {
        const [key, afterKey] = decode(
          buffer,
          section,
          next,
          depth + 1,
          budget
        );
        if (typeof key !== 'string')
          throw new MmdbError('a map key is not a string');
        const [value, afterValue] = decode(
          buffer,
          section,
          afterKey,
          depth + 1,
          budget
        );
        map[key] = value;
        next = afterValue;
      }
      return [map, next];
    }
    case 8: {
      // signed 32-bit integer
      if (size > 4)
        throw new MmdbError('a signed integer is longer than 4 bytes');
      need(section, next, size);
      const value =
        size === 4
          ? buffer.readInt32BE(next)
          : (unsigned(buffer, next, size) as number);
      return [value, next + size];
    }
    case 11: {
      // array of `size` values
      const values: unknown[] = [];
      for (let i = 0; i < size; i++) {
        const [value, after] = decode(buffer, section, next, depth + 1, budget);
        values.push(value);
        next = after;
      }
      return [values, next];
    }
    case 14: {
      // boolean: the size is the value
      if (size > 1) throw new MmdbError('a boolean is not 0 or 1');
      return [size === 1, next];
    }
    case 15: {
      // float
      if (size !== 4) throw new MmdbError('a float is not 4 bytes');
      need(section, next, 4);
      return [buffer.readFloatBE(next), next + 4];
    }
    default:
      // 12 (data cache container) and 13 (end marker) are deprecated and in
      // no known database; anything past 15 is no type.
      throw new MmdbError(`a field of type ${type} is not read`);
  }
}
