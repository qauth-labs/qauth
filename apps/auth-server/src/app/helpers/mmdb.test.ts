import { describe, expect, it } from 'vitest';

import {
  buildMmdb,
  buildRawMmdb,
  controlBytes,
  encodeValue,
  pointerBytes,
} from '../../testing/mmdb-writer';
import { MmdbError, openMmdb } from './mmdb';

/**
 * The MaxMind DB reader (#660) against files the test writer builds: the
 * search tree of every record size, IPv4 in an IPv6 tree, the data types the
 * location and network databases hold, and the refusal of a malformed file or
 * record, which never reads past its section.
 */

const ASN_RECORD = {
  autonomous_system_number: 64_500,
  autonomous_system_organization: 'Example Networks',
};

describe('openMmdb', () => {
  it.each([24, 28, 32] as const)(
    'finds the record of a network in a %i-bit tree',
    (recordSize) => {
      const reader = openMmdb(
        buildMmdb({
          ipVersion: 6,
          recordSize,
          databaseType: 'DBIP-ASN-Lite (compat=GeoLite2-ASN)',
          entries: [
            { network: '192.0.2.0/24', data: ASN_RECORD },
            {
              network: '2001:db8::/32',
              data: { autonomous_system_number: 64_501 },
            },
          ],
        })
      );
      expect(reader.metadata).toEqual({
        nodeCount: expect.any(Number),
        recordSize,
        ipVersion: 6,
        databaseType: 'DBIP-ASN-Lite (compat=GeoLite2-ASN)',
        buildEpoch: 1_765_929_600,
      });
      expect(reader.lookup('192.0.2.77')).toEqual(ASN_RECORD);
      // An IPv4-mapped IPv6 address is looked up as its IPv4 address.
      expect(reader.lookup('::ffff:192.0.2.77')).toEqual(ASN_RECORD);
      expect(reader.lookup('2001:db8:1234::1')).toEqual({
        autonomous_system_number: 64_501,
      });
    }
  );

  it('answers undefined for an address the database holds nothing for', () => {
    const reader = openMmdb(
      buildMmdb({
        ipVersion: 6,
        entries: [{ network: '192.0.2.0/24', data: ASN_RECORD }],
      })
    );
    expect(reader.lookup('198.51.100.1')).toBeUndefined();
    expect(reader.lookup('10.0.0.1')).toBeUndefined();
    expect(reader.lookup('2001:db8::1')).toBeUndefined();
  });

  it('answers undefined for what is no IP address, and for IPv6 in an IPv4 database', () => {
    const reader = openMmdb(
      buildMmdb({
        ipVersion: 4,
        entries: [{ network: '192.0.2.0/24', data: ASN_RECORD }],
      })
    );
    expect(reader.lookup('192.0.2.1')).toEqual(ASN_RECORD);
    expect(reader.lookup('::ffff:192.0.2.1')).toEqual(ASN_RECORD);
    expect(reader.lookup('2001:db8::1')).toBeUndefined();
    expect(reader.lookup('not an address')).toBeUndefined();
    expect(reader.lookup('')).toBeUndefined();
    expect(reader.lookup('192.0.2.256')).toBeUndefined();
  });

  it('decodes the types a City and an ASN record hold', () => {
    const record = {
      country: { iso_code: 'NL', names: { en: 'Netherlands' } },
      subdivisions: [{ names: { en: 'North Holland' } }],
      location: { latitude: 52.37, longitude: 4.89 },
      is_in_european_union: true,
      geoname_id: 2_750_405,
      big: 2n ** 40n,
      long: 'x'.repeat(300),
    };
    const reader = openMmdb(
      buildMmdb({
        ipVersion: 6,
        entries: [{ network: '192.0.2.0/24', data: record }],
      })
    );
    expect(reader.lookup('192.0.2.1')).toEqual({ ...record, big: 2 ** 40 });
  });

  it('follows a pointer in the data section', () => {
    // A map whose value is a pointer to the string after the map.
    const target = encodeValue('Example Networks');
    const key = encodeValue('autonomous_system_organization');
    const mapLength = controlBytes(7, 1).length + key.length + 2;
    const data = Buffer.concat([
      controlBytes(7, 1),
      key,
      pointerBytes(mapLength),
      target,
    ]);
    expect(openMmdb(buildRawMmdb(4, data)).lookup('192.0.2.1')).toEqual({
      autonomous_system_organization: 'Example Networks',
    });
  });

  it('refuses a pointer to a pointer', () => {
    // [pointer → 2] [pointer → 4] [string]
    const data = Buffer.concat([
      pointerBytes(2),
      pointerBytes(4),
      encodeValue('loop'),
    ]);
    expect(() => openMmdb(buildRawMmdb(4, data)).lookup('192.0.2.1')).toThrow(
      MmdbError
    );
  });

  it('refuses a field that runs past its section', () => {
    // A string of 20 bytes with 3 bytes left before the metadata.
    const data = Buffer.concat([controlBytes(2, 20), Buffer.from('abc')]);
    expect(() => openMmdb(buildRawMmdb(4, data)).lookup('192.0.2.1')).toThrow(
      'a field runs past its section'
    );
  });

  it('refuses a record that nests too deep', () => {
    // 600 arrays of one array each.
    const data = Buffer.concat([
      ...new Array(600).fill(controlBytes(11, 1)),
      controlBytes(11, 0),
    ]);
    expect(() => openMmdb(buildRawMmdb(4, data)).lookup('192.0.2.1')).toThrow(
      'the record nests too deep'
    );
  });

  it('refuses a record that holds too many values', () => {
    const data = Buffer.concat([
      controlBytes(11, 70_000),
      ...new Array(70_000).fill(encodeValue(true)),
    ]);
    expect(() => openMmdb(buildRawMmdb(4, data)).lookup('192.0.2.1')).toThrow(
      'the record holds too many values'
    );
  });

  it('refuses a record whose pointers copy out too many bytes of one string', () => {
    // One string of 64 KiB, which an array names a hundred times: 6.4 MB of
    // text from a record of a few hundred bytes.
    const copies = 100;
    const head = controlBytes(11, copies);
    let at = 0;
    while (head.length + copies * pointerBytes(at).length !== at) {
      at = head.length + copies * pointerBytes(at).length;
    }
    const data = Buffer.concat([
      head,
      ...new Array<Buffer>(copies).fill(pointerBytes(at)),
      encodeValue('x'.repeat(64 * 1024)),
    ]);
    expect(() => openMmdb(buildRawMmdb(4, data)).lookup('192.0.2.1')).toThrow(
      'the record holds too many bytes'
    );
  });

  it('refuses bytes that are no MaxMind DB file', () => {
    expect(() => openMmdb(Buffer.from('not a database'))).toThrow(MmdbError);
    expect(() => openMmdb(Buffer.alloc(0))).toThrow(
      'no MaxMind DB metadata section'
    );
  });

  it.each([
    [
      'a format other than 2',
      { binary_format_major_version: 3 },
      'only format 2',
    ],
    [
      'a record size it does not read',
      { record_size: 20 },
      'a record size of 20 bits',
    ],
    [
      'an IP version other than 4 or 6',
      { ip_version: 5 },
      'the IP version is not 4 or 6',
    ],
    [
      'no database type',
      { database_type: 7 },
      'the metadata names no database type',
    ],
    [
      'a tree larger than the file',
      { node_count: 1_000_000 },
      'the search tree runs past',
    ],
  ])('refuses metadata with %s', (_case, metadata, message) => {
    expect(() =>
      openMmdb(
        buildMmdb({
          ipVersion: 6,
          entries: [{ network: '192.0.2.0/24', data: ASN_RECORD }],
          metadata,
        })
      )
    ).toThrow(message);
  });
});
