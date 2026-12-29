import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

// The helpers' modules read the environment at import; these rules read none of it.
vi.mock('../../config/env', () => ({ env: { NODE_ENV: 'test' } }));

import { buildMmdb } from '../../testing/mmdb-writer';
import {
  approximateLocationOf,
  deviceLocator,
  deviceLocatorOf,
  locationOf,
  networkOf,
} from './device-location';
import { MmdbError, type MmdbReader } from './mmdb';

/**
 * Where a device authorization came from (#660): the location and network
 * the `device_confirm` step shows, from offline databases read once, and
 * nothing, without error, when there is no database or it holds nothing for
 * the address.
 */

const CITY_RECORD = {
  country: { iso_code: 'NL', names: { en: 'Netherlands' } },
  subdivisions: [{ iso_code: 'NH', names: { en: 'North Holland' } }],
};
const ASN_RECORD = {
  autonomous_system_number: 64_500,
  autonomous_system_organization: 'Example Networks',
};

const log = () => ({ warn: vi.fn(), error: vi.fn() });

describe('locationOf', () => {
  it('reads the country code and the first region of a City record', () => {
    expect(locationOf(CITY_RECORD)).toEqual({
      country: 'NL',
      region: 'North Holland',
    });
  });

  it('reads the country of a Country record alone', () => {
    expect(locationOf({ country: { iso_code: 'JP' } })).toEqual({
      country: 'JP',
    });
  });

  it('leaves out what is not a country code, and shows a region as plain text', () => {
    expect(locationOf({ country: { iso_code: 'nl' } })).toBeUndefined();
    expect(locationOf({ country: { iso_code: 'NLD' } })).toBeUndefined();
    expect(
      locationOf({ subdivisions: [{ names: { en: '\u0000' } }] })
    ).toBeUndefined();
    expect(
      locationOf({ subdivisions: [{ names: { en: '<b>Region</b>\u0000' } }] })
    ).toEqual({
      region: 'bRegion/b',
    });
    const long = locationOf({
      subdivisions: [{ names: { en: 'x'.repeat(100) } }],
    });
    expect(Array.from(long?.region ?? '')).toHaveLength(64);
    expect(locationOf(undefined)).toBeUndefined();
    expect(locationOf('NL')).toBeUndefined();
  });
});

describe('networkOf', () => {
  it('reads the number and the organization of an ASN record', () => {
    expect(networkOf(ASN_RECORD)).toEqual({
      asn: 64_500,
      name: 'Example Networks',
    });
  });

  it('leaves out a number outside 1 to 2^32 - 1, and a name with nothing to show', () => {
    expect(networkOf({ autonomous_system_number: 0 })).toBeUndefined();
    expect(
      networkOf({ autonomous_system_number: 4_294_967_296 })
    ).toBeUndefined();
    expect(networkOf({ autonomous_system_number: 1.5 })).toBeUndefined();
    expect(
      networkOf({
        autonomous_system_number: 7,
        autonomous_system_organization: '',
      })
    ).toEqual({
      asn: 7,
    });
    expect(networkOf(undefined)).toBeUndefined();
  });
});

describe('deviceLocatorOf', () => {
  const reader = (record: unknown): MmdbReader => ({
    metadata: {
      nodeCount: 1,
      recordSize: 24,
      ipVersion: 6,
      databaseType: 'test',
      buildEpoch: 0,
    },
    lookup: () => record,
  });

  it('says nothing of the location and the network without a database', () => {
    expect(deviceLocatorOf({}).locate('192.0.2.1')).toEqual({});
  });

  it('says nothing for a request whose address was not kept', () => {
    expect(
      deviceLocatorOf({
        location: reader(CITY_RECORD),
        network: reader(ASN_RECORD),
      }).locate(null)
    ).toEqual({});
  });

  it('reads both databases', () => {
    expect(
      deviceLocatorOf({
        location: reader(CITY_RECORD),
        network: reader(ASN_RECORD),
      }).locate('192.0.2.1')
    ).toEqual({
      location: { country: 'NL', region: 'North Holland' },
      network: { asn: 64_500, name: 'Example Networks' },
    });
  });

  it('shows a lookup that fails as unknown, and logs it', () => {
    const failing: MmdbReader = {
      ...reader(undefined),
      lookup: () => {
        throw new MmdbError('a field runs past its section');
      },
    };
    const logger = log();
    expect(
      deviceLocatorOf(
        { location: failing, network: reader(ASN_RECORD) },
        logger
      ).locate('192.0.2.1')
    ).toEqual({ network: { asn: 64_500, name: 'Example Networks' } });
    expect(logger.warn).toHaveBeenCalledOnce();
  });
});

describe('approximateLocationOf', () => {
  const locator = (
    location: { country?: string; region?: string } | undefined
  ) => ({
    locate: (address: string | null) =>
      address === null || location === undefined ? {} : { location },
  });

  it('gives the country and region of a session’s address (#688)', () => {
    expect(
      approximateLocationOf(
        locator({ country: 'NL', region: 'North Holland' }),
        '192.0.2.1'
      )
    ).toEqual({ country: 'NL', region: 'North Holland' });
  });

  it('gives the country alone when the database holds no region', () => {
    expect(
      approximateLocationOf(locator({ country: 'JP' }), '192.0.2.1')
    ).toEqual({
      country: 'JP',
    });
  });

  it('gives nothing for a region with no country, which the contract’s Location needs', () => {
    expect(
      approximateLocationOf(locator({ region: 'North Holland' }), '192.0.2.1')
    ).toBeUndefined();
  });

  it('gives nothing without a database, or for a session whose address was not kept', () => {
    expect(
      approximateLocationOf(deviceLocatorOf({}), '192.0.2.1')
    ).toBeUndefined();
    expect(
      approximateLocationOf(locator({ country: 'NL' }), null)
    ).toBeUndefined();
  });

  it('never gives the network, nor the address', () => {
    const shown = approximateLocationOf(
      {
        locate: () => ({
          location: { country: 'NL' },
          network: { asn: 64_500, name: 'Example' },
        }),
      },
      '192.0.2.1'
    );
    expect(shown).toEqual({ country: 'NL' });
    expect(JSON.stringify(shown)).not.toContain('192.0.2.1');
  });
});

describe('deviceLocator', () => {
  let dir: string;

  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'qauth-device-location-'));
    await writeFile(
      join(dir, 'city.mmdb'),
      buildMmdb({
        ipVersion: 6,
        entries: [{ network: '192.0.2.0/24', data: CITY_RECORD }],
      })
    );
    await writeFile(
      join(dir, 'asn.mmdb'),
      buildMmdb({
        ipVersion: 6,
        entries: [{ network: '192.0.2.0/24', data: ASN_RECORD }],
      })
    );
    await writeFile(join(dir, 'broken.mmdb'), 'not a database');
  });

  afterAll(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it('reads the files once, and finds an address in them', async () => {
    const paths = {
      location: join(dir, 'city.mmdb'),
      network: join(dir, 'asn.mmdb'),
    };
    const logger = log();
    const locator = await deviceLocator(paths, logger);
    expect(await deviceLocator(paths, logger)).toBe(locator);
    expect(locator.locate('192.0.2.9')).toEqual({
      location: { country: 'NL', region: 'North Holland' },
      network: { asn: 64_500, name: 'Example Networks' },
    });
    // A private address is in no database.
    expect(locator.locate('10.0.0.1')).toEqual({});
    expect(logger.error).not.toHaveBeenCalled();
  });

  it('without a database, still locates: the location is unknown', async () => {
    const locator = await deviceLocator({}, log());
    expect(locator.locate('192.0.2.9')).toEqual({});
  });

  it('leaves out a file that is missing or no database, and logs it', async () => {
    const logger = log();
    const locator = await deviceLocator(
      {
        location: join(dir, 'missing.mmdb'),
        network: join(dir, 'broken.mmdb'),
      },
      logger
    );
    expect(locator.locate('192.0.2.9')).toEqual({});
    expect(logger.error).toHaveBeenCalledTimes(2);
  });
});
