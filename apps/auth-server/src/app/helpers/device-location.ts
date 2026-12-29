import { readFile } from 'node:fs/promises';

import type { FastifyBaseLogger } from 'fastify';

import { declaredText } from './client-display';
import { type MmdbReader, openMmdb } from './mmdb';

/**
 * WHERE A DEVICE AUTHORIZATION CAME FROM (#660; ADR-020 §3, RFC 8628 §5.4):
 * the approximate location and the network of the address that started it,
 * for the `device_confirm` step, so the person can tell a request from their
 * own device from one someone else started and passed on.
 *
 * Both come from offline databases the operator provides as MaxMind DB files
 * (`DEVICE_LOCATION_DB_PATH`, `DEVICE_NETWORK_DB_PATH`), read from disk once
 * per process: no lookup ever leaves the server, and no outside service sees
 * the address. Without a database, or for an address it holds nothing for
 * (a private address), the step shows no location or network, and the screen
 * says the location is unknown.
 */

/** The longest region name shown: the step's `region`. */
const REGION_MAX_LENGTH = 64;

/** The longest network name shown: the step's `network.name`. */
const NETWORK_NAME_MAX_LENGTH = 128;

/** The largest autonomous system number (RFC 6793: 32 bits). */
const MAX_ASN = 4_294_967_295;

/** What the step shows of a device's address; each member absent when unknown. */
export interface DeviceAddressContext {
  readonly location?: { readonly country?: string; readonly region?: string };
  readonly network?: { readonly asn?: number; readonly name?: string };
}

/** Looks an address up in the databases the operator provides. */
export interface DeviceLocator {
  /** What the databases hold for `address`; `{}` without them, or for `null`. */
  locate(address: string | null): DeviceAddressContext;
}

/** The files to read: either may be absent. */
export interface DeviceLocatorPaths {
  readonly location?: string;
  readonly network?: string;
}

/** A member of a decoded record, when the record is a map. */
function member(value: unknown, key: string): unknown {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)[key]
    : undefined;
}

/** The location a City or Country record holds: `country.iso_code`, `subdivisions[0].names.en`. */
export function locationOf(record: unknown): DeviceAddressContext['location'] {
  const iso = member(member(record, 'country'), 'iso_code');
  const country =
    typeof iso === 'string' && /^[A-Z]{2}$/.test(iso) ? iso : undefined;
  const subdivisions = member(record, 'subdivisions');
  const first = Array.isArray(subdivisions)
    ? (subdivisions[0] as unknown)
    : undefined;
  const region = declaredText(
    member(member(first, 'names'), 'en'),
    REGION_MAX_LENGTH
  );
  if (country === undefined && region === undefined) return undefined;
  return {
    ...(country === undefined ? {} : { country }),
    ...(region === undefined ? {} : { region }),
  };
}

/** The network an ASN record holds: `autonomous_system_number`, `autonomous_system_organization`. */
export function networkOf(record: unknown): DeviceAddressContext['network'] {
  const number = member(record, 'autonomous_system_number');
  const asn =
    typeof number === 'number' &&
    Number.isInteger(number) &&
    number >= 1 &&
    number <= MAX_ASN
      ? number
      : undefined;
  const name = declaredText(
    member(record, 'autonomous_system_organization'),
    NETWORK_NAME_MAX_LENGTH
  );
  if (asn === undefined && name === undefined) return undefined;
  return {
    ...(asn === undefined ? {} : { asn }),
    ...(name === undefined ? {} : { name }),
  };
}

/** A locator over readers already open; a reader that fails a lookup answers nothing. */
export function deviceLocatorOf(
  readers: { readonly location?: MmdbReader; readonly network?: MmdbReader },
  log?: Pick<FastifyBaseLogger, 'warn'>
): DeviceLocator {
  const safely = <T>(what: string, read: () => T): T | undefined => {
    try {
      return read();
    } catch (error) {
      log?.warn(
        { err: error },
        `the device ${what} lookup failed: it is shown as unknown`
      );
      return undefined;
    }
  };
  return Object.freeze({
    locate(address: string | null): DeviceAddressContext {
      if (address === null) return {};
      const location =
        readers.location === undefined
          ? undefined
          : safely('location', () =>
              locationOf(readers.location?.lookup(address))
            );
      const network =
        readers.network === undefined
          ? undefined
          : safely('network', () =>
              networkOf(readers.network?.lookup(address))
            );
      return {
        ...(location === undefined ? {} : { location }),
        ...(network === undefined ? {} : { network }),
      };
    },
  });
}

/** An approximate location as the account API's `Location` states it: a country, then a region. */
export interface ApproximateLocation {
  readonly country: string;
  readonly region?: string;
}

/**
 * Where an address is, approximately, for the account API's sessions
 * (#688): the country and region the location database holds for it, or
 * `undefined` when it holds no country, which the contract's `Location`
 * needs. Never the address itself, nor its network.
 */
export function approximateLocationOf(
  locator: DeviceLocator,
  address: string | null
): ApproximateLocation | undefined {
  const location = locator.locate(address).location;
  if (location?.country === undefined) return undefined;
  return {
    country: location.country,
    ...(location.region === undefined ? {} : { region: location.region }),
  };
}

/** The locators read so far, by the files they read. */
const loaded = new Map<string, Promise<DeviceLocator>>();

/**
 * The locator over the files `paths` names, read once per process and kept.
 * A file that cannot be read or is no MaxMind DB file is logged at error and
 * left out: the step then shows nothing it would have read from it.
 */
export function deviceLocator(
  paths: DeviceLocatorPaths,
  log: Pick<FastifyBaseLogger, 'warn' | 'error'>
): Promise<DeviceLocator> {
  const key = JSON.stringify([paths.location ?? null, paths.network ?? null]);
  let locator = loaded.get(key);
  if (locator === undefined) {
    locator = (async () => {
      const open = async (what: string, path: string | undefined) => {
        if (path === undefined) return undefined;
        try {
          return openMmdb(await readFile(path));
        } catch (error) {
          log.error(
            { err: error, path },
            `the device ${what} database cannot be read: the code-entry page shows no ${what}`
          );
          return undefined;
        }
      };
      const [location, network] = await Promise.all([
        open('location', paths.location),
        open('network', paths.network),
      ]);
      return deviceLocatorOf(
        {
          ...(location === undefined ? {} : { location }),
          ...(network === undefined ? {} : { network }),
        },
        log
      );
    })();
    loaded.set(key, locator);
  }
  return locator;
}
