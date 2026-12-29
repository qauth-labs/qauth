import { INTERACTION_API_PREFIX } from './identifiers';
import { DISPLAY_TEXT_PATTERN } from './schema-kit';

/**
 * Where a device authorization request came from, as text (#661; ADR-020 §3
 * and §5 criterion 5): the personal data of the `device_confirm` step, for a
 * page that runs no script. `GET …/{interactionId}/device-details`
 * (`interactions.deviceDetails.get`) answers it with the flow cookie, as the
 * personal read does, so the ceremony app's server never reads it.
 *
 * Three lines, always in this order: the location, the network and the user
 * agent, each after its label, and `unknown` for what the server does not
 * know. The labels of the last two say who declared the value, before it. A
 * value is a display value of the contract, so it holds no line break and
 * cannot start a line of its own; the user agent, which the device writes,
 * comes last. The page that links to the text says what it is for.
 *
 * The text is for a person: the contract promises the three lines and what
 * each is about, not the words, which are English today and may be translated
 * without a new version of it. A program reads the step's personal data.
 */

/** The labels, before each value: the server's own words. */
const LOCATION_LABEL = 'Location (approximate): ';
const NETWORK_LABEL = 'Network (name given by its owner): ';
const USER_AGENT_LABEL = 'User agent (sent by the device, not checked): ';

/** What a line says when the server knows nothing. */
const UNKNOWN = 'unknown';

/** {@link DISPLAY_TEXT_PATTERN} without its anchors, for one value of a line. */
const DISPLAY_TEXT = DISPLAY_TEXT_PATTERN.slice(1, -1);

/** The whole text and nothing else: three lines of display text, whatever the words. */
export const DEVICE_DETAILS_FILE_PATTERN = `^(?:${DISPLAY_TEXT}\\n){3}$`;

/**
 * More than the longest text: every value of the step's personal data at its
 * longest takes some 600 characters, which leaves a translation room.
 */
export const DEVICE_DETAILS_FILE_MAX_LENGTH = 1024;

/** The `device_confirm` step's personal data. An absent member is unknown. */
export interface DeviceDetails {
  readonly location?: { readonly country?: string; readonly region?: string };
  readonly network?: { readonly asn?: number; readonly name?: string };
  readonly user_agent?: string;
}

/** The text read of the interaction `interactionId`, on the realm origin. */
export function deviceDetailsPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/device-details`;
}

/** The English name of an ISO 3166-1 alpha-2 `country`; the code itself for one with no name. */
function countryName(country: string): string {
  return (
    new Intl.DisplayNames(['en'], { type: 'region' }).of(country) ?? country
  );
}

/** `parts` that are known, joined; `unknown` when none is. */
function known(...parts: readonly (string | undefined)[]): string {
  return parts.filter((part) => part !== undefined).join(', ') || UNKNOWN;
}

/** `details` as the text of the read. */
export function deviceDetailsFile(details: DeviceDetails): string {
  const { location, network, user_agent: userAgent } = details;
  const country =
    location?.country === undefined ? undefined : countryName(location.country);
  const asn = network?.asn === undefined ? undefined : `AS${network.asn}`;
  return (
    `${LOCATION_LABEL}${known(location?.region, country)}\n` +
    `${NETWORK_LABEL}${known(network?.name, asn)}\n` +
    `${USER_AGENT_LABEL}${known(userAgent)}\n`
  );
}
