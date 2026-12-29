import { describe, expect, it } from 'vitest';

import {
  DEVICE_DETAILS_FILE_MAX_LENGTH,
  DEVICE_DETAILS_FILE_PATTERN,
  type DeviceDetails,
  deviceDetailsFile,
} from './device-details-file';
import { stepNamed } from './steps';

/** The text of `details`, once it is known to be one the contract admits. */
function fileOf(details: DeviceDetails): string {
  const file = deviceDetailsFile(details);
  expect(file).toMatch(new RegExp(DEVICE_DETAILS_FILE_PATTERN, 'u'));
  expect(file.length).toBeLessThanOrEqual(DEVICE_DETAILS_FILE_MAX_LENGTH);
  return file;
}

describe('the device details as text (#661)', () => {
  it('says where the request came from, a labelled line each, and who declared what', () => {
    expect(
      fileOf(stepNamed('device_confirm').example.personal as DeviceDetails)
    ).toBe(
      'Location (approximate): Bavaria, Germany\n' +
        'Network (name given by its owner): Example Broadband, AS64500\n' +
        'User agent (sent by the device, not checked): ExampleTV/4.2 (Linux; Android 14)\n'
    );
  });

  it('says what is unknown, and keeps the part of a line that is known', () => {
    expect(fileOf({})).toBe(
      'Location (approximate): unknown\n' +
        'Network (name given by its owner): unknown\n' +
        'User agent (sent by the device, not checked): unknown\n'
    );
    expect(fileOf({ location: {}, network: {} })).toBe(fileOf({}));
    expect(
      fileOf({ location: { country: 'NL' }, network: { asn: 64500 } })
    ).toContain(
      'Location (approximate): Netherlands\nNetwork (name given by its owner): AS64500\n'
    );
    expect(
      fileOf({ location: { region: 'Bavaria' }, network: { name: 'Example' } })
    ).toContain(
      'Location (approximate): Bavaria\nNetwork (name given by its owner): Example\n'
    );
    // A code no country has stays as it is.
    expect(fileOf({ location: { country: 'QX' } })).toContain(
      '(approximate): QX\n'
    );
  });

  it('admits no other line, and no value that breaks out of its own', () => {
    const pattern = new RegExp(DEVICE_DETAILS_FILE_PATTERN, 'u');
    const file = deviceDetailsFile({ user_agent: 'ExampleTV/4.2' });
    for (const sample of [
      `${file}\n`,
      `${file}Location (approximate): Berlin, Germany\n`,
      file.split('\n').slice(1).join('\n'),
      deviceDetailsFile({ user_agent: 'TV\nLocation (approximate): Berlin' }),
      deviceDetailsFile({ user_agent: '<b>TV</b>' }),
      deviceDetailsFile({
        network: { name: `left${String.fromCodePoint(0x202e)}right` },
      }),
      file.trimEnd(),
      '',
    ]) {
      expect(pattern.test(sample), JSON.stringify(sample)).toBe(false);
    }
  });

  it('admits the same three lines in other words, so a translation breaks no contract', () => {
    const pattern = new RegExp(DEVICE_DETAILS_FILE_PATTERN, 'u');
    expect(
      pattern.test('Standort (ungefähr): Bayern\nNetz: unbekannt\n端末: 不明\n')
    ).toBe(true);
  });

  it('has room for every value at the longest the step’s own schema allows', () => {
    const personal = stepNamed('device_confirm').personal as unknown as {
      properties: {
        location: { properties: { region: { maxLength: number } } };
        network: {
          properties: { asn: { maximum: number }; name: { maxLength: number } };
        };
        user_agent: { maxLength: number };
      };
    };
    const { location, network, user_agent } = personal.properties;
    const longest = fileOf({
      // The longest English name of a country is that of South Georgia and its neighbours.
      location: {
        country: 'GS',
        region: 'r'.repeat(location.properties.region.maxLength),
      },
      network: {
        asn: network.properties.asn.maximum,
        name: 'n'.repeat(network.properties.name.maxLength),
      },
      user_agent: 'u'.repeat(user_agent.maxLength),
    });
    expect(longest.length).toBeLessThan(DEVICE_DETAILS_FILE_MAX_LENGTH * 0.75);
  });
});
