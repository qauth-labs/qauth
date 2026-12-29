import { PNG } from 'pngjs';
import { describe, expect, it } from 'vitest';

import {
  BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES,
  builtInUpstreamProviderIcon,
  upstreamProviderIconDigest,
  upstreamProviderIconUrl,
} from './upstream-provider-icons';

/** Where a provider's icon is served, and what is served there (#714). */

const ISSUER = 'https://realm.example';
const NONE = { iconName: null, iconSha256: null };
const UPLOADED = { iconName: null, iconSha256: 'ab'.repeat(32) };

describe('the built-in icons', () => {
  it.each(BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES)(
    '%s is a small PNG with something drawn',
    (name) => {
      const digest = upstreamProviderIconDigest({
        iconName: name,
        iconSha256: null,
      });
      const image = builtInUpstreamProviderIcon(digest as string);
      const { width, height, data } = PNG.sync.read(image as Buffer);
      expect([width, height]).toEqual([96, 96]);
      expect(image?.length).toBeLessThan(8 * 1024);
      const opaque = data.filter(
        (value, index) => index % 4 === 3 && value === 255
      ).length;
      expect(opaque).toBeGreaterThan(200);
      // The ground is clear, so the icon stands on a light page and a dark one.
      expect(data[3]).toBe(0);
    }
  );

  it('are each another image', () => {
    const digests = BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES.map((iconName) =>
      upstreamProviderIconDigest({ iconName, iconSha256: null })
    );
    expect(new Set(digests).size).toBe(
      BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES.length
    );
  });
});

describe('the URL of an icon', () => {
  it('is on the origin of the realm and holds the digest of the image', () => {
    expect(upstreamProviderIconUrl(`${ISSUER}/`, 'oidc_corp', UPLOADED)).toBe(
      `${ISSUER}/interaction/v1-rc.0/upstream/oidc_corp/icon/${'ab'.repeat(32)}`
    );
  });

  it('is none for a provider with no icon, or with a name this server does not know', () => {
    expect(upstreamProviderIconUrl(ISSUER, 'oidc_corp', NONE)).toBeUndefined();
    expect(
      upstreamProviderIconUrl(ISSUER, 'oidc_corp', {
        iconName: 'toString',
        iconSha256: null,
      })
    ).toBeUndefined();
  });
});

it('knows no built-in icon by the digest of an uploaded one', () => {
  expect(builtInUpstreamProviderIcon('cd'.repeat(32))).toBeUndefined();
});
