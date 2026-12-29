import type { RealmPolicies } from '@qauth-labs/fastify-plugin-realm-policy';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance } from 'fastify';

import { ceremonyTextOverrides, type TextOverrides } from './text-overrides';

/**
 * WHAT THE SIGN-IN PAGES SHOW OF THE REALM (#1599; ADR-019 Decision 5, ADR-020
 * forks C and F): its brand and its own texts, from the realm's `brand` and
 * `localization` policies and its logos, in the form the Interaction API's
 * step read carries them.
 */

/** The media type of every stored brand logo. */
export const BRAND_LOGO_MEDIA_TYPE = 'image/png';

/**
 * The path of a realm's brand logo on its own origin, which
 * `routes/interaction-brand-logo.ts` serves: the image by its SHA-256, so
 * what a path answers never changes and a changed logo has a new path.
 */
export function brandLogoPath(digest: string): string {
  return `/interaction/v1-rc.0/brand/logo/${digest}`;
}

/** An image as the contract's `Asset` names one. */
interface BrandAsset {
  readonly url: string;
  readonly width: number;
  readonly height: number;
}

type BrandPolicies = RealmPolicies['brand'];
type LogoSummary = Awaited<
  ReturnType<FastifyInstance['repositories']['realmBrandLogos']['listByRealm']>
>[number];
type BrandColors = NonNullable<BrandPolicies['colors']['light']>;
type BrandStrings = BrandPolicies['strings'][string];

/** The step read's `brand`, as the contract's `Brand` states it. */
export interface StepBrand {
  readonly font: BrandPolicies['font'];
  readonly darkMode: 'enabled' | 'disabled';
  readonly logo?: { readonly light: BrandAsset; readonly dark?: BrandAsset };
  readonly colors?: {
    readonly light?: BrandColors;
    readonly dark?: BrandColors;
  };
  readonly links?: { readonly [kind in keyof BrandPolicies['links']]?: string };
  readonly strings?: Readonly<Record<string, BrandStrings>>;
}

/** The members of `record` that hold a value, or `undefined` when none does. */
function setMembers<T extends object>(
  record: T
): { [K in keyof T]?: NonNullable<T[K]> } | undefined {
  const members = Object.entries(record).filter(
    ([, value]) => value !== null && value !== undefined
  );
  return members.length === 0
    ? undefined
    : (Object.fromEntries(members) as { [K in keyof T]?: NonNullable<T[K]> });
}

/**
 * The brand of a step read: what the realm's `brand` policies set, and its
 * logos. A member the realm did not set is left out, and the page keeps its
 * own for it. A dark logo is an addition to the light one, so a realm with a
 * dark logo alone shows none (the contract's `logo.light` is required).
 */
export function stepBrand(
  brand: BrandPolicies,
  logos: readonly Pick<LogoSummary, 'scheme' | 'sha256' | 'width' | 'height'>[]
): StepBrand {
  const asset = (scheme: 'light' | 'dark'): BrandAsset | undefined => {
    const logo = logos.find((candidate) => candidate.scheme === scheme);
    return logo === undefined
      ? undefined
      : {
          url: brandLogoPath(logo.sha256),
          width: logo.width,
          height: logo.height,
        };
  };
  const light = asset('light');
  const dark = asset('dark');
  const colors = setMembers(brand.colors);
  const links = setMembers(brand.links);
  const strings = Object.fromEntries(
    Object.entries(brand.strings).filter(
      ([, texts]) => setMembers(texts) !== undefined
    )
  );
  return {
    ...(light === undefined
      ? {}
      : { logo: dark === undefined ? { light } : { light, dark } }),
    ...(colors === undefined ? {} : { colors }),
    font: brand.font,
    ...(links === undefined ? {} : { links }),
    ...(Object.keys(strings).length === 0 ? {} : { strings }),
    darkMode: brand.darkMode ? 'enabled' : 'disabled',
  };
}

/**
 * The steps that carry no override: their screens are where a person decides
 * on another party's request, and their words are QAuth's in every realm
 * (ADR-019 Decision 6). The policy refuses the keys of those screens; this
 * keeps the shared texts on them (`ui.`, the page's shell) QAuth's too.
 */
const STEPS_WITHOUT_OVERRIDES: ReadonlySet<string> = new Set(
  ['consent', 'logout_confirm', 'approval', 'device_confirm'].map(stepUrn)
);

/**
 * What a step read at `step` shows of the realm: its brand, and its own texts
 * for the sign-in pages, unless the step takes none. Read from the realm's row
 * and its logos every time, never from a cache, so what an admin saves is on
 * the next page.
 *
 * @throws Error when the realm has no policies to read, as the sign-in's own
 *   policy read does
 */
export async function readRealmPageSettings(
  server: Pick<FastifyInstance, 'policyStore' | 'repositories'>,
  realmId: string,
  step: string
): Promise<{
  readonly brand: StepBrand;
  readonly textOverrides?: TextOverrides;
}> {
  const [snapshot, logos] = await Promise.all([
    server.policyStore.get(realmId),
    server.repositories.realmBrandLogos.listByRealm(realmId),
  ]);
  if (snapshot === undefined)
    throw new Error('the realm of the step read has no policies to read');
  const brand = stepBrand(snapshot.policies.brand, logos);
  if (STEPS_WITHOUT_OVERRIDES.has(step)) return { brand };
  const textOverrides = ceremonyTextOverrides(
    snapshot.policies.localization.overrides
  );
  return {
    brand,
    ...(Object.keys(textOverrides).length === 0 ? {} : { textOverrides }),
  };
}
