import { useTranslator } from '@qauth-labs/ui/i18n';

import type { BrandLogo, BrandLogosView } from '../server/brand-logo';
import {
  BRAND_LOGO_ACTION_PATH,
  BRAND_LOGO_SCHEMES,
  brandLogoImageHref,
  type BrandLogoScheme,
} from '../server/brand-logo-path';
import { ListFailureNotice } from './administration';
import { LogoField, postLogoChange } from './logo-field';
import { SettingsSection } from './realm-policy';

/**
 * THE BRAND SCREEN'S LOGO SECTION (#695): the realm's logo for light mode and for dark mode,
 * each with its picture, its size, a file field that uploads a new one and a button that removes
 * it (`LogoField`). A logo is no realm policy: the admin API's logo operations store it, and each
 * upload or removal is a write the page saves at once, through the console's brand logo route
 * (`POST /actions/brand-logo`, `server/brand-logo.ts`), with no review and no passkey.
 */

/** Where docs.qauth.dev explains the brand logo: its section of the admin API reference. */
export const BRAND_LOGO_DOCS =
  'https://docs.qauth.dev/reference/admin-api/#the-brand-logo';

export interface BrandLogoSectionProps {
  /** The check value of the page's posts. */
  readonly csrf: string;
  /** The realm the page acts on. */
  readonly realmId: string;
  /** The realm the picture's address names: the one the page acts on, when it is not the console's own. */
  readonly realmQuery?: string;
  /** The realm's logos, as the page loaded them. */
  readonly logos: BrandLogosView;
}

/** The logo section: a row for each colour scheme, or why the logos could not be read. */
export function BrandLogoSection({
  csrf,
  realmId,
  realmQuery,
  logos,
}: BrandLogoSectionProps) {
  const { t } = useTranslator();
  return (
    <SettingsSection
      heading={t('admin.brand.logo.section')}
      body={t('admin.brand.logo.body')}
    >
      {logos.kind === 'shown' ? (
        BRAND_LOGO_SCHEMES.map((scheme) => (
          <BrandLogoRow
            key={scheme}
            scheme={scheme}
            saved={logos[scheme]}
            csrf={csrf}
            realmId={realmId}
            {...(realmQuery === undefined ? {} : { realmQuery })}
          />
        ))
      ) : (
        <ListFailureNotice
          failure={logos}
          refused={t('admin.brand.logo.refused-read')}
        />
      )}
    </SettingsSection>
  );
}

/** One scheme's logo. */
function BrandLogoRow({
  scheme,
  saved,
  csrf,
  realmId,
  realmQuery,
}: {
  readonly scheme: BrandLogoScheme;
  readonly saved: BrandLogo | null;
  readonly csrf: string;
  readonly realmId: string;
  readonly realmQuery?: string;
}) {
  const { t } = useTranslator();
  const light = scheme === 'light';
  return (
    <LogoField
      attributes={{ 'data-brand-logo': scheme }}
      texts={{
        label: light ? t('admin.brand.logo.light') : t('admin.brand.logo.dark'),
        alt: light
          ? t('admin.brand.logo.alt-light')
          : t('admin.brand.logo.alt-dark'),
        none: t('admin.brand.logo.none'),
        upload: light
          ? t('admin.brand.logo.upload-light')
          : t('admin.brand.logo.upload-dark'),
        remove: light
          ? t('admin.brand.logo.remove-light')
          : t('admin.brand.logo.remove-dark'),
        confirmTitle: light
          ? t('admin.brand.logo.confirm-title-light')
          : t('admin.brand.logo.confirm-title-dark'),
        confirmBody: t('admin.brand.logo.confirm-body'),
        summary: t('admin.brand.logo.summary'),
      }}
      docs={BRAND_LOGO_DOCS}
      saved={saved}
      imageHref={(sha256) => brandLogoImageHref(scheme, sha256, realmQuery)}
      backdrop={scheme}
      send={(change) =>
        postLogoChange<BrandLogo>(BRAND_LOGO_ACTION_PATH, {
          csrf,
          realmId,
          scheme,
          ...change,
        })
      }
    />
  );
}
