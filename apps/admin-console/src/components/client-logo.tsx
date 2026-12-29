import { Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useId } from 'react';

import type { ClientLogo, ClientLogoView } from '../server/client-logo';
import {
  CLIENT_LOGO_ACTION_PATH,
  clientLogoImageHref,
} from '../server/client-logo-path';
import { ListFailureNotice } from './administration';
import { LogoField, postLogoChange } from './logo-field';

/**
 * THE LOGO SECTION of a client's Settings tab (#1511): its picture, its size, a file field that
 * uploads a new one and a button that removes it (`LogoField`). It is no field of the client's
 * form: the admin API's `clients.logo.*` stores it, and each upload or removal is a write the
 * page saves at once, through the console's client logo route (`POST /actions/client-logo`,
 * `server/client-logo.ts`), with no review and no passkey.
 *
 * The picture shows here and on no page a person signs in on, which the section says.
 */

/** Where docs.qauth.dev explains a client's logo. */
export const CLIENT_LOGO_DOCS =
  'https://docs.qauth.dev/operate/clients/#a-clients-logo';

export function ClientLogoSection({
  csrf,
  realmId,
  realmQuery,
  clientId,
  clientName,
  logo,
  locked,
}: {
  /** The check value of the page's posts. */
  readonly csrf: string;
  readonly realmId: string;
  /** The realm the picture's address names: the one the page acts on, when it is not the console's own. */
  readonly realmQuery?: string;
  readonly clientId: string;
  readonly clientName: string;
  /** The client's logo, as the page loaded it. */
  readonly logo: ClientLogoView;
  readonly locked: boolean;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-2">
      <Heading level={2} id={headingId}>
        {t('admin.clients.logo.heading')}
      </Heading>
      <Text>{t('admin.clients.logo.body')}</Text>
      {logo.kind === 'shown' ? (
        <LogoField
          attributes={{ 'data-client-logo': clientId }}
          texts={{
            label: t('admin.clients.logo.label'),
            alt: t('admin.clients.logo.alt', { name: clientName }),
            none: t('admin.brand.logo.none'),
            upload: t('admin.clients.logo.upload'),
            remove: t('admin.clients.logo.remove'),
            confirmTitle: t('admin.clients.logo.confirm-title'),
            confirmBody: t('admin.clients.logo.confirm-body'),
            summary: t('admin.clients.logo.summary'),
          }}
          docs={CLIENT_LOGO_DOCS}
          saved={logo.logo}
          imageHref={(sha256) =>
            clientLogoImageHref(clientId, sha256, realmQuery)
          }
          backdrop="light"
          locked={locked}
          send={(change) =>
            postLogoChange<ClientLogo>(CLIENT_LOGO_ACTION_PATH, {
              csrf,
              realmId,
              clientId,
              ...change,
            })
          }
        />
      ) : (
        <ListFailureNotice
          failure={logo}
          refused={t('admin.clients.logo.refused-read')}
        />
      )}
    </section>
  );
}
