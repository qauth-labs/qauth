import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import {
  ADMIN_ENROLMENT_START_PATH,
  ADMIN_ENROLMENT_TOKEN_MEMBER,
  FORM_ENCODING,
} from '../contract';
import { CeremonyShell } from './ceremony-shell';

/**
 * The admin enrolment page, `/ui/admin-enrolment` (#622; ADR-019 Decision 7,
 * ADR-020 §3): the page the break-glass CLI's enrolment URL opens
 * (`/ui/admin-enrolment#token=…`, #602, #621). It explains what the link
 * does, says before anything is made that the account cannot approve another
 * admin's request for 7 days once its passkey is stored, and starts the
 * enrolment when the person asks.
 *
 * The token travels in the URL's fragment, which no request carries: the
 * server render never sees it, and the page reads no interaction and no
 * query. Its script (`enhance/admin-enrolment.js`) reads the token, takes it
 * out of the address bar and the history entry, puts it in the form's one
 * hidden field and shows the form. Nothing starts on load, so a link scanner
 * that runs scripts starts nothing: "Continue" posts the token as a plain
 * HTML form to the auth server's start (`POST /auth/admin-enrolment`), on the
 * realm origin, which sends the browser on to the ceremony page of the
 * `admin_enrolment` step, or to one refusal page whatever the token's fault.
 *
 * Without JavaScript the fragment cannot be read: the page says so. A link
 * with no token says it is incomplete. The page draws the app's own brand:
 * it reads no realm.
 */
export function AdminEnrolmentPage() {
  const { t } = useTranslator();
  return (
    <CeremonyShell>
      <div className="flex flex-col gap-6">
        <div className="flex flex-col gap-2">
          <Heading level={1}>{t('ceremony.admin-enrolment.heading')}</Heading>
          <Text tone="muted">{t('ceremony.admin-enrolment.lead')}</Text>
        </div>
        <Alert variant="info" title={t('ceremony.admin-enrolment.wait.title')}>
          <span>{t('ceremony.admin-enrolment.wait.description')}</span>
        </Alert>
        <Alert
          variant="info"
          title={t('ceremony.admin-enrolment.no-script.title')}
          data-enrolment-no-script=""
        >
          <span>{t('ceremony.admin-enrolment.no-script.description')}</span>
        </Alert>
        <Alert
          variant="error"
          title={t('ceremony.admin-enrolment.missing.title')}
          data-enrolment-missing=""
          hidden
        >
          <span>{t('ceremony.admin-enrolment.missing.description')}</span>
        </Alert>
        <form
          method="post"
          action={ADMIN_ENROLMENT_START_PATH}
          encType={FORM_ENCODING}
          className="flex flex-col gap-3"
          data-enrolment-start=""
          hidden
        >
          <input
            type="hidden"
            name={ADMIN_ENROLMENT_TOKEN_MEMBER}
            defaultValue=""
          />
          <Button type="submit" className="w-full">
            {t('ceremony.admin-enrolment.continue')}
          </Button>
        </form>
      </div>
    </CeremonyShell>
  );
}
