import type { AdminSchemas } from '@qauth-labs/admin';
import { CopyField } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useForgetOnPageHide } from '@qauth-labs/ui/interactive';

import { ChangeOutcome, useUtcTime } from './administration';

/**
 * What the admins page says of an admin it added: the account, the one-time enrolment link and
 * from when the admin approves. The link leaves the page with it: `onForget` drops it before the
 * browser keeps the page for Back, and `enrolment` is `null` from then on.
 */
export function AddedAdmin({
  admin,
  enrolment,
  onForget,
}: {
  readonly admin: Pick<
    AdminSchemas.AdminAccountCreated['admin'],
    'id' | 'approvesFrom'
  >;
  readonly enrolment: AdminSchemas.AdminAccountCreated['enrolment'] | null;
  readonly onForget: () => void;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  useForgetOnPageHide(enrolment !== null, onForget);
  return (
    <ChangeOutcome>
      <div className="flex flex-col gap-3">
        <p>{t('admin.admins.added', { accountId: admin.id })}</p>
        {enrolment === null ? (
          <p>{t('admin.admins.enrolment-gone')}</p>
        ) : (
          <>
            <CopyField
              label={t('admin.admins.enrolment-link')}
              value={enrolment.url}
            />
            <p>
              {t('admin.admins.enrolment-expires', {
                time: time(enrolment.expiresAt),
              })}
            </p>
          </>
        )}
        <p>
          {admin.approvesFrom === null
            ? t('admin.admins.approves.never')
            : t('admin.admins.approves.from', {
                time: time(admin.approvesFrom),
              })}
        </p>
      </div>
    </ChangeOutcome>
  );
}
