import { Button, Card, CardContent, CopyField } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { snippetsFor } from '@qauth-labs/ui/sdk-snippets';
import { Link } from '@tanstack/react-router';

/**
 * The client list with no client yet (DEV-01): the next step, which is to
 * create one, and the SDK code that uses it (ADR-020 §5, criterion 4). The
 * snippets come from `@qauth-labs/ui/sdk-snippets`, which every console shows.
 */
export function FirstClientEmptyState() {
  const { t } = useTranslator();
  return (
    <Card>
      <CardContent className="space-y-8 py-12">
        <div className="text-center">
          <p className="text-body text-sm">
            {t('portal.clients.empty.status')}
          </p>
          <Link to="/clients/new" className="mt-4 inline-block">
            <Button type="button">{t('portal.clients.empty.create')}</Button>
          </Link>
        </div>
        <div className="space-y-6">
          <p className="text-body text-sm">{t('portal.clients.empty.next')}</p>
          {snippetsFor('DEV-01').map((snippet) => (
            <section key={snippet.id} className="space-y-3">
              <h2 className="text-foreground text-base font-medium">
                {snippet.id === 'sign-in'
                  ? t('portal.clients.empty.sign-in')
                  : t('portal.clients.empty.protect-api')}
              </h2>
              <CopyField
                label={t('ui.sdk-snippet.install', {
                  package: snippet.packageName,
                })}
                value={snippet.install}
              />
              <CopyField
                label={t('ui.sdk-snippet.code', {
                  package: snippet.packageName,
                })}
                value={snippet.code}
                multiline
              />
              <a
                href={snippet.guide}
                className="text-primary-text text-sm underline-offset-4 hover:underline"
                target="_blank"
                rel="noreferrer"
              >
                {t('ui.sdk-snippet.guide', { package: snippet.packageName })}
              </a>
            </section>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
