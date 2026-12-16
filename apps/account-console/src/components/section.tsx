import { ErrorPage, Heading, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { useId } from 'react';

import { type ConsoleSection, sectionName } from './console-shell';

/** A section's page, as the navigation lists it: every one but the start page. */
export type SectionId = Exclude<ConsoleSection, 'overview'>;

/** The line under a section's heading, and on the start page. */
export function sectionIntro(t: Translator['t'], section: SectionId): string {
  switch (section) {
    case 'profile':
      return t('account.section.profile.intro');
    case 'security':
      return t('account.section.security.intro');
    case 'sessions':
      return t('account.section.sessions.intro');
    case 'security-log':
      return t('account.section.security-log.intro');
    case 'connected-apps':
      return t('account.section.connected-apps.intro');
  }
}

/**
 * The state a section's body is in (ADR-020 §5, criterion 4): `empty`
 * while it has nothing to show, `loading` while its details load, `error`
 * when they could not be loaded. Each section fills its body as it is built
 * (ACC-04 to ACC-12); until then every section is empty.
 */
export type SectionState = 'empty' | 'loading' | 'error';

/**
 * A section's empty state: the section has nothing to show, and says so.
 *
 * **Role:** a `region` named by its heading.
 */
export function SectionEmpty() {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <section
      aria-labelledby={headingId}
      data-section-state="empty"
      className="border-border rounded-surface flex flex-col gap-2 border p-4"
    >
      <Heading level={2} id={headingId}>
        {t('account.section.empty.heading')}
      </Heading>
      <Text>{t('account.section.empty.body')}</Text>
    </section>
  );
}

/**
 * A section's loading state: a busy region that a screen reader announces
 * once (`role="status"`), and nothing to press meanwhile.
 */
export function SectionLoading() {
  const { t } = useTranslator();
  return (
    <div role="status" aria-busy="true" data-section-state="loading" className="py-4">
      <Text tone="muted">{t('account.section.loading')}</Text>
    </div>
  );
}

/**
 * A section's error state: the console's error design (`libs/ui`'s
 * `ErrorPage`, ADR-020 §3), inside the shell, so the navigation stays: what
 * happened, what to do, and the trace id of the request, which support can
 * look up. It names no cause.
 */
export function SectionError({ traceId }: { readonly traceId: string }) {
  const { t } = useTranslator();
  return (
    <div data-section-state="error">
      <ErrorPage
        title={t('account.section.error.title')}
        description={t('account.section.error.description')}
        action={t('account.section.error.action')}
        traceId={traceId}
      />
    </div>
  );
}

/**
 * One section's page: its heading and its line, then its body in the state
 * it is in. The error state brings its own heading, so it stands alone.
 */
export function SectionPage({
  section,
  state,
  traceId,
}: {
  readonly section: SectionId;
  readonly state: SectionState;
  readonly traceId: string;
}) {
  const { t } = useTranslator();
  if (state === 'error') return <SectionError traceId={traceId} />;
  return (
    <div className="flex flex-col gap-4">
      <Heading level={1}>{sectionName(t, section)}</Heading>
      <Text>{sectionIntro(t, section)}</Text>
      {state === 'loading' ? <SectionLoading /> : <SectionEmpty />}
    </div>
  );
}
