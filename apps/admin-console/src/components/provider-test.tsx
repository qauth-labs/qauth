import type { AdminSchemas } from '@qauth-labs/admin';
import { Alert, Button, Heading, KeyValueList, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useId, useState } from 'react';

import type { ConsoleView } from '../server/console-data';
import { PROVIDER_TEST_ACTION_PATH } from '../server/identity-provider-path';
import type { ProviderTestAnswer } from '../server/identity-providers';
import { useUtcTime } from './administration';
import { postAction } from './console-search';

/**
 * THE TEST OF AN IDENTITY PROVIDER (#714): `upstreamProviders.test` through
 * `POST /actions/provider-test`. It reads the provider's discovery document,
 * or resolves the endpoints set by hand, through the server's egress client,
 * and says the first thing that failed, or the endpoints a sign-in would use.
 * It tests the provider as it is stored, signs nobody in, sends no client
 * secret and changes nothing, so it asks for no approval.
 */

type Finding = NonNullable<AdminSchemas.AdminUpstreamProviderTest['finding']>;
type Target = NonNullable<AdminSchemas.AdminUpstreamProviderTest['target']>;

/** What a finding means and what to do about it. Each key is written out, so the catalog check reads it. */
function FindingText({ finding }: { readonly finding: Finding | null }) {
  const { t } = useTranslator();
  switch (finding) {
    case 'invalid_config':
      return <>{t('admin.providers.test.finding.invalid-config')}</>;
    case 'address_refused':
      return <>{t('admin.providers.test.finding.address-refused')}</>;
    case 'host_unreachable':
      return <>{t('admin.providers.test.finding.host-unreachable')}</>;
    case 'discovery_failed':
      return <>{t('admin.providers.test.finding.discovery-failed')}</>;
    case 'issuer_mismatch':
      return <>{t('admin.providers.test.finding.issuer-mismatch')}</>;
    case 'invalid_document':
      return <>{t('admin.providers.test.finding.invalid-document')}</>;
    default:
      return <>{t('admin.providers.test.finding.other')}</>;
  }
}

/** The address a finding is about. Each key is written out, so the catalog check reads it. */
function useTargetName(): (target: Target) => string {
  const { t } = useTranslator();
  return (target) => {
    switch (target) {
      case 'issuer':
        return t('admin.providers.field.issuer');
      case 'authorization':
        return t('admin.providers.field.authorization');
      case 'token':
        return t('admin.providers.field.token');
      case 'jwks':
        return t('admin.providers.field.jwks');
      case 'userinfo':
        return t('admin.providers.field.userinfo');
    }
  };
}

/** Where the test stands. */
type TestState =
  | { readonly kind: 'idle' }
  | { readonly kind: 'busy' }
  | {
      readonly kind: 'tested';
      readonly test: AdminSchemas.AdminUpstreamProviderTest;
    }
  | { readonly kind: 'failed'; readonly message: string };

/** The test section of a generic provider's page: its button, and what the last test found. */
export function ProviderTest({
  view,
  realmId,
  provider,
}: {
  readonly view: ConsoleView;
  readonly realmId: string;
  readonly provider: string;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [state, setState] = useState<TestState>({ kind: 'idle' });

  const run = async () => {
    setState({ kind: 'busy' });
    let answer: ProviderTestAnswer;
    try {
      answer = await postAction<ProviderTestAnswer>(PROVIDER_TEST_ACTION_PATH, {
        csrf: view.csrf,
        realmId,
        provider,
      });
    } catch {
      setState({ kind: 'failed', message: t('admin.providers.test.failed') });
      return;
    }
    switch (answer.kind) {
      case 'tested':
        setState({ kind: 'tested', test: answer.test });
        return;
      case 'signedOut':
        window.location.assign('/signed-out');
        return;
      case 'refused':
        setState({
          kind: 'failed',
          message: t('admin.step-up.refused', {
            errorCode: answer.code ?? String(answer.status),
          }),
        });
        return;
      case 'failed':
        setState({ kind: 'failed', message: t('admin.providers.test.failed') });
    }
  };

  return (
    <section
      aria-labelledby={`${id}-heading`}
      className="flex flex-col gap-3"
      data-provider-test
    >
      <Heading level={2} id={`${id}-heading`}>
        {t('admin.providers.test.heading')}
      </Heading>
      <Text>{t('admin.providers.test.body')}</Text>
      <div>
        <Button
          type="button"
          variant="outline"
          disabled={state.kind === 'busy'}
          onClick={() => void run()}
        >
          {t('admin.providers.test.run')}
        </Button>
      </div>
      <div role="status" className="flex flex-col gap-3">
        {state.kind === 'busy' ? (
          <Text>{t('admin.providers.test.running')}</Text>
        ) : null}
        {state.kind === 'failed' ? (
          <Alert variant="error">{state.message}</Alert>
        ) : null}
        {state.kind === 'tested' ? <TestResult test={state.test} /> : null}
      </div>
    </section>
  );
}

/** What a test found: the endpoints a sign-in would use, or the first check that failed. */
function TestResult({
  test,
}: {
  readonly test: AdminSchemas.AdminUpstreamProviderTest;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const targetName = useTargetName();
  const { endpoints } = test;
  return (
    <div
      className="flex flex-col gap-3"
      data-test-ok={String(test.ok)}
      {...(test.finding === null ? {} : { 'data-test-finding': test.finding })}
    >
      {test.ok ? (
        <Alert variant="success">{t('admin.providers.test.passed')}</Alert>
      ) : (
        <Alert variant="error">
          <p className="font-semibold">
            <FindingText finding={test.finding} />
          </p>
          {test.detail === null ? null : (
            <p className="wrap-anywhere">{test.detail}</p>
          )}
          {test.target === null ? null : (
            <p>
              {t('admin.providers.test.target', {
                setting: targetName(test.target),
              })}
            </p>
          )}
        </Alert>
      )}
      {endpoints === null ? null : (
        <KeyValueList
          aria-label={t('admin.providers.test.endpoints')}
          items={[
            {
              key: 'source',
              label: t('admin.providers.field.endpoints'),
              value:
                endpoints.source === 'discovery'
                  ? t('admin.providers.endpoints.discovery')
                  : t('admin.providers.endpoints.manual'),
            },
            ...(['authorization', 'token', 'jwks', 'userinfo'] as const).map(
              (name) => ({
                key: name,
                label: targetName(name),
                value: (
                  <span className="wrap-anywhere">
                    {endpoints[name] ?? t('admin.providers.none')}
                  </span>
                ),
                mono: endpoints[name] !== null,
              })
            ),
          ]}
        />
      )}
      <Text className="text-muted-foreground text-sm">
        {t('admin.providers.test.checked', { time: time(test.checkedAt) })}
      </Text>
    </div>
  );
}
