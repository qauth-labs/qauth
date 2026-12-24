// @vitest-environment jsdom
import type { AdminSchemas } from '@qauth-labs/admin';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { ConsoleView } from '../server/console-data';
import type { TestDelivery } from '../server/webhooks';
import { TestAnswer } from './webhook-deliveries';
import { SecretNotice, useAnsweredSecret, useLastResult, WebhookSecretDialog } from './webhooks';

/**
 * WHAT THE WEBHOOK PAGES SAY AND KEEP (#1509): the last result of a webhook,
 * the answer to a test event, and a signing secret that leaves with its page.
 */

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let unmount: (() => void) | undefined;
afterEach(() => {
  unmount?.();
  unmount = undefined;
  document.body.innerHTML = '';
});

const en = translatorFor('en');

async function render(element: ReactNode): Promise<void> {
  const root = createRoot(document.body.appendChild(document.createElement('div')));
  unmount = () => act(() => root.unmount());
  await act(async () => {
    root.render(<I18nProvider locale="en">{element}</I18nProvider>);
  });
}

describe('the last result of a webhook', () => {
  type Last = AdminSchemas.AdminWebhookLastDelivery;
  const at = '2026-12-05T09:15:00.000Z';
  function LastResult({ last }: { readonly last: Last | null }) {
    return <p>{useLastResult()(last)}</p>;
  }
  const textOf = async (last: Partial<Last> | null) => {
    await render(
      <LastResult
        last={
          last === null
            ? null
            : { status: 'pending', statusCode: null, errorClass: null, updatedAt: at, ...last }
        }
      />
    );
    return document.body.textContent;
  };

  it('says that a delivery waits, also when it arrived once and is sent again', async () => {
    const waits = /^Waiting to be sent since December 5, 2026/;
    expect(await textOf({})).toMatch(waits);
    unmount?.();
    // The admin API keeps the status of the attempt that arrived.
    expect(await textOf({ statusCode: 204 })).toMatch(waits);
  });

  it('says why a delivery that failed is tried again', async () => {
    const text = await textOf({ statusCode: 503, errorClass: 'http_status' });
    expect(text).toContain('Trying again');
    expect(text).toContain(en.t('admin.webhooks.failure.status', { status: '503' }));
  });
});

describe('the answer to a test event', () => {
  it('is the one of its latest attempt, also once the event is sent again', async () => {
    const attempt = {
      attempt: 1,
      startedAt: '2026-12-05T09:15:00.000Z',
      finishedAt: '2026-12-05T09:15:01.000Z',
      result: 'delivered',
      statusCode: 204,
      errorClass: null,
      responseExcerpt: null,
    } as AdminSchemas.AdminWebhookDeliveryAttempt;
    const test = {
      eventId: 'f8200000-0000-4000-8000-000000000001',
      delivery: { status: 'pending', attempts: [attempt] },
    } as unknown as TestDelivery;
    await render(
      <TestAnswer
        test={test}
        webhook={{} as AdminSchemas.AdminWebhookSubscription}
        view={{} as ConsoleView}
      />
    );
    expect(document.body.textContent).toContain(en.t('admin.webhooks.test.delivered'));
    expect(document.body.textContent).not.toContain(en.t('admin.webhooks.failure.unknown'));
  });
});

describe('a signing secret on the page', () => {
  const SECRET = 'whsec_ZXhhbXBsZS1vbmx5LWEtc2lnbmluZy1zZWNyZXQ=';
  function Page({ answer }: { readonly answer: unknown }) {
    const [held, take] = useAnsweredSecret();
    return (
      <>
        <button type="button" onClick={() => take(answer)}>
          Approve
        </button>
        <SecretNotice held={held} href="/webhooks" link="All webhooks" />
        {held?.kind === 'shown' ? (
          <WebhookSecretDialog answered={held.answered} rotated={false} onDone={vi.fn()} />
        ) : null}
      </>
    );
  }
  const approved = async (answer: unknown) => {
    await render(<Page answer={answer} />);
    await act(async () => document.querySelector('button')?.click());
  };

  it('is off the page before the browser keeps the page for Back', async () => {
    await approved({ id: 'f8000000-0000-4000-8000-000000000001', secret: SECRET });
    expect(document.documentElement.outerHTML).toContain(SECRET);
    // Outside `act`, as in a browser: nothing runs after the event.
    window.dispatchEvent(new Event('pagehide'));
    expect(document.documentElement.outerHTML).not.toContain('whsec_');
    expect(document.body.textContent).toContain(en.t('admin.webhooks.secret.gone'));
  });

  it('is asked for again when the answer holds none', async () => {
    await approved({ id: 'f8000000-0000-4000-8000-000000000001' });
    expect(document.body.textContent).toContain(en.t('admin.webhooks.secret.unread'));
  });
});
