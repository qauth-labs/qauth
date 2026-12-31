import { I18nProvider } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { renderHook } from 'vitest-browser-react';

import type { StepUpResult } from '../server/step-up';
import { useSettingsStepUp } from './settings';

/** The hook in a page, and what it last gave. */
async function mount() {
  const { result } = await renderHook(
    () =>
      useSettingsStepUp('csrf-1', 'realms.policies.update', {
        path: { realmId: '0b6f7c1e-0000-4000-8000-000000000001' },
        body: { password: { minLength: 10 } },
      }),
    {
      wrapper: ({ children }: { readonly children: ReactNode }) => (
        <I18nProvider locale="en">{children}</I18nProvider>
      ),
    }
  );
  return result;
}

function answer(result: StepUpResult) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(JSON.stringify(result), { status: 200 }))
  );
}

describe('the step-up of a settings save', () => {
  it('starts with the note, closes the dialog once it ran, and starts fresh when Save opens it again', async () => {
    const seen = await mount();
    expect(seen.current.stepUp.state).toEqual({ kind: 'ready' });

    answer({ kind: 'done', status: 200, data: {} });
    seen.current.stepUp.onStart('Ticket OPS-12');
    await expect.poll(() => seen.current.stepUp.state).toBeNull();
    const [, init] = vi.mocked(fetch).mock.calls[0] ?? [];
    expect(JSON.parse(String(init?.body))).toMatchObject({
      action: 'start',
      operation: 'realms.policies.update',
      reason: 'Ticket OPS-12',
      csrf: 'csrf-1',
    });
    expect(seen.current.result).toEqual({
      kind: 'done',
      status: 200,
      data: {},
    });

    seen.current.stepUp.onOpen?.();
    await expect
      .poll(() => seen.current.stepUp.state)
      .toEqual({ kind: 'ready' });
    expect(seen.current.result).toBeUndefined();
  });

  it('fails, and stops waiting, when the console stops answering', async () => {
    const seen = await mount();
    // A proxy's error page instead of the function's answer …
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () => new Response('<html>Bad gateway</html>', { status: 502 })
      )
    );
    seen.current.stepUp.onStart(undefined);
    const lost = {
      kind: 'failed',
      message: expect.stringContaining('the operation may have run or not'),
      mayHaveRun: true,
    };
    await expect.poll(() => seen.current.stepUp.state).toEqual(lost);
    expect(seen.current.result).toBeUndefined();

    // … or no answer at all: Try again fails the same way, and Save still starts afresh.
    // Held back until the step-up shows it waits, so the failure that follows is this one's.
    let drop: (error: Error) => void = () => undefined;
    const connection = new Promise<Response>((_resolve, reject) => {
      drop = reject;
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(() => connection)
    );
    seen.current.stepUp.onStart(undefined);
    await expect
      .poll(() => seen.current.stepUp.state)
      .toEqual({ kind: 'pending' });
    drop(new TypeError('Failed to fetch'));
    await expect.poll(() => seen.current.stepUp.state).toEqual(lost);
    seen.current.stepUp.onOpen?.();
    await expect
      .poll(() => seen.current.stepUp.state)
      .toEqual({ kind: 'ready' });
  });

  it('keeps a failure until Save opens a fresh step-up', async () => {
    const seen = await mount();
    answer({ kind: 'closed', reason: 'denied' });
    seen.current.stepUp.onStart(undefined);
    await expect
      .poll(() => seen.current.stepUp.state)
      .toMatchObject({ kind: 'failed' });
    seen.current.stepUp.onOpen?.();
    await expect
      .poll(() => seen.current.stepUp.state)
      .toEqual({ kind: 'ready' });
  });
});
