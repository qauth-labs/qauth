// @vitest-environment jsdom
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { StepUpResult } from '../server/step-up';
import { useSettingsStepUp } from './settings';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

/** The hook in a page, and what it last gave. */
function mount() {
  const seen: { current?: ReturnType<typeof useSettingsStepUp> } = {};
  function Page() {
    seen.current = useSettingsStepUp('csrf-1', 'realms.policies.update', {
      path: { realmId: '0b6f7c1e-0000-4000-8000-000000000001' },
      body: { password: { minLength: 10 } },
    });
    return null;
  }
  const root = createRoot(document.createElement('div'));
  act(() => {
    root.render(
      <I18nProvider locale="en">
        <Page />
      </I18nProvider>
    );
  });
  return { seen, root };
}

function answer(result: StepUpResult) {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(JSON.stringify(result), { status: 200 }))
  );
}

afterEach(() => vi.unstubAllGlobals());

describe('the step-up of a settings save', () => {
  it('starts with the note, closes the dialog once it ran, and starts fresh when Save opens it again', async () => {
    const { seen, root } = mount();
    expect(seen.current?.stepUp.state).toEqual({ kind: 'ready' });

    answer({ kind: 'done', status: 200, data: {} });
    await act(async () => seen.current?.stepUp.onStart('Ticket OPS-12'));
    const [, init] = vi.mocked(fetch).mock.calls[0] ?? [];
    expect(JSON.parse(String(init?.body))).toMatchObject({
      action: 'start',
      operation: 'realms.policies.update',
      reason: 'Ticket OPS-12',
      csrf: 'csrf-1',
    });
    expect(seen.current?.stepUp.state).toBeNull();
    expect(seen.current?.result).toEqual({ kind: 'done', status: 200, data: {} });

    act(() => seen.current?.stepUp.onOpen?.());
    expect(seen.current?.stepUp.state).toEqual({ kind: 'ready' });
    expect(seen.current?.result).toBeUndefined();
    act(() => root.unmount());
  });

  it('fails, and stops waiting, when the console stops answering', async () => {
    const { seen, root } = mount();
    // A proxy's error page instead of the function's answer …
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('<html>Bad gateway</html>', { status: 502 }))
    );
    await act(async () => seen.current?.stepUp.onStart(undefined));
    const lost = {
      kind: 'failed',
      message: expect.stringContaining('the operation may have run or not'),
    };
    expect(seen.current?.stepUp.state).toEqual(lost);
    expect(seen.current?.result).toBeUndefined();

    // … or no answer at all: Try again fails the same way, and Save still starts afresh.
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      })
    );
    await act(async () => seen.current?.stepUp.onStart(undefined));
    expect(seen.current?.stepUp.state).toEqual(lost);
    act(() => seen.current?.stepUp.onOpen?.());
    expect(seen.current?.stepUp.state).toEqual({ kind: 'ready' });
    act(() => root.unmount());
  });

  it('keeps a failure until Save opens a fresh step-up', async () => {
    const { seen, root } = mount();
    answer({ kind: 'closed', reason: 'denied' });
    await act(async () => seen.current?.stepUp.onStart(undefined));
    expect(seen.current?.stepUp.state).toMatchObject({ kind: 'failed' });
    act(() => seen.current?.stepUp.onOpen?.());
    expect(seen.current?.stepUp.state).toEqual({ kind: 'ready' });
    act(() => root.unmount());
  });
});
