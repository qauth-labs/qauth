import { renderToString } from 'react-dom/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../server/actions/token-inspector', () => ({
  inspectTokenFn: vi.fn(),
}));

const { navigate } = vi.hoisted(() => ({ navigate: vi.fn() }));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@tanstack/react-router')>();
  return {
    ...actual,
    useRouter: vi.fn(() => ({ navigate })),
  };
});

// The props the page gives the inspector, which the tests below read.
const { given } = vi.hoisted(() => ({
  given: { props: undefined as Record<string, unknown> | undefined },
}));

vi.mock('@qauth-labs/ui/interactive', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('@qauth-labs/ui/interactive')>();
  return {
    ...actual,
    TokenInspector: (props: Record<string, unknown>) => {
      given.props = props;
      return (
        <actual.TokenInspector
          {...(props as unknown as Parameters<typeof actual.TokenInspector>[0])}
        />
      );
    },
  };
});

import type { TokenInspectorAnswer } from '@qauth-labs/ui/interactive';

import { inspectTokenFn } from '../../server/actions/token-inspector';
import { Route } from './token-inspector';

const PageComponent = Route.options.component as NonNullable<
  typeof Route.options.component
>;

const TOKEN = 'eyJhbGciOiJFUzM4NCJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl';

/** The page's `inspect`, as the inspector calls it. */
function inspectOf(): (token: string) => Promise<TokenInspectorAnswer> {
  renderToString(<PageComponent />);
  return given.props?.['inspect'] as (
    token: string
  ) => Promise<TokenInspectorAnswer>;
}

describe('the token inspector page (#607)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    given.props = undefined;
  });

  it('opens with the inspector: a paste box that posts, never to a URL', () => {
    const html = renderToString(<PageComponent />);
    expect(html).toContain('Token inspector');
    expect(html).toContain('<textarea');
    expect(html).toContain('name="token"');
    expect(html).toContain('method="post"');
    // Nothing is inspected, or answered, before a token is pasted.
    expect(html).not.toContain('role="alert"');
    expect(inspectTokenFn).not.toHaveBeenCalled();
  });

  it('sends the token to the server function in its data, and hands the answer back as it is', async () => {
    const answers: TokenInspectorAnswer[] = [
      { kind: 'not-issued' },
      { kind: 'limited' },
      { kind: 'failed' },
    ];
    for (const answer of answers) {
      vi.mocked(inspectTokenFn).mockResolvedValueOnce(answer);
      await expect(inspectOf()(TOKEN)).resolves.toEqual(answer);
    }
    expect(inspectTokenFn).toHaveBeenCalledWith({ data: { token: TOKEN } });
    expect(navigate).not.toHaveBeenCalled();
  });

  it('sends a developer whose session ended to sign in, and answers failed', async () => {
    vi.mocked(inspectTokenFn).mockResolvedValue({ kind: 'unauthenticated' });

    await expect(inspectOf()(TOKEN)).resolves.toEqual({ kind: 'failed' });
    expect(navigate).toHaveBeenCalledWith({ to: '/login' });
  });

  it('leaves the Authority Tree slot, and the no-script answer, unused', () => {
    renderToString(<PageComponent />);
    expect(Object.keys(given.props ?? {})).toEqual(['inspect']);
  });
});
