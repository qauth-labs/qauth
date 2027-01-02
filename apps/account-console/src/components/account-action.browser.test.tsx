import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import {
  ActionApproval,
  ActionOutcome,
  type ActionPost,
  type ActionState,
  postAction,
  ResumedAction,
  UNREACHABLE,
  useAccountAction,
  useResumedRefusal,
  useResumedResult,
} from './account-action';

const en = translatorFor('en');
const CSRF = 'check-value';

beforeEach(() => window.history.replaceState(null, '', '/'));

const inEnglish = (node: React.ReactNode) => (
  <I18nProvider locale="en">{node}</I18nProvider>
);

describe('the resumed action (the shell, back from a new sign-in)', () => {
  it('asks the server once to repeat the kept action, takes the id out of the address, and says how it went', async () => {
    window.history.replaceState(
      null,
      '',
      '/security?tab=password&resume=AAAAAAAAAAAAAAAAAAAAAA'
    );
    const post = vi.fn<ActionPost>(async () => ({
      kind: 'done',
      name: 'test.change',
      data: null,
    }));
    const screen = await render(
      inEnglish(<ResumedAction csrf={CSRF} post={post} />)
    );
    await screen.rerender(inEnglish(<ResumedAction csrf={CSRF} post={post} />));

    await expect
      .poll(() => screen.container.textContent)
      .toContain(en.t('account.action.done'));
    expect(post).toHaveBeenCalledTimes(1);
    expect(post).toHaveBeenCalledWith({
      csrf: CSRF,
      returnTo: '/security?tab=password',
      action: 'resume',
      id: 'AAAAAAAAAAAAAAAAAAAAAA',
    });
    expect(`${window.location.pathname}${window.location.search}`).toBe(
      '/security?tab=password'
    );
  });

  it('follows a renewal at once, and names a password change once it is read back (#685)', async () => {
    window.history.replaceState(
      null,
      '',
      '/security?resume=AAAAAAAAAAAAAAAAAAAAAA'
    );
    const url =
      '/auth/login?returnTo=%2Fsecurity%3Fresume%3DBBBBBBBBBBBBBBBBBBBBBB';
    const renewing = vi.fn<ActionPost>(async () => ({
      kind: 'renewSignIn',
      url,
    }));
    const navigate = vi.fn();
    const first = await render(
      inEnglish(
        <ResumedAction csrf={CSRF} post={renewing} navigate={navigate} />
      )
    );
    await expect
      .poll(() => first.container.querySelector(`a[href="${url}"]`))
      .not.toBeNull();
    expect(navigate).toHaveBeenCalledWith(url);

    await first.unmount();
    window.history.replaceState(
      null,
      '',
      '/security?renewed=BBBBBBBBBBBBBBBBBBBBBB'
    );
    const read = vi.fn<ActionPost>(async () => ({
      kind: 'done',
      name: 'password.change',
      data: undefined,
    }));
    const second = await render(
      inEnglish(<ResumedAction csrf={CSRF} post={read} navigate={navigate} />)
    );
    await expect
      .poll(() => second.container.textContent)
      .toContain(en.t('account.action.done.password-change'));
    expect(navigate).toHaveBeenCalledTimes(1);
  });

  it('never says a renewed change was not made when its result is gone (#685)', async () => {
    window.history.replaceState(
      null,
      '',
      '/security?tab=password&renewed=BBBBBBBBBBBBBBBBBBBBBB'
    );
    const post = vi.fn<ActionPost>(async () => ({ kind: 'closed' }));
    const screen = await render(
      inEnglish(<ResumedAction csrf={CSRF} post={post} navigate={vi.fn()} />)
    );
    await expect
      .poll(() => screen.container.textContent)
      .toContain(en.t('account.action.closed-after-renewal'));
    expect(post).toHaveBeenCalledWith({
      csrf: CSRF,
      returnTo: '/security?tab=password',
      action: 'resume',
      id: 'BBBBBBBBBBBBBBBBBBBBBB',
    });
    expect(window.location.search).toBe('?tab=password');
    expect(screen.container.textContent).not.toContain(
      en.t('account.action.closed')
    );
  });

  const ID = 'AAAAAAAAAAAAAAAAAAAAAA';

  it('asks before it makes a change that waited for the sign-in, naming it, and makes it on the press', async () => {
    window.history.replaceState(null, '', `/addresses?resume=${ID}`);
    const post = vi.fn<ActionPost>(async (body) =>
      body['confirmed'] === true
        ? { kind: 'done', name: 'addressChange.start', data: null }
        : {
            kind: 'confirm',
            id: ID,
            name: 'addressChange.start',
            detail: 'new@example.com',
          }
    );
    await render(inEnglish(<ResumedAction csrf={CSRF} post={post} />));

    const question = page.getByRole('region', {
      name: en.t('account.action.confirm.heading'),
    });
    await expect.element(question).toHaveFocus();
    for (const text of [
      en.t('account.action.confirm.what.address-start'),
      'new@example.com',
      en.t('account.action.confirm.who'),
    ]) {
      await expect.element(question.getByText(text)).toBeVisible();
    }
    expect(post).toHaveBeenCalledTimes(1);

    await userEvent.click(
      page.getByRole('button', { name: en.t('account.action.confirm.yes') })
    );

    await expect
      .element(page.getByText(en.t('account.action.done')))
      .toBeVisible();
    expect(post).toHaveBeenLastCalledWith({
      csrf: CSRF,
      returnTo: '/addresses',
      action: 'resume',
      id: ID,
      confirmed: true,
    });
  });

  it('drops the change when the person says no', async () => {
    window.history.replaceState(null, '', `/delete?resume=${ID}`);
    const post = vi.fn<ActionPost>(async (body) =>
      body['action'] === 'cancel'
        ? { kind: 'cancelled' }
        : { kind: 'confirm', id: ID, name: 'account.delete' }
    );
    await render(inEnglish(<ResumedAction csrf={CSRF} post={post} />));

    await userEvent.click(
      page.getByRole('button', { name: en.t('account.action.confirm.no') })
    );

    await expect
      .element(page.getByText(en.t('account.action.cancelled')))
      .toBeVisible();
    expect(post).toHaveBeenCalledTimes(2);
    expect(post).toHaveBeenLastCalledWith({
      csrf: CSRF,
      returnTo: '/delete',
      action: 'cancel',
      id: ID,
    });
  });

  const ITS_PAGE = `/security/recovery-codes?resume=${ID}`;
  const toItsPage = page.getByRole('link', {
    name: en.t('account.action.renewing-link'),
  });

  it('goes to the page that shows the answer of a change, and asks nothing on another (#1838)', async () => {
    window.history.replaceState(null, '', `/?resume=${ID}`);
    const post = vi.fn<ActionPost>(async () => ({
      kind: 'openPage',
      url: ITS_PAGE,
    }));
    const navigate = vi.fn();
    const { container } = await render(
      inEnglish(<ResumedAction csrf={CSRF} post={post} navigate={navigate} />)
    );
    await expect.poll(() => navigate.mock.calls).toEqual([[ITS_PAGE]]);
    await expect.element(toItsPage).toHaveAttribute('href', ITS_PAGE);
    expect(container.textContent).toContain(en.t('account.action.open-page'));
    expect(container.querySelector('[data-confirm-action]')).toBeNull();
    expect(post).toHaveBeenCalledTimes(1);
  });

  it('asks nothing on the page of a change that could not load, and links to it again (#1838)', async () => {
    window.history.replaceState(null, '', ITS_PAGE);
    const post = vi.fn<ActionPost>(async () => ({
      kind: 'confirm',
      id: ID,
      name: 'recoveryCodes.regenerate',
      page: ITS_PAGE,
    }));
    const navigate = vi.fn();
    const { container } = await render(
      inEnglish(
        <ResumedAction csrf={CSRF} post={post} navigate={navigate}>
          <p>The page could not load.</p>
        </ResumedAction>
      )
    );
    await expect.element(toItsPage).toHaveAttribute('href', ITS_PAGE);
    expect(container.querySelector('[data-confirm-action]')).toBeNull();
    // The person goes on themselves: a page that keeps failing is not opened again and again.
    expect(navigate).not.toHaveBeenCalled();
    expect(post).toHaveBeenCalledTimes(1);
  });

  it('does nothing on a page that came back with no action to resume', async () => {
    window.history.replaceState(null, '', '/security');
    const post = vi.fn<ActionPost>();
    const screen = await render(
      inEnglish(<ResumedAction csrf={CSRF} post={post} />)
    );
    expect(post).not.toHaveBeenCalled();
    expect(screen.container.innerHTML).toBe('');
  });

  it('says the console could not be reached when the post fails, never that the change was not made', async () => {
    window.history.replaceState(null, '', '/?resume=AAAAAAAAAAAAAAAAAAAAAA');
    const post = vi.fn<ActionPost>(async () => {
      throw new TypeError('network');
    });
    const screen = await render(
      inEnglish(<ResumedAction csrf={CSRF} post={post} />)
    );
    await expect
      .poll(() => screen.container.textContent)
      .toContain(
        en.t('account.action.undecided', {
          errorCode: 'account_console_unreachable',
        })
      );
  });

  /** A page under the shell that words the refusals of `name` on its own form. */
  function Claiming({ name }: { readonly name: string }) {
    const refused = useResumedRefusal(name);
    return <p data-claimed="">{refused?.code ?? 'none'}</p>;
  }

  it('hands a refusal to the page that words its action, and says nothing of it itself (#685)', async () => {
    window.history.replaceState(
      null,
      '',
      '/security?resume=AAAAAAAAAAAAAAAAAAAAAA'
    );
    const refused: ActionResult = {
      kind: 'refused',
      status: 422,
      code: 'weak_password',
      reasons: ['breached'],
      name: 'password.change',
    };
    const screen = await render(
      inEnglish(
        <ResumedAction
          csrf={CSRF}
          post={vi.fn<ActionPost>(async () => refused)}
        >
          <Claiming name="password.change" />
        </ResumedAction>
      )
    );
    const { container } = screen;
    await expect
      .poll(() => container.querySelector('[data-claimed]')?.textContent)
      .toBe('weak_password');
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('says a refusal itself when no page words its action', async () => {
    window.history.replaceState(
      null,
      '',
      '/security?resume=AAAAAAAAAAAAAAAAAAAAAA'
    );
    const refused: ActionResult = {
      kind: 'refused',
      status: 404,
      code: 'not_found',
      name: 'test.change',
    };
    const screen = await render(
      inEnglish(
        <ResumedAction
          csrf={CSRF}
          post={vi.fn<ActionPost>(async () => refused)}
        >
          <Claiming name="password.change" />
        </ResumedAction>
      )
    );
    const { container } = screen;
    await expect
      .poll(() => container.querySelector('[data-resumed-action]')?.textContent)
      .toBe(en.t('account.action.refused', { errorCode: 'not_found' }));
    expect(container.querySelector('[data-claimed]')?.textContent).toBe('none');
  });
});

describe('what a finished action says', () => {
  it('never says a change that may have reached the account was not made (#685)', async () => {
    const undecided: ActionResult[] = [
      { kind: 'refused', status: 502, code: 'account_api_unavailable' },
      UNREACHABLE,
      {
        kind: 'refused',
        status: 504,
        code: 'unknown',
        name: 'password.change',
      },
    ];
    const screen = await render(inEnglish(null));
    for (const result of undecided) {
      await screen.rerender(inEnglish(<ActionOutcome result={result} />));
      await expect
        .poll(() => screen.container.textContent, {
          message: JSON.stringify(result),
        })
        .toBe(
          en.t('account.action.undecided', {
            errorCode: result.kind === 'refused' ? result.code : '',
          })
        );
    }
    // The account API's own refusal, with its code, is a change not made.
    await screen.rerender(
      inEnglish(
        <ActionOutcome
          result={{ kind: 'refused', status: 503, code: 'service_unavailable' }}
        />
      )
    );
    await expect
      .poll(() => screen.container.textContent)
      .toBe(
        en.t('account.action.refused', { errorCode: 'service_unavailable' })
      );
  });
});

describe('a section’s action', () => {
  function Probe(props: {
    readonly post: ActionPost;
    readonly navigate: (url: string) => void;
    readonly seen: ActionState[];
    readonly results: ActionResult[];
  }) {
    const { state, run } = useAccountAction(CSRF, {
      post: props.post,
      navigate: props.navigate,
    });
    props.seen.push(state);
    return (
      <button
        type="button"
        onClick={() =>
          void run('test.change', { note: 'n' }).then((r) =>
            props.results.push(r)
          )
        }
      >
        run
      </button>
    );
  }

  const press = () =>
    userEvent.click(page.getByRole('button', { name: 'run' }));

  it('follows a fresh-authentication challenge to the sign-in it names, coming back to this page', async () => {
    window.history.replaceState(null, '', '/security?tab=password');
    const url =
      '/auth/login?maxAge=300&returnTo=%2Fsecurity%3Ftab%3Dpassword%26resume%3Dx';
    const post = vi.fn<ActionPost>(async () => ({ kind: 'signInAgain', url }));
    const navigate = vi.fn();
    const seen: ActionState[] = [];
    await render(
      inEnglish(
        <Probe post={post} navigate={navigate} seen={seen} results={[]} />
      )
    );
    await press();
    await expect.poll(() => navigate.mock.calls).toEqual([[url]]);
    expect(post).toHaveBeenCalledWith({
      csrf: CSRF,
      returnTo: '/security?tab=password',
      action: 'run',
      name: 'test.change',
      input: { note: 'n' },
    });
  });

  it('follows a renewal of the sign-in at once, as a challenge', async () => {
    const url = '/auth/login?returnTo=%2F%3Fresume%3Dx';
    const post = vi.fn<ActionPost>(async () => ({ kind: 'renewSignIn', url }));
    const navigate = vi.fn();
    await render(
      inEnglish(
        <Probe post={post} navigate={navigate} seen={[]} results={[]} />
      )
    );
    await press();
    await expect.poll(() => navigate.mock.calls).toEqual([[url]]);
  });

  it('finishes, refused, when the post fails, instead of running for ever', async () => {
    const post = vi.fn<ActionPost>(async () => {
      throw new TypeError('network');
    });
    const seen: ActionState[] = [];
    const results: ActionResult[] = [];
    await render(
      inEnglish(
        <Probe post={post} navigate={vi.fn()} seen={seen} results={results} />
      )
    );
    await press();
    await expect.poll(() => results).toEqual([UNREACHABLE]);
    expect(seen.at(-1)).toEqual({ kind: 'finished', result: UNREACHABLE });
  });
});

describe('a change that needs the person’s passkey (#1665)', () => {
  const ID = 'AAAAAAAAAAAAAAAAAAAAAA';
  const APPROVAL_PAGE = 'https://id.example/approve/1';
  const EVERY_MS = 20;
  const approve = (lastsMs = 60_000): ActionResult => ({
    kind: 'approve',
    id: ID,
    name: 'test.change',
    url: APPROVAL_PAGE,
    expiresAt: new Date(Date.now() + lastsMs).toISOString(),
  });
  const done: ActionResult = { kind: 'done', name: 'test.change', data: null };
  const resumes = (post: ReturnType<typeof vi.fn<ActionPost>>) =>
    post.mock.calls.filter(([body]) => body['action'] === 'resume').length;
  /** Long enough for several questions, were there any. */
  const aWhile = () => new Promise((resolve) => setTimeout(resolve, 200));

  /** Answers the run with `approve`, a cancel as said, and each resume with `next()`. */
  const answering = (
    next: () => ActionResult,
    { asked = approve(), cancel = { kind: 'cancelled' } as ActionResult } = {}
  ) =>
    vi.fn<ActionPost>(async (body) =>
      body['action'] === 'run'
        ? asked
        : body['action'] === 'cancel'
          ? cancel
          : next()
    );

  /** A section as the sections are: it runs the action, shows its approval, and says how it went. */
  function Section({
    post,
    results,
  }: {
    readonly post: ActionPost;
    readonly results: ActionResult[];
  }) {
    const { state, run } = useAccountAction(CSRF, {
      post,
      navigate: vi.fn(),
      askEveryMs: EVERY_MS,
    });
    return (
      <>
        <button
          type="button"
          disabled={state.kind === 'running'}
          onClick={() => void run('test.change').then((r) => results.push(r))}
        >
          run
        </button>
        <ActionApproval state={state} />
        {state.kind === 'finished' ? (
          <ActionOutcome result={state.result} />
        ) : null}
      </>
    );
  }

  const panel = page.getByRole('region', {
    name: en.t('account.action.approve.heading'),
  });
  const cancelButton = page.getByRole('button', {
    name: en.t('account.action.approve.cancel'),
  });

  async function started(post: ActionPost) {
    const results: ActionResult[] = [];
    const screen = await render(
      inEnglish(<Section post={post} results={results} />)
    );
    await userEvent.click(page.getByRole('button', { name: 'run' }));
    await expect.element(panel).toBeVisible();
    return { ...screen, results };
  }

  it('says what waits, leads to the approval page in a tab of its own, and goes on once it is approved', async () => {
    const opened = vi.spyOn(window, 'open');
    let approved = false;
    const post = answering(() => (approved ? done : approve()));
    const { results } = await started(post);

    await expect.element(panel).toHaveFocus();
    await expect
      .element(panel)
      .toHaveAccessibleDescription(
        `${en.t('account.action.confirm.what.other')} ${en.t('account.action.approve.body')}`
      );
    const link = panel.getByRole('link', {
      name: en.t('account.action.approve.open'),
    });
    await expect.element(link).toHaveAttribute('href', APPROVAL_PAGE);
    await expect.element(link).toHaveAttribute('target', '_blank');
    await expect.element(link).toHaveAttribute('rel', 'noopener noreferrer');
    await expect
      .element(panel.getByText(en.t('account.action.approve.other-device')))
      .toBeVisible();
    await expect
      .element(panel.getByRole('status'))
      .toHaveTextContent(en.t('account.action.approve.waiting'));
    await expect
      .element(page.getByRole('button', { name: 'run' }))
      .toBeDisabled();

    await expect.poll(() => resumes(post)).toBeGreaterThan(2);
    expect(results).toEqual([]);
    expect(post).toHaveBeenLastCalledWith({
      csrf: CSRF,
      returnTo: '/',
      action: 'resume',
      id: ID,
    });

    approved = true;
    await expect.poll(() => results).toEqual([done]);
    await expect.element(panel).not.toBeInTheDocument();
    await expect
      .element(page.getByText(en.t('account.action.done')))
      .toBeVisible();
    const asked = resumes(post);
    await aWhile();
    expect(resumes(post)).toBe(asked);
    expect(opened).not.toHaveBeenCalled();
  });

  it('calls the change off at the person’s word, and asks no more', async () => {
    const post = answering(() => approve());
    const { results } = await started(post);
    await userEvent.click(cancelButton);
    await expect.poll(() => results).toEqual([{ kind: 'cancelled' }]);
    await expect
      .element(page.getByText(en.t('account.action.cancelled')))
      .toBeVisible();
    expect(post).toHaveBeenLastCalledWith({
      csrf: CSRF,
      returnTo: '/',
      action: 'cancel',
      id: ID,
    });
    const asked = post.mock.calls.length;
    await aWhile();
    expect(post).toHaveBeenCalledTimes(asked);
  });

  it('says the change was made when the cancel came too late', async () => {
    let answer: (result: ActionResult) => void = () => undefined;
    const post = vi.fn<ActionPost>((body) =>
      body['action'] === 'run'
        ? Promise.resolve(approve())
        : new Promise((resolve) => {
            answer = resolve;
          })
    );
    const { results } = await started(post);
    await expect.poll(() => resumes(post)).toBe(1);
    await userEvent.click(cancelButton);
    answer(done);
    await expect.poll(() => results).toEqual([done]);
    expect(post).toHaveBeenCalledTimes(2);
  });

  it('stops asking once its page is gone', async () => {
    const post = answering(() => approve());
    const { unmount, results } = await started(post);
    await expect.poll(() => resumes(post)).toBeGreaterThan(0);
    await unmount();
    const asked = resumes(post);
    await aWhile();
    expect(resumes(post)).toBeLessThanOrEqual(asked + 1);
    expect(results).toEqual([]);
  });

  it('waits through posts that get no answer, and asks one last time past the approval’s end', async () => {
    // Long enough for several posts, however slow the machine.
    const post = answering(() => UNREACHABLE, { asked: approve(3_000) });
    const { results } = await started(post);
    await expect.poll(() => resumes(post)).toBeGreaterThan(2);
    await expect
      .poll(() => results, { timeout: 10_000 })
      .toEqual([UNREACHABLE]);
    const asked = resumes(post);
    await aWhile();
    expect(resumes(post)).toBe(asked);
  });

  it('never says a change was not made when the answer that made it was lost', async () => {
    // Two answers end the wait, so none of them comes before the panel was seen.
    const answers: ActionResult[] = [UNREACHABLE, { kind: 'closed' }];
    let seen = false;
    const { results } = await started(
      answering(() => (seen ? answers.shift() : undefined) ?? approve())
    );
    seen = true;
    await expect.poll(() => results).toEqual([UNREACHABLE]);
  });

  it('waits in the shell after a sign-in, and gives the answer to the page that claims it', async () => {
    function Claiming() {
      const result = useResumedResult('test.change');
      return <p data-claimed="">{result?.kind ?? 'none'}</p>;
    }
    window.history.replaceState(null, '', `/security?resume=${ID}`);
    let approved = false;
    const post = vi.fn<ActionPost>(async () => (approved ? done : approve()));
    const { container } = await render(
      inEnglish(
        <ResumedAction csrf={CSRF} post={post} askEveryMs={EVERY_MS}>
          <Claiming />
        </ResumedAction>
      )
    );
    await expect.element(panel).toHaveFocus();
    await expect.poll(() => resumes(post)).toBeGreaterThan(2);
    approved = true;
    await expect
      .poll(() => container.querySelector('[data-claimed]')?.textContent)
      .toBe('done');
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('says in words why a change was not approved', async () => {
    const screen = await render(inEnglish(null));
    for (const [code, text] of [
      ['approval_declined', en.t('account.action.approve.declined')],
      ['approval_expired', en.t('account.action.approve.expired')],
      ['approval_used', en.t('account.action.approve.used')],
      ['approval_required', en.t('account.action.approve.required')],
      [
        'passkey_required',
        `${en.t('account.action.approve.passkey-required')} ${en.t('account.action.approve.passkey-required-link')}`,
      ],
      ['account_not_verified', en.t('account.action.approve.not-verified')],
    ] as const) {
      await screen.rerender(
        inEnglish(
          <ActionOutcome result={{ kind: 'refused', status: 403, code }} />
        )
      );
      await expect.element(page.getByRole('alert')).toHaveTextContent(text);
      const link = screen.container.querySelector('a')?.getAttribute('href');
      expect(link ?? null).toBe(
        code === 'passkey_required' ? '/security/passkeys' : null
      );
    }
  });
});

describe('the post to the action route', () => {
  const answer = (body: BodyInit | null, init: ResponseInit) =>
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(body, init))
    );

  it('reads the route’s JSON', async () => {
    answer(JSON.stringify({ kind: 'closed' }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
    expect(await postAction({ action: 'resume', id: 'x' })).toEqual({
      kind: 'closed',
    });
  });

  it('reads a 401 as signed out, and an answer that is not the route’s as the console unreachable', async () => {
    answer(null, { status: 401 });
    expect(await postAction({})).toEqual({ kind: 'signedOut' });
    answer('<html>error</html>', {
      status: 500,
      headers: { 'content-type': 'text/html' },
    });
    expect(await postAction({})).toEqual({ ...UNREACHABLE, status: 500 });
    answer('Payload too large', {
      status: 413,
      headers: { 'content-type': 'text/plain' },
    });
    expect(await postAction({})).toEqual({ ...UNREACHABLE, status: 413 });
    answer('{', {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
    expect(await postAction({})).toEqual(UNREACHABLE);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('network');
      })
    );
    expect(await postAction({})).toEqual(UNREACHABLE);
  });
});
