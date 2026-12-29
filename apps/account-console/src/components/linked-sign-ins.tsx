import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  Link,
  Text,
} from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import { type ReactNode, useEffect, useId, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  useAccountAction,
  useResumedResult,
} from './account-action';
import { afterFocusReturns } from './after-focus-returns';
import {
  linkableOf,
  LINKED_ACCOUNT_ADD_ACTION,
  LINKED_ACCOUNT_REMOVE_ACTION,
  LINKED_SHOWN,
  type LinkedAccount,
  type LinkedSignIns,
  linkedSince,
  type LinkedWallet,
  linkStartOf,
  onlyWayInOf,
  WALLET_ADD_ACTION,
  WALLET_REMOVE_ACTION,
  withoutLinks,
} from './linked-sign-ins-data';
import { METHOD_PATHS, MethodPage, useHydrated } from './sign-in-methods';

/**
 * THE LINKED SIGN-INS PAGE (#1507; ADR-020 §1, §3 and its Appendix):
 * `/security/linked-sign-ins`, the accounts at other providers and the
 * wallets that sign in to the person's account, and the ways to link and
 * remove one.
 *
 * - Each account shows its provider, what the person knows it by there and
 *   when it was linked; each wallet, the kind of credential it presented, who
 *   issued it and when it was linked. A provider has no picture yet: the page
 *   draws the first letter of its name.
 * - "Link", one for each provider the realm offers that the account holds no
 *   account of, and "Add a wallet" need JavaScript: each notes the links the
 *   account has on the console's server and sends the person to the realm,
 *   which signs them in again and links there. Back here, the page says what
 *   was linked, or that nothing was: a person who cancelled comes back too.
 * - "Remove" opens an alert dialog that asks first. It keeps the focus inside
 *   while it is open and gives it back to its button when it closes; once the
 *   link is removed its button is gone, and the focus moves to what the page
 *   says. The account API asks for a recent sign-in with the account's
 *   strongest factor, and refuses the account's last way to sign in, which
 *   the dialog says with what to add first. An account with no password, no
 *   passkey and no authenticator app cannot give such a sign-in: it has no
 *   Remove, and the page says to add a passkey first.
 * - While the realm offers no wallet sign-in, nothing here speaks of wallets.
 *
 * Every change runs on the console's server (`server/linked-sign-ins.ts`).
 */

/** What the page says of the account's own state is part of it, not news: a note, not an alert. */
const NOTE = 'note';

/** One linked sign-in: an account at a provider, or a wallet. */
type LinkedItem =
  | { readonly kind: 'account'; readonly account: LinkedAccount }
  | { readonly kind: 'wallet'; readonly wallet: LinkedWallet };

const idOf = (item: LinkedItem): string =>
  item.kind === 'account' ? item.account.id : item.wallet.id;

/** What the page says after a change. */
export type LinkOutcome =
  | { readonly kind: 'linked'; readonly provider: string }
  | { readonly kind: 'wallet-linked' }
  | { readonly kind: 'wallet-replaced' }
  | { readonly kind: 'none-linked'; readonly provider: string }
  | { readonly kind: 'no-wallet-linked' }
  | { readonly kind: 'removed'; readonly provider: string }
  | { readonly kind: 'wallet-removed' }
  | { readonly kind: 'result'; readonly result: ActionResult };

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** What the page calls an account's provider: its name, or its type once the realm has it off. */
const providerNameOf = (account: LinkedAccount): string =>
  account.providerName ?? account.provider;

/**
 * When a link was made: a date, in the reader's own zone once the page runs
 * in their browser, in UTC in the server's render (which knows no reader's
 * zone), so the two renders agree when it hydrates.
 */
function LinkedOn({ at }: { readonly at: string }) {
  const { formatDate } = useTranslator();
  const hydrated = useHydrated();
  return (
    <time dateTime={at}>
      {formatDate(new Date(at), {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        ...(hydrated ? {} : { timeZone: 'UTC' }),
      })}
    </time>
  );
}

/** The square a linked sign-in is known by. Decoration: its name is beside it. */
function Mark({ children }: { readonly children: ReactNode }) {
  return (
    <span
      aria-hidden="true"
      data-provider-mark=""
      className="border-border bg-muted text-muted-foreground rounded-control inline-flex size-8 shrink-0 items-center justify-center border text-sm font-semibold"
    >
      {children}
    </span>
  );
}

/** A provider's mark: the first letter of its name. */
function ProviderMark({ name }: { readonly name: string }) {
  return <Mark>{(Array.from(name)[0] ?? '').toUpperCase()}</Mark>;
}

/** A wallet's mark. */
function WalletMark() {
  return (
    <Mark>
      <svg
        viewBox="0 0 16 16"
        fill="none"
        stroke="currentColor"
        className="size-4"
      >
        <path d="M2 4.5h11.5v9H2zM2 4.5l9-2v2M10.5 9h3" strokeWidth="1.25" />
      </svg>
    </Mark>
  );
}

/** A refusal of one of the page's actions, in the page's words where it has them. */
function RefusalMessage({
  result,
  passkeysOffered,
}: {
  readonly result: ActionResult;
  /** Whether the realm offers passkeys: what the page says to add first. */
  readonly passkeysOffered: boolean;
}) {
  const { t } = useTranslator();
  if (result.kind === 'refused') {
    switch (result.code) {
      case 'last_credential':
        return passkeysOffered ? (
          <Alert variant="error">
            {t('account.linked-sign-ins.last-credential')}{' '}
            <Link href={METHOD_PATHS.passkeys}>
              {t('account.security.passkeys.add')}
            </Link>
          </Alert>
        ) : (
          <Alert variant="error">
            {t('account.linked-sign-ins.last-credential.no-passkeys')}
          </Alert>
        );
      case 'not_found':
        return (
          <Alert variant="info">
            {t('account.linked-sign-ins.already-removed')}
          </Alert>
        );
      case 'provider_unavailable':
        return (
          <Alert variant="error">
            {t('account.linked-sign-ins.provider-unavailable')}
          </Alert>
        );
      case 'provider_linked':
        return (
          <Alert variant="info">
            {t('account.linked-sign-ins.provider-linked')}
          </Alert>
        );
      case 'wallets_unavailable':
        return (
          <Alert variant="error">
            {t('account.linked-sign-ins.wallet.unavailable')}
          </Alert>
        );
      case 'password_required':
        return (
          <Alert variant="error">
            {t('account.linked-sign-ins.wallet.needs-password')}
          </Alert>
        );
      default:
        break;
    }
  }
  return <ActionOutcome result={result} />;
}

/** What the page says after a change. */
function OutcomeMessage({
  outcome,
  passkeysOffered,
}: {
  readonly outcome: LinkOutcome;
  readonly passkeysOffered: boolean;
}) {
  const { t } = useTranslator();
  switch (outcome.kind) {
    case 'linked':
      return (
        <Alert variant="success">
          {t('account.linked-sign-ins.linked', { provider: outcome.provider })}
        </Alert>
      );
    case 'wallet-linked':
      return (
        <Alert variant="success">
          {t('account.linked-sign-ins.wallet.linked')}
        </Alert>
      );
    case 'wallet-replaced':
      return (
        <Alert variant="success">
          {t('account.linked-sign-ins.wallet.replaced')}
        </Alert>
      );
    case 'none-linked':
      return (
        <Alert variant="info">
          {t('account.linked-sign-ins.none-linked', {
            provider: outcome.provider,
          })}
        </Alert>
      );
    case 'no-wallet-linked':
      return (
        <Alert variant="info">
          {t('account.linked-sign-ins.wallet.none-linked')}
        </Alert>
      );
    case 'removed':
      return (
        <Alert variant="success">
          {t('account.linked-sign-ins.removed', { provider: outcome.provider })}
        </Alert>
      );
    case 'wallet-removed':
      return (
        <Alert variant="success">
          {t('account.linked-sign-ins.wallet.removed')}
        </Alert>
      );
    case 'result':
      return (
        <RefusalMessage
          result={outcome.result}
          passkeysOffered={passkeysOffered}
        />
      );
  }
}

/** What the page says of a removed link. */
const removedOutcome = (item: LinkedItem): LinkOutcome =>
  item.kind === 'account'
    ? { kind: 'removed', provider: providerNameOf(item.account) }
    : { kind: 'wallet-removed' };

/** Every link the page lists. */
const itemsOf = (links: LinkedSignIns): readonly LinkedItem[] => [
  ...links.accounts.map((account) => ({ kind: 'account', account }) as const),
  ...(links.wallets?.items ?? []).map(
    (wallet) => ({ kind: 'wallet', wallet }) as const
  ),
];

/**
 * What a change the shell's resume finished says on this page: a link the
 * realm made or did not, by what its action had noted before, or a removal
 * that waited for a new sign-in, whose link is still in the list the page
 * read before the answer.
 */
function resumedOutcome(
  links: LinkedSignIns,
  added: readonly (ActionResult | undefined)[],
  removed: readonly (ActionResult | undefined)[]
): { readonly outcome?: LinkOutcome; readonly removedId?: string } {
  for (const result of [...added, ...removed]) {
    if (result?.kind === 'refused')
      return { outcome: { kind: 'result', result } };
  }
  const start = added.find((result) => result?.kind === 'done');
  if (start?.kind === 'done') {
    const noted = linkStartOf(start.data);
    if (noted === undefined) return {};
    const linked = linkedSince(noted, links);
    if (noted.kind === 'wallet') {
      if (linked === 'replaced')
        return { outcome: { kind: 'wallet-replaced' } };
      return {
        outcome: {
          kind: linked === 'new' ? 'wallet-linked' : 'no-wallet-linked',
        },
      };
    }
    return {
      outcome: {
        kind: linked === undefined ? 'none-linked' : 'linked',
        provider: noted.name,
      },
    };
  }
  const removal = removed.find((result) => result?.kind === 'done');
  if (removal?.kind === 'done' && isRecord(removal.data)) {
    const id = removal.data['removed'];
    const item = itemsOf(links).find((candidate) => idOf(candidate) === id);
    return item === undefined
      ? {}
      : { outcome: removedOutcome(item), removedId: idOf(item) };
  }
  return {};
}

/** What the page calls a link in its dialog and to a screen reader. */
function nameOf(t: Translator['t'], item: LinkedItem): string {
  return item.kind === 'account'
    ? providerNameOf(item.account)
    : t('account.linked-sign-ins.wallet.name');
}

/** One linked sign-in: its mark, its name, its facts, and its Remove. */
function LinkedEntry({
  item,
  removable,
  onlyWayIn,
  passkeysOffered,
  onRemove,
}: {
  readonly item: LinkedItem;
  readonly removable: boolean;
  readonly onlyWayIn: boolean;
  readonly passkeysOffered: boolean;
  readonly onRemove: (item: LinkedItem) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const factsId = useId();
  const facts =
    item.kind === 'account'
      ? [
          ...(item.account.label === undefined
            ? []
            : [
                {
                  key: 'label',
                  label: t('account.linked-sign-ins.account'),
                  value: <bdi>{item.account.label}</bdi>,
                },
              ]),
          {
            key: 'linked',
            label: t('account.linked-sign-ins.linked-on'),
            value: <LinkedOn at={item.account.linkedAt} />,
          },
        ]
      : [
          ...(item.wallet.credentialType === undefined
            ? []
            : [
                {
                  key: 'type',
                  label: t('account.linked-sign-ins.wallet.credential'),
                  value: item.wallet.credentialType,
                  mono: true,
                },
              ]),
          ...(item.wallet.issuer === undefined
            ? []
            : [
                {
                  key: 'issuer',
                  label: t('account.linked-sign-ins.wallet.issuer'),
                  value: item.wallet.issuer,
                },
              ]),
          {
            key: 'linked',
            label: t('account.linked-sign-ins.linked-on'),
            value: <LinkedOn at={item.wallet.linkedAt} />,
          },
        ];
  return (
    <li
      aria-labelledby={headingId}
      data-linked-sign-in={idOf(item)}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
    >
      <div className="flex items-center gap-3">
        {item.kind === 'account' ? (
          <ProviderMark name={providerNameOf(item.account)} />
        ) : (
          <WalletMark />
        )}
        <Heading level={3} id={headingId} className="min-w-0 wrap-anywhere">
          {nameOf(t, item)}
        </Heading>
      </div>
      {item.kind === 'account' && item.account.providerName === undefined ? (
        <Text size="sm" tone="muted" data-provider-off="">
          {t('account.linked-sign-ins.provider-off')}
        </Text>
      ) : null}
      <div id={factsId}>
        <KeyValueList items={facts} />
      </div>
      {onlyWayIn ? (
        <Text size="sm" tone="muted" data-only-way-in="">
          {passkeysOffered
            ? t('account.linked-sign-ins.only-way')
            : t('account.linked-sign-ins.only-way.no-passkeys')}
        </Text>
      ) : null}
      {removable ? (
        <div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-describedby={`${headingId} ${factsId}`}
            onClick={() => onRemove(item)}
          >
            {t('account.linked-sign-ins.remove')}
          </Button>
        </div>
      ) : null}
    </li>
  );
}

/**
 * The alert dialog that removes `item` once the person confirms: the
 * `linkedAccounts.remove` or `wallets.remove` action. A removal the account
 * API asks a new sign-in for leaves the page, and the shell's resume finishes
 * it. A refusal is said in the dialog, which then closes with nothing changed.
 */
function RemoveDialog({
  item,
  csrf,
  passkeysOffered,
  onClose,
  onRemoved,
}: {
  readonly item: LinkedItem;
  readonly csrf: string;
  readonly passkeysOffered: boolean;
  readonly onClose: () => void;
  /** The link is gone from the account: removed now (`true`), or before (`false`). */
  readonly onRemoved: (now: boolean) => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  const leaving = result?.kind === 'signInAgain';
  const pending = state.kind === 'running' || leaving;
  // Which of two at the same provider, or of two wallets, is asked about.
  const which =
    item.kind === 'account' ? item.account.label : item.wallet.issuer;

  const confirm = () => {
    const action =
      item.kind === 'account'
        ? LINKED_ACCOUNT_REMOVE_ACTION
        : WALLET_REMOVE_ACTION;
    void run(action, { id: idOf(item) }).then((answer) => {
      if (answer.kind === 'done') onRemoved(true);
      else if (answer.kind === 'refused' && answer.code === 'not_found')
        onRemoved(false);
    });
  };

  return (
    <Dialog
      variant="alertdialog"
      title={t('account.linked-sign-ins.remove.title', {
        name: nameOf(t, item),
      })}
      dismissible={!pending}
      onClose={onClose}
      footer={
        <>
          <Button
            type="button"
            variant="outline"
            onClick={onClose}
            disabled={pending}
          >
            {t('account.linked-sign-ins.remove.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={confirm}
            loading={pending}
          >
            {t('account.linked-sign-ins.remove.confirm')}
          </Button>
        </>
      }
    >
      {which === undefined ? null : (
        <p className="font-semibold wrap-anywhere">
          <bdi>{which}</bdi>
        </p>
      )}
      <p>
        {item.kind === 'account'
          ? t('account.linked-sign-ins.remove.body', {
              provider: providerNameOf(item.account),
            })
          : t('account.linked-sign-ins.wallet.remove.body')}
      </p>
      {result === undefined || result.kind === 'done' ? null : (
        <RefusalMessage result={result} passkeysOffered={passkeysOffered} />
      )}
    </Dialog>
  );
}

/**
 * A button that sends the person to the realm to link something: disabled
 * until the page runs, and busy once it is on its way.
 */
function LinkButton({
  csrf,
  passkeysOffered,
  action,
  input,
  mark,
  children,
}: {
  readonly csrf: string;
  readonly passkeysOffered: boolean;
  readonly action: string;
  readonly input?: unknown;
  /** The mark of what it links, before the button. */
  readonly mark: ReactNode;
  readonly children: ReactNode;
}) {
  const hydrated = useHydrated();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  return (
    <>
      <div className="flex items-center gap-3">
        {mark}
        <Button
          type="button"
          variant="outline"
          className="min-w-0 shrink wrap-anywhere"
          disabled={!hydrated}
          loading={state.kind === 'running' || result?.kind === 'link'}
          onClick={() => void run(action, input)}
        >
          {children}
        </Button>
      </div>
      {result === undefined ? null : (
        <RefusalMessage result={result} passkeysOffered={passkeysOffered} />
      )}
    </>
  );
}

/** Why the buttons do nothing in a browser that runs no JavaScript. */
function NeedsScript() {
  const { t } = useTranslator();
  return (
    <noscript>
      <p>{t('account.linked-sign-ins.needs-script')}</p>
    </noscript>
  );
}

/** "Link another account": one button for each provider left, while the realm offers any. */
function LinkAccounts({
  links,
  csrf,
}: {
  readonly links: LinkedSignIns;
  readonly csrf: string;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  if (links.offered.length === 0) return null;
  const providers = linkableOf(links);
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-link-account=""
    >
      <Heading level={2} id={headingId}>
        {t('account.linked-sign-ins.add.heading')}
      </Heading>
      {providers.length === 0 ? (
        <Text tone="muted">{t('account.linked-sign-ins.add.none-left')}</Text>
      ) : (
        <>
          <Text tone="muted">{t('account.linked-sign-ins.add.lead')}</Text>
          <NeedsScript />
          <ul className="flex flex-col gap-3">
            {providers.map(({ provider, name }) => (
              <li
                key={provider}
                data-link-provider={provider}
                className="flex flex-col gap-3"
              >
                <LinkButton
                  csrf={csrf}
                  passkeysOffered={links.passkeysOffered}
                  action={LINKED_ACCOUNT_ADD_ACTION}
                  input={{ provider }}
                  mark={<ProviderMark name={name} />}
                >
                  {t('account.linked-sign-ins.add.button', { provider: name })}
                </LinkButton>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

/** "Add a wallet", or what the account needs first, while the realm offers wallet sign-in. */
function AddWallet({
  links,
  csrf,
}: {
  readonly links: LinkedSignIns;
  readonly csrf: string;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  if (links.wallets === undefined) return null;
  const { linkable, items } = links.wallets;
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-add-wallet=""
    >
      <Heading level={2} id={headingId}>
        {t('account.linked-sign-ins.wallet.add.heading')}
      </Heading>
      {linkable ? (
        <>
          <Text tone="muted">
            {t('account.linked-sign-ins.wallet.add.lead')}
          </Text>
          {items.length === 0 ? null : (
            <Text tone="muted" data-wallet-replaces="">
              {t('account.linked-sign-ins.wallet.add.replaces')}
            </Text>
          )}
          <NeedsScript />
          <LinkButton
            csrf={csrf}
            passkeysOffered={links.passkeysOffered}
            action={WALLET_ADD_ACTION}
            mark={<WalletMark />}
          >
            {t('account.linked-sign-ins.wallet.add.button')}
          </LinkButton>
        </>
      ) : (
        <Text tone="muted">
          {t('account.linked-sign-ins.wallet.needs-password')}
        </Text>
      )}
    </section>
  );
}

/** Every linked sign-in with its facts and its Remove, the dialog, and what a change came to. */
function LinkedList({
  links,
  csrf,
  before,
  onRemoved,
}: {
  /** The links the account has now: what was removed on the page is not among them. */
  readonly links: LinkedSignIns;
  readonly csrf: string;
  /** What the page says before anything is removed on it: a resumed change's outcome, or a preview's. */
  readonly before: LinkOutcome | undefined;
  /** The link of this id is gone from the account. */
  readonly onRemoved: (id: string) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const [asked, setAsked] = useState<LinkedItem | undefined>(undefined);
  const [outcome, setOutcome] = useState<LinkOutcome | undefined>(undefined);
  const outcomeRef = useRef<HTMLDivElement>(null);
  const focusOutcome = useRef(false);

  // A removed link's button is gone with it: the focus goes to what the page says.
  useEffect(() => {
    if (outcome !== undefined && focusOutcome.current) {
      focusOutcome.current = false;
      outcomeRef.current?.focus();
    }
  }, [outcome]);

  const shownOutcome = outcome ?? before;
  const shown = itemsOf(links);
  const onlyWayIn = links.removable ? onlyWayInOf(links) : undefined;
  const close = () => setAsked(undefined);
  return (
    <>
      {shownOutcome === undefined ? null : (
        <div
          ref={outcomeRef}
          tabIndex={-1}
          data-link-outcome=""
          className="outline-none"
        >
          <OutcomeMessage
            outcome={shownOutcome}
            passkeysOffered={links.passkeysOffered}
          />
        </div>
      )}
      <section
        aria-labelledby={headingId}
        className="flex flex-col gap-3"
        data-linked-list=""
      >
        <Heading level={2} id={headingId}>
          {t('account.linked-sign-ins.list.heading')}
        </Heading>
        {shown.length === 0 ? (
          <Text>{t('account.linked-sign-ins.none')}</Text>
        ) : (
          <>
            {links.removable ? null : (
              <Alert variant="info" role={NOTE} data-not-removable="">
                {t('account.linked-sign-ins.not-removable')}{' '}
                {links.passkeysOffered ? (
                  <Link href={METHOD_PATHS.passkeys}>
                    {t('account.security.passkeys.add')}
                  </Link>
                ) : null}
              </Alert>
            )}
            <ul className="flex flex-col gap-3">
              {shown.map((item) => (
                <LinkedEntry
                  key={idOf(item)}
                  item={item}
                  removable={links.removable}
                  onlyWayIn={idOf(item) === onlyWayIn}
                  passkeysOffered={links.passkeysOffered}
                  onRemove={setAsked}
                />
              ))}
            </ul>
          </>
        )}
        {links.more ? (
          <Text size="sm" tone="muted">
            {t('account.linked-sign-ins.more', { count: LINKED_SHOWN })}
          </Text>
        ) : null}
      </section>
      {asked === undefined ? null : (
        <RemoveDialog
          item={asked}
          csrf={csrf}
          passkeysOffered={links.passkeysOffered}
          onClose={close}
          onRemoved={(now) => {
            // Closed first, so the focus returns to Remove before the link
            // (and its button) leaves the list; then it moves to what the page says.
            flushSync(close);
            afterFocusReturns(() => {
              focusOutcome.current = true;
              onRemoved(idOf(asked));
              setOutcome(
                now
                  ? removedOutcome(asked)
                  : {
                      kind: 'result',
                      result: {
                        kind: 'refused',
                        status: 404,
                        code: 'not_found',
                      },
                    }
              );
            });
          }}
        />
      )}
    </>
  );
}

/**
 * The linked sign-ins page, `/security/linked-sign-ins`: its heading, its
 * line and the way back (`MethodPage`), what a link allows, the linked
 * sign-ins, and the ways to link another. `preview` shows a change's outcome
 * with nothing sent, for the checks' build alone.
 */
export function LinkedSignInsPage({
  links,
  csrf,
  preview,
}: {
  readonly links: LinkedSignIns;
  readonly csrf: string;
  /** An outcome the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: LinkOutcome;
}) {
  const { t } = useTranslator();
  const resumed = resumedOutcome(
    links,
    [
      useResumedResult(LINKED_ACCOUNT_ADD_ACTION),
      useResumedResult(WALLET_ADD_ACTION),
    ],
    [
      useResumedResult(LINKED_ACCOUNT_REMOVE_ACTION),
      useResumedResult(WALLET_REMOVE_ACTION),
    ]
  );
  // The page is not read again after a removal: what it offers to link, and
  // what is left to sign in with, follow from the links that remain.
  const [removed, setRemoved] = useState<ReadonlySet<string>>(() => new Set());
  const current = withoutLinks(
    links,
    resumed.removedId === undefined
      ? removed
      : new Set([...removed, resumed.removedId])
  );
  return (
    <MethodPage method="linked-sign-ins">
      <div className="flex flex-col gap-6" data-linked-sign-ins="">
        <Text>{t('account.linked-sign-ins.what')}</Text>
        <LinkedList
          links={current}
          csrf={csrf}
          before={resumed.outcome ?? preview}
          onRemoved={(id) => setRemoved((ids) => new Set([...ids, id]))}
        />
        <LinkAccounts links={current} csrf={csrf} />
        <AddWallet links={current} csrf={csrf} />
      </div>
    </MethodPage>
  );
}
