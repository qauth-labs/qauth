import {
  Alert,
  Button,
  Heading,
  Input,
  KeyValueList,
  Label,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import type { ActionResult } from '../server/account-actions';
import {
  ActionOutcome,
  useAccountAction,
  useResumedResult,
} from './account-action';
import {
  type ConsolePasskey,
  type ConsolePasskeys,
  NICKNAME_MAX_LENGTH,
  nicknameOf,
  PASSKEY_ADD_ACTION,
  PASSKEY_ID,
  PASSKEY_REMOVE_ACTION,
  PASSKEY_RENAME_ACTION,
  PASSKEYS_SHOWN,
  passkeySetUpStartOf,
} from './passkeys-data';
import { MethodPage, useHydrated } from './sign-in-methods';

/**
 * THE PASSKEYS PAGE (#686, ACC-04; ADR-020 §1 and §3, ADR-017 Decision 8):
 * `/security/passkeys`, the passkeys that sign in to the person's account,
 * and the ways to add, rename and remove one.
 *
 * - Each passkey shows its name, whether it syncs to the person's other
 *   devices, where it is kept when the realm knows it, when it was added and
 *   when it last signed in.
 * - "Add a passkey" needs JavaScript: it notes the account's passkeys on the
 *   console's server and sends the person to the realm's passkey set-up,
 *   which signs them in again, has their device create the passkey on the
 *   realm's origin, and shows the first recovery codes with the account's
 *   first factor beyond its password. Back here, the page names the new
 *   passkey, or says none was added.
 * - "Rename" opens a dialog with the passkey's name; "Remove" opens an alert
 *   dialog that asks first. Each keeps the focus inside while it is open and
 *   gives it back to its button when it closes; once a passkey is removed,
 *   its button is gone, and the focus moves to what the page says.
 * - Every change asks for a recent sign-in with the account's strongest
 *   factor: the account API asks it of a removal, the console of a rename.
 *   The page then goes to the sign-in, and comes back to finish the change
 *   (`components/account-action.tsx`), whose answer this page says.
 *
 * Every change runs on the console's server (`server/passkeys.ts`).
 */

/** What the page says after a change, about which passkey. */
export type PasskeyOutcome =
  | {
      readonly kind: 'added';
      /** The names of the passkeys the set-up added. */
      readonly nicknames: readonly string[];
      /** Whether it was the account's first factor beyond its password: its recovery codes were shown. */
      readonly firstFactor: boolean;
    }
  | { readonly kind: 'none-added' }
  | { readonly kind: 'renamed'; readonly nickname: string }
  | { readonly kind: 'removed'; readonly nickname: string }
  | { readonly kind: 'result'; readonly result: ActionResult };

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * A passkey's time: a date, with the time when `withTime`, in the reader's own
 * zone once the page runs in their browser, in UTC in the server's render
 * (which knows no reader's zone), so the two renders agree when it hydrates.
 */
function PasskeyTime({
  at,
  withTime,
}: {
  readonly at: string;
  readonly withTime: boolean;
}) {
  const { formatDate } = useTranslator();
  const hydrated = useHydrated();
  return (
    <time dateTime={at}>
      {formatDate(new Date(at), {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        ...(withTime
          ? { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' }
          : {}),
        ...(hydrated ? {} : { timeZone: 'UTC' }),
      })}
    </time>
  );
}

/** A refusal of one of the page's actions, in the page's words where it has them. */
function RefusalMessage({ result }: { readonly result: ActionResult }) {
  const { t } = useTranslator();
  if (result.kind === 'refused') {
    switch (result.code) {
      case 'last_credential':
        return (
          <Alert variant="error">{t('account.passkeys.last-credential')}</Alert>
        );
      case 'second_factor_required':
        return (
          <Alert variant="error">
            {t('account.passkeys.second-factor-required')}
          </Alert>
        );
      case 'not_found':
        return (
          <Alert variant="info">{t('account.passkeys.already-removed')}</Alert>
        );
      case 'precondition_failed':
        return <Alert variant="warning">{t('account.passkeys.changed')}</Alert>;
      case 'passkeys_unavailable':
        return (
          <Alert variant="error">{t('account.passkeys.unavailable')}</Alert>
        );
      default:
        break;
    }
  }
  return <ActionOutcome result={result} />;
}

/** What the page says after a change. */
function OutcomeMessage({ outcome }: { readonly outcome: PasskeyOutcome }) {
  const { t } = useTranslator();
  switch (outcome.kind) {
    case 'added':
      return (
        <Alert variant="success">
          {outcome.nicknames.length === 1
            ? t('account.passkeys.added', {
                passkey: outcome.nicknames[0] ?? '',
              })
            : t('account.passkeys.added-several', {
                count: outcome.nicknames.length,
              })}
          {outcome.firstFactor ? (
            <> {t('account.passkeys.added.recovery-codes')}</>
          ) : null}
        </Alert>
      );
    case 'none-added':
      return <Alert variant="info">{t('account.passkeys.none-added')}</Alert>;
    case 'renamed':
      return (
        <Alert variant="success">
          {t('account.passkeys.renamed', { passkey: outcome.nickname })}
        </Alert>
      );
    case 'removed':
      return (
        <Alert variant="success">
          {t('account.passkeys.removed', { passkey: outcome.nickname })}
        </Alert>
      );
    case 'result':
      return <RefusalMessage result={outcome.result} />;
  }
}

/** The passkey id an action's answer names under `member`, if it is one. */
function idIn(data: unknown, member: 'removed'): string | undefined {
  const id = isRecord(data) ? data[member] : undefined;
  return typeof id === 'string' && PASSKEY_ID.test(id) ? id : undefined;
}

/** The passkey a rename's answer names: its id and new name. */
function renamedIn(
  data: unknown
): { readonly id: string; readonly nickname: string } | undefined {
  const renamed = isRecord(data) ? data['renamed'] : undefined;
  if (!isRecord(renamed)) return undefined;
  const { id } = renamed;
  const nickname = nicknameOf(renamed['nickname']);
  return typeof id === 'string' && PASSKEY_ID.test(id) && nickname !== undefined
    ? { id, nickname }
    : undefined;
}

/**
 * What a change the shell's resume finished says on this page, and how it
 * changes the list: the answer of a rename or a removal that waited for a new
 * sign-in, or of an add, back from the realm's set-up. The list was read
 * before the answer, so a passkey removed then is still in it, and one
 * renamed has its old name.
 */
function resumedOutcome(
  items: readonly ConsolePasskey[],
  added: ActionResult | undefined,
  renamed: ActionResult | undefined,
  removed: ActionResult | undefined
): {
  readonly outcome?: PasskeyOutcome;
  readonly removedId?: string;
  readonly renamed?: { readonly id: string; readonly nickname: string };
} {
  if (added?.kind === 'done') {
    const start = passkeySetUpStartOf(added.data);
    if (start === undefined) return {};
    const known = new Set(start.known);
    const fresh = items.filter((passkey) => !known.has(passkey.id));
    return {
      outcome:
        fresh.length === 0
          ? { kind: 'none-added' }
          : {
              kind: 'added',
              nicknames: fresh.map((passkey) => passkey.nickname),
              firstFactor: start.firstFactor && start.known.length === 0,
            },
    };
  }
  if (renamed?.kind === 'done') {
    const done = renamedIn(renamed.data);
    return done === undefined
      ? {}
      : {
          outcome: { kind: 'renamed', nickname: done.nickname },
          renamed: done,
        };
  }
  if (removed?.kind === 'done') {
    const id = idIn(removed.data, 'removed');
    const passkey = items.find((candidate) => candidate.id === id);
    return id === undefined || passkey === undefined
      ? {}
      : {
          outcome: { kind: 'removed', nickname: passkey.nickname },
          removedId: id,
        };
  }
  const refused = [added, renamed, removed].find(
    (result) => result?.kind === 'refused'
  );
  return refused === undefined
    ? {}
    : { outcome: { kind: 'result', result: refused } };
}

/** One passkey: its name, its facts, and its Rename and Remove. */
function PasskeyEntry({
  passkey,
  onlyWayIn,
  onRename,
  onRemove,
}: {
  readonly passkey: ConsolePasskey;
  /** Whether it is the account's only way to sign in, as far as the page knows. */
  readonly onlyWayIn: boolean;
  readonly onRename: (passkey: ConsolePasskey) => void;
  readonly onRemove: (passkey: ConsolePasskey) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <li
      aria-labelledby={headingId}
      data-passkey={passkey.id}
      className="border-border rounded-surface flex flex-col gap-3 border p-4"
    >
      <Heading level={3} id={headingId}>
        {passkey.nickname}
      </Heading>
      <KeyValueList
        items={[
          {
            key: 'syncing',
            label: t('account.passkeys.syncing'),
            value: passkey.backedUp
              ? t('account.passkeys.synced')
              : t('account.passkeys.device-bound'),
          },
          ...(passkey.provider === undefined
            ? []
            : [
                {
                  key: 'provider',
                  label: t('account.passkeys.provider'),
                  value: passkey.provider,
                },
              ]),
          {
            key: 'created',
            label: t('account.passkeys.created'),
            value: <PasskeyTime at={passkey.createdAt} withTime={false} />,
          },
          {
            key: 'last-used',
            label: t('account.passkeys.last-used'),
            value:
              passkey.lastUsedAt === null ? (
                t('account.passkeys.never-used')
              ) : (
                <PasskeyTime at={passkey.lastUsedAt} withTime />
              ),
          },
        ]}
      />
      {onlyWayIn ? (
        <Text size="sm" tone="muted" data-only-way-in="">
          {t('account.passkeys.only-way')}
        </Text>
      ) : null}
      <div className="flex flex-wrap gap-3">
        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-describedby={headingId}
          onClick={() => onRename(passkey)}
        >
          {t('account.passkeys.rename')}
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-describedby={headingId}
          onClick={() => onRemove(passkey)}
        >
          {t('account.passkeys.remove')}
        </Button>
      </div>
    </li>
  );
}

/**
 * The dialog that renames `passkey`: its name, which the page checks before
 * anything is sent, then the `passkeys.rename` action. A rename the console
 * asks a new sign-in for leaves the page, and the shell's resume finishes it.
 */
function RenameDialog({
  passkey,
  csrf,
  onClose,
  onRenamed,
}: {
  readonly passkey: ConsolePasskey;
  readonly csrf: string;
  readonly onClose: () => void;
  readonly onRenamed: (renamed: {
    readonly id: string;
    readonly nickname: string;
  }) => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const [invalid, setInvalid] = useState(false);
  const fieldRef = useRef<HTMLInputElement>(null);
  const result = state.kind === 'finished' ? state.result : undefined;
  const leaving = result?.kind === 'signInAgain';
  const pending = state.kind === 'running' || leaving;
  const refusedName =
    result?.kind === 'refused' && result.code === 'validation_error';

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const nickname = nicknameOf(
      new FormData(event.currentTarget).get('nickname')
    );
    if (nickname === undefined) {
      setInvalid(true);
      fieldRef.current?.focus();
      return;
    }
    setInvalid(false);
    void run(PASSKEY_RENAME_ACTION, { passkeyId: passkey.id, nickname }).then(
      (answer) => {
        if (answer.kind !== 'done') {
          if (answer.kind === 'refused' && answer.code === 'validation_error') {
            fieldRef.current?.focus();
          }
          return;
        }
        const renamed = renamedIn(answer.data);
        if (renamed !== undefined) onRenamed(renamed);
      }
    );
  };

  const showInvalid = invalid || refusedName;
  return (
    <Dialog
      title={t('account.passkeys.rename.title')}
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
            {t('account.passkeys.rename.cancel')}
          </Button>
          <Button type="submit" form="passkey-rename" loading={pending}>
            {t('account.passkeys.rename.save')}
          </Button>
        </>
      }
    >
      <form
        id="passkey-rename"
        onSubmit={onSubmit}
        noValidate
        className="flex flex-col gap-1.5"
        data-passkey-rename=""
      >
        <Label htmlFor="passkey-nickname">
          {t('account.passkeys.rename.label')}
        </Label>
        <Input
          ref={fieldRef}
          id="passkey-nickname"
          name="nickname"
          type="text"
          autoComplete="off"
          defaultValue={passkey.nickname}
          maxLength={NICKNAME_MAX_LENGTH}
          required
          disabled={pending}
          aria-describedby={
            showInvalid
              ? 'passkey-nickname-help passkey-nickname-error'
              : 'passkey-nickname-help'
          }
          {...(showInvalid ? { 'aria-invalid': true } : {})}
        />
        <Text id="passkey-nickname-help" size="sm" tone="muted">
          {t('account.passkeys.rename.help')}
        </Text>
        {showInvalid ? (
          <Text
            id="passkey-nickname-error"
            size="sm"
            className="text-destructive"
          >
            {t('account.passkeys.rename.invalid')}
          </Text>
        ) : null}
      </form>
      {result === undefined || result.kind === 'done' || refusedName ? null : (
        <RefusalMessage result={result} />
      )}
    </Dialog>
  );
}

/**
 * The alert dialog that removes `passkey` once the person confirms: the
 * `passkeys.remove` action. A removal the account API asks a new sign-in for
 * leaves the page, and the shell's resume finishes it. A refusal is said in
 * the dialog, which then closes with nothing changed.
 */
function RemoveDialog({
  passkey,
  csrf,
  onClose,
  onRemoved,
}: {
  readonly passkey: ConsolePasskey;
  readonly csrf: string;
  readonly onClose: () => void;
  /** The passkey is gone from the account: removed now (`true`), or before (`false`). */
  readonly onRemoved: (now: boolean) => void;
}) {
  const { t } = useTranslator();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  const leaving = result?.kind === 'signInAgain';
  const pending = state.kind === 'running' || leaving;

  const confirm = () => {
    void run(PASSKEY_REMOVE_ACTION, { passkeyId: passkey.id }).then(
      (answer) => {
        if (answer.kind === 'done') onRemoved(true);
        else if (answer.kind === 'refused' && answer.code === 'not_found')
          onRemoved(false);
      }
    );
  };

  return (
    <Dialog
      variant="alertdialog"
      title={t('account.passkeys.remove.title', { passkey: passkey.nickname })}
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
            {t('account.passkeys.remove.cancel')}
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={confirm}
            loading={pending}
          >
            {t('account.passkeys.remove.confirm')}
          </Button>
        </>
      }
    >
      <p>{t('account.passkeys.remove.body')}</p>
      {result === undefined || result.kind === 'done' ? null : (
        <RefusalMessage result={result} />
      )}
    </Dialog>
  );
}

/** "Add a passkey": the button, which needs JavaScript, or why there is none. */
function AddPasskey({
  csrf,
  available,
}: {
  readonly csrf: string;
  readonly available: boolean;
}) {
  const { t } = useTranslator();
  const hydrated = useHydrated();
  const { state, run } = useAccountAction(csrf);
  const result = state.kind === 'finished' ? state.result : undefined;
  const pending = state.kind === 'running' || result?.kind === 'setUpPasskey';
  return (
    <section
      aria-labelledby="add-passkey-heading"
      data-add-passkey=""
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="add-passkey-heading">
        {t('account.passkeys.add.heading')}
      </Heading>
      {available ? (
        <>
          <Text tone="muted">{t('account.passkeys.add.lead')}</Text>
          <noscript>
            <p>{t('account.passkeys.add.needs-script')}</p>
          </noscript>
          <div>
            <Button
              type="button"
              disabled={!hydrated}
              loading={pending}
              onClick={() => void run(PASSKEY_ADD_ACTION)}
            >
              {t('account.passkeys.add.button')}
            </Button>
          </div>
          {result === undefined ? null : <RefusalMessage result={result} />}
        </>
      ) : (
        <Text tone="muted">{t('account.passkeys.add.unavailable')}</Text>
      )}
    </section>
  );
}

/** Which dialog is open, for which passkey. */
type OpenDialog =
  | { readonly kind: 'rename'; readonly passkey: ConsolePasskey }
  | { readonly kind: 'remove'; readonly passkey: ConsolePasskey };

/**
 * Run `then` once the browser has drawn twice: after a closed dialog has
 * given the focus back to its button (React Aria does it a frame after the
 * dialog unmounts), so a button `then` takes away is not the focus's target.
 */
function afterFocusReturns(then: () => void): void {
  requestAnimationFrame(() => requestAnimationFrame(then));
}

/** The person's passkeys, each with its facts, its Rename and its Remove, and the dialogs. */
function PasskeyList({
  passkeys,
  csrf,
  preview,
}: {
  readonly passkeys: ConsolePasskeys;
  readonly csrf: string;
  readonly preview?: PasskeyOutcome;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const resumed = resumedOutcome(
    passkeys.items,
    useResumedResult(PASSKEY_ADD_ACTION),
    useResumedResult(PASSKEY_RENAME_ACTION),
    useResumedResult(PASSKEY_REMOVE_ACTION)
  );
  const [dialog, setDialog] = useState<OpenDialog | undefined>(undefined);
  const [removed, setRemoved] = useState<ReadonlySet<string>>(() => new Set());
  const [names, setNames] = useState<ReadonlyMap<string, string>>(
    () => new Map()
  );
  const [outcome, setOutcome] = useState<PasskeyOutcome | undefined>(undefined);
  const outcomeRef = useRef<HTMLDivElement>(null);
  const focusOutcome = useRef(false);

  // A removed passkey's button is gone with it: the focus goes to what the page says.
  useEffect(() => {
    if (outcome !== undefined && focusOutcome.current) {
      focusOutcome.current = false;
      outcomeRef.current?.focus();
    }
  }, [outcome]);

  const shownOutcome = outcome ?? resumed.outcome ?? preview;
  const shown = passkeys.items
    .filter(
      (passkey) => !removed.has(passkey.id) && passkey.id !== resumed.removedId
    )
    .map((passkey) => {
      const nickname =
        names.get(passkey.id) ??
        (resumed.renamed?.id === passkey.id
          ? resumed.renamed.nickname
          : undefined);
      return nickname === undefined ? passkey : { ...passkey, nickname };
    });
  const onlyWayIn = !passkeys.passwordSet && shown.length === 1;

  const close = () => setDialog(undefined);
  return (
    <>
      {shownOutcome === undefined ? null : (
        <div
          ref={outcomeRef}
          tabIndex={-1}
          data-passkey-outcome=""
          className="outline-none"
        >
          <OutcomeMessage outcome={shownOutcome} />
        </div>
      )}
      <section
        aria-labelledby={headingId}
        className="flex flex-col gap-3"
        data-passkey-list=""
      >
        <Heading level={2} id={headingId}>
          {t('account.passkeys.list.heading')}
        </Heading>
        {shown.length === 0 ? (
          <Text>{t('account.passkeys.none')}</Text>
        ) : (
          <ul className="flex flex-col gap-3">
            {shown.map((passkey) => (
              <PasskeyEntry
                key={passkey.id}
                passkey={passkey}
                onlyWayIn={onlyWayIn}
                onRename={(chosen) =>
                  setDialog({ kind: 'rename', passkey: chosen })
                }
                onRemove={(chosen) =>
                  setDialog({ kind: 'remove', passkey: chosen })
                }
              />
            ))}
          </ul>
        )}
        {passkeys.more ? (
          <Text size="sm" tone="muted">
            {t('account.passkeys.more', { count: PASSKEYS_SHOWN })}
          </Text>
        ) : null}
      </section>
      {dialog?.kind === 'rename' ? (
        <RenameDialog
          passkey={dialog.passkey}
          csrf={csrf}
          onClose={close}
          onRenamed={(renamed) => {
            // Closed first, so the focus returns to Rename; then the page says the new name.
            flushSync(close);
            setNames(
              (all) => new Map([...all, [renamed.id, renamed.nickname]])
            );
            setOutcome({ kind: 'renamed', nickname: renamed.nickname });
          }}
        />
      ) : null}
      {dialog?.kind === 'remove' ? (
        <RemoveDialog
          passkey={dialog.passkey}
          csrf={csrf}
          onClose={close}
          onRemoved={(now) => {
            const { passkey } = dialog;
            // Closed first, so the focus returns to Remove before the passkey
            // (and its button) leaves the list; then it moves to what the page says.
            flushSync(close);
            afterFocusReturns(() => {
              focusOutcome.current = true;
              setRemoved((ids) => new Set([...ids, passkey.id]));
              setOutcome(
                now
                  ? { kind: 'removed', nickname: passkey.nickname }
                  : {
                      kind: 'result',
                      result: {
                        kind: 'refused',
                        status: 404,
                        code: 'not_found',
                        name: PASSKEY_REMOVE_ACTION,
                      },
                    }
              );
            });
          }}
        />
      ) : null}
    </>
  );
}

/**
 * The passkeys page, `/security/passkeys`: its heading, its line and the way
 * back (`MethodPage`), the person's passkeys, and "Add a passkey". `preview`
 * shows a change's outcome with nothing sent, for the checks' build alone.
 */
export function PasskeysPage({
  passkeys,
  csrf,
  preview,
}: {
  readonly passkeys: ConsolePasskeys;
  readonly csrf: string;
  /** An outcome the checks' build shows by `?state=`; nothing in any other. */
  readonly preview?: PasskeyOutcome;
}) {
  return (
    <MethodPage method="passkeys">
      <div className="flex flex-col gap-6" data-passkeys="">
        <PasskeyList
          passkeys={passkeys}
          csrf={csrf}
          {...(preview === undefined ? {} : { preview })}
        />
        <AddPasskey csrf={csrf} available={passkeys.available} />
      </div>
    </MethodPage>
  );
}
