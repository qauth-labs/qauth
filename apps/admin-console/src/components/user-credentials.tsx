import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Button,
  CopyField,
  Heading,
  Input,
  KeyValueList,
  Label,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { Dialog } from '@qauth-labs/ui/interactive';
import { type ReactNode, useId, useState } from 'react';

import type { SecurityMap } from '../server/administration';
import type { UsersDone } from '../server/users';
import {
  ChangeOutcome,
  describedChange,
  type DescribedField,
  type ProposedChange,
  useUtcTime,
} from './administration';
import {
  contactAddress,
  credentialKind,
  enterpriseIssuer,
  useInvitationText,
  useMethodName,
} from './users';

/**
 * THE CREDENTIALS TAB OF AN ACCOUNT'S PAGE (#682, ADR-020 §3, ADR-019
 * Decision 7): how the account signs in and recovers, and the admin
 * operations that change it (#1323, #432), each through its diff and, for a
 * security operation, the step-up: a fresh passkey and an approval, which a
 * realm may make a second admin's too.
 *
 * - Remove a passkey or the authenticator app, remove the recovery codes, or
 *   unlink an upstream or wallet account: each a security operation, asked
 *   to confirm first (an alert dialog), then its diff.
 * - Mail a set-up or reset link to the account's own contact address (a
 *   write: no address is taken from the admin), or copy a one-time link,
 *   shown once to the admin who asked (a security operation).
 * - Change the account's email address: a security operation; the old
 *   address is told.
 * - Link an enterprise ID-JAG subject (the one link an admin makes, ADR-011
 *   gate 14), or unlink one, confirmed first.
 *
 * No admin sets or removes a password, and nothing here links an upstream or
 * wallet account: a person links one by signing in to the account. Each
 * change but the send names the account's version (`If-Match`). The page
 * that renders this tab runs each review, and loads again once a change ran.
 */

/** A change the account's page reviews: its heading, the change, and what the page says once it ran. */
export interface UserReview {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly done: UsersDone;
  /** What the change does, said above its diff. */
  readonly note?: string;
}

/** A destructive change waiting for the admin's confirmation, before its diff. */
interface PendingRemoval {
  readonly title: string;
  readonly body: string;
  readonly confirmLabel: string;
  readonly review: UserReview;
}

/** A copied link's life in minutes, as the admin API takes it: 60 by default, 5 to 1440. */
export const COPIED_LINK_MINUTES = Object.freeze({
  default: 60,
  min: 5,
  max: 1440,
});

/** The longest address the admin API takes, in characters. */
const MAX_ADDRESS_LENGTH = 254;

/** The longest subject and issuer the console sends, in characters: one line of an approval. */
const MAX_SUBJECT_LENGTH = 255;
const MAX_ISSUER_LENGTH = 255;

/** An address as the console takes one: one `@`, something on each side. */
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+$/;

/** A control character, which no subject or issuer holds. */
// oxlint-disable-next-line no-control-regex -- the control characters are what it finds
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

export function CredentialsTab({
  account,
  security,
  realmId,
  etag,
  versioned,
  busy,
  onReview,
}: {
  readonly account: AdminSchemas.AdminUserDetail;
  readonly security: SecurityMap;
  readonly realmId: string;
  /** The account's version as the page read it, which every change but the send names. */
  readonly etag: string | null;
  /** Whether the page holds the account's current version: no versioned change runs without it. */
  readonly versioned: boolean;
  /** Whether a review is open: no other change starts meanwhile. */
  readonly busy: boolean;
  readonly onReview: (review: UserReview) => void;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const methodName = useMethodName();
  const invitationText = useInvitationText();
  const [pending, setPending] = useState<PendingRemoval | null>(null);
  // A service account's account is its service account's: nothing here changes it.
  const editable = !account.serviceAccount;
  const path = { realmId, userId: account.id };
  const ifMatch = { 'if-match': etag ?? '' };
  const locked = busy || !versioned;
  const contact = contactAddress(account);
  const hasPassword = account.credentials.some(
    (credential) => credential.type === 'password'
  );
  const mailReach = mailReachOf(account);
  // An enterprise subject signs nothing in: it has a section of its own.
  const signInMethods = account.credentials.filter(
    (credential) => credentialKind(credential.type) !== 'enterprise-subject'
  );
  const subjects = account.credentials.filter(
    (credential) => credentialKind(credential.type) === 'enterprise-subject'
  );
  const linkNow =
    invitationText(account.invitation) ?? t('admin.users.link.none');
  // The admin API links no subject while a mailed invitation is open (`invitation_open`).
  const invitationOpen = isMailedInvitationOpen(account.invitation);

  /** The review of a removal, behind its confirmation. */
  const confirmRemoval = (removal: PendingRemoval) => setPending(removal);

  const removal = (
    operation: string,
    request: { readonly credentialId?: string },
    field: DescribedField,
    texts: {
      readonly title: string;
      readonly body: string;
      readonly confirmLabel: string;
      readonly heading: string;
    },
    done: UsersDone
  ): PendingRemoval => ({
    title: texts.title,
    body: texts.body,
    confirmLabel: texts.confirmLabel,
    review: {
      heading: texts.heading,
      done,
      note: texts.body,
      change: describedChange(
        operation,
        {
          path:
            request.credentialId === undefined
              ? path
              : { ...path, credentialId: request.credentialId },
          headers: ifMatch,
        },
        security,
        [field]
      ),
    },
  });

  /** A credential's line in a diff: its kind, and when it was added. */
  const addedText = (credential: AdminSchemas.AdminUserCredential) =>
    t('admin.users.method.added', { time: time(credential.createdAt) });

  const removeCredential = (credential: AdminSchemas.AdminUserCredential) => {
    const kind = credentialKind(credential.type);
    if (kind === 'passkey') {
      confirmRemoval(
        removal(
          'users.passkeys.delete',
          { credentialId: credential.id },
          {
            path: 'passkey',
            label: t('admin.users.method.webauthn'),
            before: addedText(credential),
            after: null,
            direction: 'tightening',
          },
          {
            title: t('admin.users.credentials.passkey.confirm-title'),
            body: t('admin.users.credentials.passkey.effect'),
            confirmLabel: t('admin.users.credentials.remove'),
            heading: t('admin.users.credentials.passkey.review'),
          },
          'passkey-removed'
        )
      );
    } else if (kind === 'totp') {
      confirmRemoval(
        removal(
          'users.totp.delete',
          {},
          {
            path: 'totp',
            label: t('admin.users.method.totp'),
            before: addedText(credential),
            after: null,
            direction: 'tightening',
          },
          {
            title: t('admin.users.credentials.totp.confirm-title'),
            body: t('admin.users.credentials.totp.effect'),
            confirmLabel: t('admin.users.credentials.remove'),
            heading: t('admin.users.credentials.totp.review'),
          },
          'totp-removed'
        )
      );
    } else if (kind === 'linked') {
      confirmRemoval(
        removal(
          'users.linkedAccounts.delete',
          { credentialId: credential.id },
          {
            path: 'linkedAccount',
            label: t('admin.users.credentials.linked.field'),
            before: linkedText(credential),
            after: null,
            direction: 'tightening',
          },
          {
            title: t('admin.users.credentials.linked.confirm-title', {
              label: credential.type,
            }),
            body: t('admin.users.credentials.linked.effect'),
            confirmLabel: t('admin.users.credentials.unlink'),
            heading: t('admin.users.credentials.linked.review'),
          },
          'account-unlinked'
        )
      );
    } else if (kind === 'enterprise-subject') {
      confirmRemoval(
        removal(
          'users.idJagSubjects.delete',
          { credentialId: credential.id },
          {
            path: 'enterpriseSubject',
            label: t('admin.users.credentials.subject.field'),
            before: subjectText(credential),
            after: null,
            direction: 'tightening',
          },
          {
            title: t('admin.users.credentials.subject.confirm-title'),
            body: t('admin.users.credentials.subject.unlink-effect'),
            confirmLabel: t('admin.users.credentials.unlink'),
            heading: t('admin.users.credentials.subject.unlink-review'),
          },
          'subject-unlinked'
        )
      );
    }
  };

  /** An upstream or wallet account as the tab names it: its type, and its identifier when it has one. */
  function linkedText(credential: AdminSchemas.AdminUserCredential): string {
    return credential.identifier === null
      ? credential.type
      : `${credential.type} · ${credential.identifier}`;
  }

  /** An enterprise subject as the tab names it: its `sub` at its issuer. */
  function subjectText(credential: AdminSchemas.AdminUserCredential): string {
    return t('admin.users.credentials.subject.value', {
      subject: credential.identifier ?? '',
      issuerUrl: enterpriseIssuer(credential.type) ?? credential.type,
    });
  }

  const removeRecoveryCodes = (codes: AdminSchemas.AdminUserRecoveryCodes) =>
    confirmRemoval(
      removal(
        'users.recoveryCodes.delete',
        {},
        {
          path: 'recoveryCodes',
          label: t('admin.users.recovery-codes'),
          before: t('admin.users.recovery-codes.value', {
            count: codes.unused,
            time: time(codes.issuedAt),
          }),
          after: null,
          direction: 'tightening',
        },
        {
          title: t('admin.users.credentials.codes.confirm-title'),
          body: t('admin.users.credentials.codes.effect'),
          confirmLabel: t('admin.users.credentials.remove'),
          heading: t('admin.users.credentials.codes.review'),
        },
        'recovery-codes-removed'
      )
    );

  const reviewSend = () => {
    if (contact === null || mailReach !== 'mailbox') return;
    onReview({
      heading: t('admin.users.link.send.review'),
      done: 'link-sent',
      note: hasPassword
        ? t('admin.users.link.send.effect-reset')
        : t('admin.users.link.send.effect-setup'),
      change: describedChange('users.links.send', { path }, security, [
        {
          path: 'link',
          label: t('admin.users.link.field'),
          before: linkNow,
          after: t('admin.users.link.send.after', { address: contact }),
          direction: 'loosening',
        },
      ]),
    });
  };

  const reviewCopy = (minutes: number) =>
    onReview({
      heading: t('admin.users.link.copy.review'),
      done: 'link-copied',
      note: t('admin.users.link.copy.effect'),
      change: describedChange(
        'users.links.copy',
        { path, headers: ifMatch, body: { expiresInMinutes: minutes } },
        security,
        [
          {
            path: 'link',
            label: t('admin.users.link.field'),
            before: linkNow,
            after: t('admin.users.link.copy.after', { minutes }),
            direction: 'loosening',
          },
        ]
      ),
    });

  const reviewAddress = (address: string) =>
    onReview({
      heading: t('admin.users.address.review'),
      done: 'address-changed',
      note: hasPassword
        ? t('admin.users.address.effect-password')
        : t('admin.users.address.effect-contact'),
      change: describedChange(
        'users.identifiers.update',
        { path, headers: ifMatch, body: { email: address } },
        security,
        [
          {
            path: 'email',
            label: t('admin.users.address.field'),
            before: contact,
            after: address,
            // Whoever holds the new mailbox gets the account's links from then on.
            direction: 'loosening',
          },
        ]
      ),
    });

  const reviewLinkSubject = (issuer: string, subject: string) =>
    onReview({
      heading: t('admin.users.credentials.subject.link-review'),
      done: 'subject-linked',
      note: t('admin.users.credentials.subject.link-effect'),
      change: describedChange(
        'users.idJagSubjects.create',
        { path, headers: ifMatch, body: { issuer, subject } },
        security,
        [
          {
            path: 'enterpriseSubject',
            label: t('admin.users.credentials.subject.field'),
            before: null,
            after: t('admin.users.credentials.subject.value', {
              subject,
              issuerUrl: issuer,
            }),
            direction: 'loosening',
          },
        ]
      ),
    });

  return (
    <div className="flex flex-col gap-6">
      <section
        aria-labelledby="user-methods-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-methods-heading">
          {t('admin.users.methods')}
        </Heading>
        {editable ? (
          <Text>{t('admin.users.credentials.methods-body')}</Text>
        ) : null}
        {signInMethods.length === 0 ? (
          <Text>{t('admin.users.methods.empty')}</Text>
        ) : (
          <ul className="flex flex-col gap-3">
            {signInMethods.map((credential) => {
              const kind = credentialKind(credential.type);
              const removable = editable && kind !== 'password';
              return (
                <li
                  key={credential.id}
                  className="flex flex-wrap items-start justify-between gap-2"
                  data-credential={credential.type}
                >
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <Text as="span" className="font-semibold break-all">
                      {kind === 'linked'
                        ? t('admin.users.credentials.linked.name', {
                            label: credential.type,
                          })
                        : methodName(credential.type)}
                      {credential.identifier === null ? null : (
                        <span className="font-normal break-all">
                          {' '}
                          · {credential.identifier}
                        </span>
                      )}
                    </Text>
                    <Text as="span" size="sm" tone="muted">
                      {[
                        addedText(credential),
                        ...(credential.primary
                          ? [t('admin.users.method.primary')]
                          : []),
                        ...(credential.disabled
                          ? [t('admin.users.method.disabled')]
                          : []),
                      ].join(' · ')}
                    </Text>
                  </div>
                  {removable ? (
                    <Button
                      type="button"
                      variant="outline"
                      disabled={locked}
                      onClick={() => removeCredential(credential)}
                      aria-label={removeLabel(kind, credential)}
                    >
                      {kind === 'linked'
                        ? t('admin.users.credentials.unlink')
                        : t('admin.users.credentials.remove')}
                    </Button>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section
        aria-labelledby="user-codes-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-codes-heading">
          {t('admin.users.recovery-codes')}
        </Heading>
        {account.recoveryCodes === null ? (
          <Text>{t('admin.users.credentials.codes.none')}</Text>
        ) : (
          <>
            <Text>
              {t('admin.users.recovery-codes.value', {
                count: account.recoveryCodes.unused,
                time: time(account.recoveryCodes.issuedAt),
              })}
            </Text>
            {editable ? (
              <div>
                <Button
                  type="button"
                  variant="outline"
                  disabled={locked}
                  onClick={() =>
                    removeRecoveryCodes(
                      account.recoveryCodes as AdminSchemas.AdminUserRecoveryCodes
                    )
                  }
                >
                  {t('admin.users.credentials.codes.remove')}
                </Button>
              </div>
            ) : null}
          </>
        )}
      </section>

      <LinkSection
        account={account}
        contact={contact}
        mailReach={mailReach}
        hasPassword={hasPassword}
        linkNow={linkNow}
        editable={editable}
        busy={busy}
        locked={locked}
        onSend={reviewSend}
        onCopy={reviewCopy}
      />

      <AddressSection
        contact={contact}
        hasPassword={hasPassword}
        editable={editable}
        locked={locked}
        onReview={reviewAddress}
      />

      <section
        aria-labelledby="user-subjects-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-subjects-heading">
          {t('admin.users.credentials.subjects.heading')}
        </Heading>
        <Text>{t('admin.users.credentials.subjects.body')}</Text>
        {subjects.length === 0 ? (
          <Text>{t('admin.users.credentials.subjects.none')}</Text>
        ) : (
          <ul className="flex flex-col gap-3">
            {subjects.map((credential) => (
              <li
                key={credential.id}
                className="flex flex-wrap items-start justify-between gap-2"
                data-subject={credential.id}
              >
                <div className="flex min-w-0 flex-col gap-0.5">
                  <Text as="span" className="font-semibold break-all">
                    {subjectText(credential)}
                  </Text>
                  <Text as="span" size="sm" tone="muted">
                    {addedText(credential)}
                  </Text>
                </div>
                {editable ? (
                  <Button
                    type="button"
                    variant="outline"
                    disabled={locked}
                    onClick={() => removeCredential(credential)}
                    aria-label={t(
                      'admin.users.credentials.subject.unlink-label',
                      {
                        subject: credential.identifier ?? '',
                        issuer:
                          enterpriseIssuer(credential.type) ?? credential.type,
                      }
                    )}
                  >
                    {t('admin.users.credentials.unlink')}
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        {!editable ? null : invitationOpen ? (
          <Text>{t('admin.users.credentials.subject.invitation-open')}</Text>
        ) : (
          <SubjectForm locked={locked} onReview={reviewLinkSubject} />
        )}
      </section>

      {pending === null ? null : (
        <ConfirmRemoval
          title={pending.title}
          confirmLabel={pending.confirmLabel}
          onCancel={() => setPending(null)}
          onConfirm={() => {
            const { review } = pending;
            setPending(null);
            onReview(review);
          }}
        >
          {pending.body}
        </ConfirmRemoval>
      )}
    </div>
  );

  /** A removal button's name: what it removes, so each row's button is told apart. */
  function removeLabel(
    kind: ReturnType<typeof credentialKind>,
    credential: AdminSchemas.AdminUserCredential
  ): string {
    const when = time(credential.createdAt);
    switch (kind) {
      case 'passkey':
        return t('admin.users.credentials.passkey.remove-label', {
          time: when,
        });
      case 'totp':
        return t('admin.users.credentials.totp.remove-label');
      default:
        return t('admin.users.credentials.linked.unlink-label', {
          label: credential.type,
        });
    }
  }
}

/** The set-up or reset link: where it stands, and mailing or copying a new one. */
function LinkSection({
  account,
  contact,
  mailReach,
  hasPassword,
  linkNow,
  editable,
  busy,
  locked,
  onSend,
  onCopy,
}: {
  readonly account: AdminSchemas.AdminUserDetail;
  readonly contact: string | null;
  readonly mailReach: MailReach;
  readonly hasPassword: boolean;
  readonly linkNow: string;
  readonly editable: boolean;
  readonly busy: boolean;
  readonly locked: boolean;
  readonly onSend: () => void;
  readonly onCopy: (minutes: number) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [minutes, setMinutes] = useState(String(COPIED_LINK_MINUTES.default));
  const [error, setError] = useState<string | undefined>();
  const invitation = account.invitation;
  const copy = () => {
    const value = Number(minutes);
    if (
      !Number.isInteger(value) ||
      value < COPIED_LINK_MINUTES.min ||
      value > COPIED_LINK_MINUTES.max
    ) {
      setError(
        t('admin.users.link.copy.minutes-invalid', {
          min: COPIED_LINK_MINUTES.min,
          max: COPIED_LINK_MINUTES.max,
        })
      );
      return;
    }
    setError(undefined);
    onCopy(value);
  };
  return (
    <section
      aria-labelledby="user-link-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-link-heading">
        {t('admin.users.link.heading')}
      </Heading>
      <Text>
        {hasPassword
          ? t('admin.users.link.body-reset')
          : t('admin.users.link.body-setup')}
      </Text>
      <KeyValueList
        aria-labelledby="user-link-heading"
        items={[
          { key: 'link', label: t('admin.users.link.field'), value: linkNow },
          ...(invitation === null
            ? []
            : [
                {
                  key: 'delivery',
                  label: t('admin.users.link.delivery'),
                  value:
                    invitation.delivery === 'copy'
                      ? t('admin.users.invitation.copied')
                      : (invitation.address ??
                        t('admin.users.invitation.password-address')),
                },
              ]),
          {
            key: 'contact',
            label: t('admin.users.address.field'),
            value: contact ?? t('admin.users.address.none'),
          },
        ]}
      />
      {!editable ? null : !account.enabled ? (
        <Text>{t('admin.users.link.disabled')}</Text>
      ) : (
        <>
          <div className="flex flex-col gap-1.5">
            <div>
              <Button
                type="button"
                variant="outline"
                disabled={busy || contact === null || mailReach !== 'mailbox'}
                onClick={onSend}
                aria-describedby={`${id}-send-help`}
              >
                {t('admin.users.link.send.open')}
              </Button>
            </div>
            <p id={`${id}-send-help`} className="text-muted-foreground text-sm">
              {contact === null
                ? t('admin.users.link.send.no-address')
                : mailReach === 'stronger-factor'
                  ? t('admin.users.link.send.stronger-factor')
                  : mailReach === 'holds-credential'
                    ? t('admin.users.link.send.holds-credential')
                    : t('admin.users.link.send.help', { address: contact })}
            </p>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-minutes`}>
              {t('admin.users.link.copy.minutes')}
            </Label>
            <Input
              id={`${id}-minutes`}
              type="number"
              inputMode="numeric"
              min={COPIED_LINK_MINUTES.min}
              max={COPIED_LINK_MINUTES.max}
              value={minutes}
              onChange={(event) => setMinutes(event.target.value)}
              aria-describedby={`${id}-minutes-help`}
              aria-invalid={error === undefined ? undefined : true}
              className="max-w-40"
            />
            <p
              id={`${id}-minutes-help`}
              className={
                error === undefined
                  ? 'text-muted-foreground text-sm'
                  : 'text-destructive text-sm'
              }
            >
              {error ?? t('admin.users.link.copy.help')}
            </p>
            <div>
              <Button
                type="button"
                variant="outline"
                disabled={locked}
                onClick={copy}
              >
                {t('admin.users.link.copy.open')}
              </Button>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

/** The account's email address, and the form that changes it. */
function AddressSection({
  contact,
  hasPassword,
  editable,
  locked,
  onReview,
}: {
  readonly contact: string | null;
  readonly hasPassword: boolean;
  readonly editable: boolean;
  readonly locked: boolean;
  readonly onReview: (address: string) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [address, setAddress] = useState('');
  const [error, setError] = useState<string | undefined>();
  const submit = (event: { preventDefault(): void }) => {
    event.preventDefault();
    if (locked) return;
    const typed = address.trim();
    if (!EMAIL_PATTERN.test(typed) || typed.length > MAX_ADDRESS_LENGTH) {
      setError(t('admin.users.address.invalid'));
      return;
    }
    if (typed.toLowerCase() === contact?.toLowerCase()) {
      setError(t('admin.users.address.same'));
      return;
    }
    setError(undefined);
    onReview(typed);
  };
  return (
    <section
      aria-labelledby="user-address-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-address-heading">
        {t('admin.users.address.heading')}
      </Heading>
      <Text>
        {hasPassword
          ? t('admin.users.address.body-password')
          : t('admin.users.address.body-contact')}
      </Text>
      {editable ? (
        <form className="flex flex-col gap-3" onSubmit={submit} noValidate>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-address`}>
              {t('admin.users.address.new')}
            </Label>
            <Input
              id={`${id}-address`}
              type="email"
              autoComplete="off"
              maxLength={MAX_ADDRESS_LENGTH}
              value={address}
              onChange={(event) => setAddress(event.target.value)}
              aria-describedby={
                error === undefined ? undefined : `${id}-address-error`
              }
              aria-invalid={error === undefined ? undefined : true}
              className="sm:max-w-96"
            />
            {error === undefined ? null : (
              <p
                id={`${id}-address-error`}
                className="text-destructive text-sm"
              >
                {error}
              </p>
            )}
          </div>
          <div>
            <Button type="submit" disabled={locked || address.trim() === ''}>
              {t('admin.administration.review')}
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}

/** The form that links an enterprise ID-JAG subject: the issuer and the subject. */
function SubjectForm({
  locked,
  onReview,
}: {
  readonly locked: boolean;
  readonly onReview: (issuer: string, subject: string) => void;
}) {
  const { t } = useTranslator();
  const id = useId();
  const [issuer, setIssuer] = useState('');
  const [subject, setSubject] = useState('');
  // Each field's own error, so the field it names is the one marked invalid.
  const [issuerError, setIssuerError] = useState<string | undefined>();
  const [subjectError, setSubjectError] = useState<string | undefined>();
  const submit = (event: { preventDefault(): void }) => {
    event.preventDefault();
    if (locked) return;
    const typedIssuer = issuer.trim();
    const typedSubject = subject.trim();
    const issuerWrong = isIssuer(typedIssuer)
      ? undefined
      : t('admin.users.credentials.subject.issuer-invalid');
    const subjectWrong =
      typedSubject === '' ||
      typedSubject.length > MAX_SUBJECT_LENGTH ||
      CONTROL.test(typedSubject)
        ? t('admin.users.credentials.subject.subject-invalid')
        : undefined;
    setIssuerError(issuerWrong);
    setSubjectError(subjectWrong);
    if (issuerWrong !== undefined || subjectWrong !== undefined) return;
    onReview(typedIssuer, typedSubject);
  };
  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={submit}
      noValidate
      aria-labelledby={`${id}-heading`}
    >
      <Heading level={3} id={`${id}-heading`}>
        {t('admin.users.credentials.subject.link-heading')}
      </Heading>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${id}-issuer`}>
          {t('admin.users.credentials.subject.issuer')}
        </Label>
        <Input
          id={`${id}-issuer`}
          type="url"
          autoComplete="off"
          maxLength={MAX_ISSUER_LENGTH}
          value={issuer}
          onChange={(event) => setIssuer(event.target.value)}
          aria-describedby={
            issuerError === undefined
              ? `${id}-issuer-help`
              : `${id}-issuer-error ${id}-issuer-help`
          }
          aria-invalid={issuerError === undefined ? undefined : true}
          className="sm:max-w-96"
        />
        {issuerError === undefined ? null : (
          <p id={`${id}-issuer-error`} className="text-destructive text-sm">
            {issuerError}
          </p>
        )}
        <p id={`${id}-issuer-help`} className="text-muted-foreground text-sm">
          {t('admin.users.credentials.subject.issuer-help')}
        </p>
      </div>
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={`${id}-subject`}>
          {t('admin.users.credentials.subject.subject')}
        </Label>
        <Input
          id={`${id}-subject`}
          autoComplete="off"
          maxLength={MAX_SUBJECT_LENGTH}
          value={subject}
          onChange={(event) => setSubject(event.target.value)}
          aria-describedby={
            subjectError === undefined ? undefined : `${id}-subject-error`
          }
          aria-invalid={subjectError === undefined ? undefined : true}
          className="sm:max-w-96"
        />
        {subjectError === undefined ? null : (
          <p id={`${id}-subject-error`} className="text-destructive text-sm">
            {subjectError}
          </p>
        )}
      </div>
      <div>
        <Button
          type="submit"
          disabled={locked || issuer.trim() === '' || subject.trim() === ''}
        >
          {t('admin.administration.review')}
        </Button>
      </div>
    </form>
  );
}

/**
 * Whether a mailed link can do anything for the account, as the auth server decides when the
 * link is mailed and when it is opened (ADR-017 Decision 8, ADR-019 Decision 7), or why not:
 *
 * - `stronger-factor`: it holds a password and a passkey or an authenticator app, disabled or
 *   not. A mailbox alone does not reset a password that another factor guards
 *   (`resetOwesFactorBeyondPassword`), so a mailed reset link is refused when opened. The console
 *   cannot see a factor still new enough not to count, so it is stricter than the server there; a
 *   copied link still serves.
 * - `holds-credential`: it holds no password but a credential of another kind, so a mailed set-up
 *   link adds nothing to it, and the admin API refuses to mail one.
 */
type MailReach = 'mailbox' | 'stronger-factor' | 'holds-credential';

function mailReachOf(account: AdminSchemas.AdminUserDetail): MailReach {
  const types = account.credentials.map((credential) => credential.type);
  if (types.includes('password')) {
    return types.includes('webauthn') || types.includes('totp')
      ? 'stronger-factor'
      : 'mailbox';
  }
  return types.length > 0 ? 'holds-credential' : 'mailbox';
}

/**
 * Whether `invitation` is a mailed set-up link still open: neither used nor expired. The admin API
 * links no enterprise subject to such an account (`invitation_open`).
 */
function isMailedInvitationOpen(
  invitation: AdminSchemas.AdminUserDetail['invitation']
): boolean {
  return (
    invitation !== null &&
    invitation.delivery === 'mail' &&
    invitation.usedAt === null &&
    Date.parse(invitation.expiresAt) > Date.now()
  );
}

/** Whether `value` is an issuer identifier the form sends: an `http` or `https` URL with a host. */
function isIssuer(value: string): boolean {
  if (value.length > MAX_ISSUER_LENGTH || CONTROL.test(value)) return false;
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'https:' || url.protocol === 'http:') && url.host !== ''
    );
  } catch {
    return false;
  }
}

/**
 * The confirmation a removal asks before its diff (ADR-021: a destructive
 * action passes through a confirm state): an alert dialog that says what the
 * removal ends, with Cancel and the removal. Confirming sends nothing yet: it
 * opens the removal's diff.
 */
export function ConfirmRemoval({
  title,
  confirmLabel,
  onConfirm,
  onCancel,
  children,
}: {
  readonly title: string;
  readonly confirmLabel: string;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
  readonly children: ReactNode;
}) {
  const { t } = useTranslator();
  return (
    <Dialog
      variant="alertdialog"
      title={title}
      onClose={onCancel}
      footer={
        <>
          <Button type="button" variant="outline" onClick={onCancel}>
            {t('admin.administration.cancel')}
          </Button>
          <Button type="button" variant="destructive" onClick={onConfirm}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <p>{children}</p>
    </Dialog>
  );
}

/**
 * A copied link, shown once to the admin who copied it: the link and until
 * when it works. It lives in the page's memory alone: Done loads the page
 * again, and the link is gone from it.
 */
export function CopiedLink({
  link,
  onDone,
}: {
  readonly link: AdminSchemas.AdminUserCopiedLink;
  readonly onDone: () => void;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (
    <ChangeOutcome>
      <div className="flex flex-col gap-3">
        <p>{t('admin.users.link.copied')}</p>
        <CopyField
          label={t('admin.users.link.copied-label')}
          value={link.url}
        />
        <p>
          {t('admin.users.link.copied-expires', { time: time(link.expiresAt) })}
        </p>
        <div>
          <Button type="button" onClick={onDone}>
            {t('admin.users.link.copied-done')}
          </Button>
        </div>
      </div>
    </ChangeOutcome>
  );
}
