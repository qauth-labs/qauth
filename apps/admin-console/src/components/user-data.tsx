import type { AdminSchemas } from '@qauth-labs/admin';
import { Alert, Button, buttonVariants, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useState } from 'react';

import type { SecurityMap } from '../server/administration';
import { exportFileName } from '../server/user-export-path';
import type { TabList, UsersDone } from '../server/users';
import {
  describedChange,
  type DescribedField,
  ListFailureNotice,
  useUtcTime,
} from './administration';
import { ConfirmRemoval, type UserReview } from './user-credentials';

/**
 * THE SESSIONS, CONSENTS AND LINKED ACCOUNTS TABS of an account's page, and
 * its export (#699, ADR-020 §3, ADR-019 Decision 3).
 *
 * - The Sessions tab lists the account's live sessions (`users.sessions.list`)
 *   and ends one (`users.sessions.delete`), a write that takes one grant of
 *   access away; "Sign out everywhere" ends them all and every refresh token
 *   of the account (`users.sessions.revokeAll`), a security operation, with
 *   the account's version, a fresh passkey and an approval.
 * - The Consents tab lists the clients the account consented to
 *   (`users.consents.list`) and revokes one (`users.consents.delete`), a write.
 * - The Linked accounts tab lists its upstream and wallet accounts
 *   (`users.linkedAccounts.list`), read only: the Credentials tab unlinks one.
 * - The export link downloads the account's data as one JSON file
 *   (`users.export`), which holds no secret.
 *
 * Each change asks to confirm first (an alert dialog, ADR-021), then shows
 * its diff; the page that renders the tab runs it, and loads again once it
 * ran. A client is named as the admin API's display rules name it (#900):
 * what the server verified first, the name a client declared only as
 * declared, never in place of what was verified.
 */

/** A destructive change waiting for the admin's confirmation, before its diff. */
interface PendingChange {
  readonly title: string;
  readonly body: string;
  readonly confirmLabel: string;
  readonly review: UserReview;
}

interface TabProps<T> {
  readonly list: TabList<T>;
  readonly security: SecurityMap;
  readonly realmId: string;
  readonly userId: string;
  /** The address of the tab's next page, from its cursor. */
  readonly nextHref: (cursor: string) => string;
  /** Whether a review is open: no other change starts meanwhile. */
  readonly busy: boolean;
  readonly onReview: (review: UserReview) => void;
}

/** The confirmation of `pending`, which opens its review once confirmed. */
function Confirmation({
  pending,
  onCancel,
  onReview,
}: {
  readonly pending: PendingChange | null;
  readonly onCancel: () => void;
  readonly onReview: (review: UserReview) => void;
}) {
  if (pending === null) return null;
  return (
    <ConfirmRemoval
      title={pending.title}
      confirmLabel={pending.confirmLabel}
      onCancel={onCancel}
      onConfirm={() => {
        onCancel();
        onReview(pending.review);
      }}
    >
      {pending.body}
    </ConfirmRemoval>
  );
}

/** The link to a list's next page, or nothing on its last. */
export function NextPage({
  nextCursor,
  href,
}: {
  readonly nextCursor: string | null;
  readonly href: (cursor: string) => string;
}) {
  const { t } = useTranslator();
  if (nextCursor === null) return null;
  return (
    <p>
      <a
        href={href(nextCursor)}
        className="text-primary-text underline underline-offset-4"
      >
        {t('admin.administration.next-page')}
      </a>
    </p>
  );
}

/** The Sessions tab: the account's live sessions, the end of one, and the sign-out everywhere. */
export function SessionsTab({
  list,
  security,
  realmId,
  userId,
  label,
  etag,
  versioned,
  nextHref,
  busy,
  onReview,
}: TabProps<AdminSchemas.AdminUserSession> & {
  /** The account's name on the screen. */
  readonly label: string;
  /** The account's version as the page read it, which the sign-out everywhere names. */
  readonly etag: string | null;
  /** Whether the page holds the account's current version. */
  readonly versioned: boolean;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const kindName = useSessionKind();
  const [pending, setPending] = useState<PendingChange | null>(null);
  const path = { realmId, userId };

  const sessionText = (session: AdminSchemas.AdminUserSession) =>
    t('admin.users.sessions.summary', {
      kind: kindName(session.kind),
      time: time(session.signedInAt),
    });

  const reviewEnd = (session: AdminSchemas.AdminUserSession) => {
    const field: DescribedField = {
      path: 'session',
      label: t('admin.users.sessions.field'),
      before: sessionText(session),
      after: null,
      direction: 'tightening',
    };
    setPending({
      title: t('admin.users.sessions.end-confirm-title'),
      body: t('admin.users.sessions.end-effect'),
      confirmLabel: t('admin.users.sessions.end-confirm'),
      review: {
        heading: t('admin.users.sessions.end-review'),
        done: 'session-ended' satisfies UsersDone,
        note: t('admin.users.sessions.end-effect'),
        change: describedChange(
          'users.sessions.delete',
          { path: { ...path, sessionId: session.sessionId } },
          security,
          [field]
        ),
      },
    });
  };

  const reviewSignOut = () => {
    const count =
      list.kind === 'shown' && list.firstPage && list.nextCursor === null
        ? String(list.items.length)
        : t('admin.users.sign-out.every');
    setPending({
      title: t('admin.users.sign-out.confirm-title', { person: label }),
      body: t('admin.users.sign-out.effect'),
      confirmLabel: t('admin.users.sign-out.confirm'),
      review: {
        heading: t('admin.users.sign-out.review'),
        done: 'signed-out',
        note: t('admin.users.sign-out.effect'),
        change: describedChange(
          'users.sessions.revokeAll',
          // The approval binds the account as it stood when it was filed: its version.
          { path, headers: { 'if-match': etag ?? '' }, body: {} },
          security,
          [
            {
              path: 'sessions',
              label: t('admin.users.sign-out.field'),
              before: count,
              after: '0',
              direction: 'tightening',
            },
          ]
        ),
      },
    });
  };

  return (
    <div className="flex flex-col gap-6">
      <section
        aria-labelledby="user-sessions-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-sessions-heading">
          {t('admin.users.sessions.heading')}
        </Heading>
        <Text>{t('admin.users.sessions.body')}</Text>
        {list.kind !== 'shown' ? (
          <ListFailureNotice
            failure={list}
            refused={t('admin.users.sessions.refused')}
          />
        ) : list.items.length === 0 ? (
          <Text>
            {list.firstPage
              ? t('admin.users.sessions.none')
              : t('admin.users.empty.page')}
          </Text>
        ) : (
          <ul
            className="flex flex-col gap-3"
            aria-labelledby="user-sessions-heading"
          >
            {list.items.map((session) => (
              <li
                key={session.sessionId}
                className="border-border flex flex-wrap items-start justify-between gap-3 border-b pb-3"
                data-session={session.sessionId}
                data-kind={session.kind}
              >
                <div className="flex min-w-0 flex-col gap-1">
                  <Text as="span" className="font-medium">
                    {kindName(session.kind)}
                  </Text>
                  <Text as="span" size="sm">
                    {session.methods.length === 0
                      ? t('admin.users.sessions.signed-in', {
                          time: time(session.signedInAt),
                        })
                      : t('admin.users.sessions.signed-in-with', {
                          time: time(session.signedInAt),
                          methods: session.methods.join(', '),
                        })}
                  </Text>
                  <Text as="span" size="sm">
                    {t('admin.users.sessions.used', {
                      used: time(session.lastSeenAt),
                      ends: time(session.expiresAt),
                    })}
                  </Text>
                  {session.ipAddress === null ? null : (
                    <Text as="span" size="sm" tone="muted">
                      {t('admin.users.sessions.address', {
                        address: session.ipAddress,
                      })}
                    </Text>
                  )}
                  {session.userAgent === null ? null : (
                    <Text
                      as="span"
                      size="sm"
                      tone="muted"
                      className="break-all"
                    >
                      {t('admin.users.sessions.agent', {
                        agent: session.userAgent,
                      })}
                    </Text>
                  )}
                  <Text
                    as="span"
                    size="sm"
                    tone="muted"
                    className="font-mono break-all"
                  >
                    {t('admin.users.sessions.id', { sid: session.sessionId })}
                  </Text>
                  {session.clients.length === 0 ? (
                    <Text as="span" size="sm">
                      {t('admin.users.sessions.no-clients')}
                    </Text>
                  ) : (
                    <div className="flex flex-col gap-2">
                      <Text as="span" size="sm">
                        {t('admin.users.sessions.clients')}
                      </Text>
                      <ul className="flex flex-col gap-2 ps-4">
                        {session.clients.map((client) => (
                          <li key={client.client_id}>
                            <ClientBlock client={client} />
                            <Text as="span" size="sm" tone="muted">
                              {t('admin.users.sessions.client-since', {
                                time: time(client.firstSeenAt),
                              })}
                            </Text>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() => reviewEnd(session)}
                  aria-label={t('admin.users.sessions.end-label', {
                    time: time(session.signedInAt),
                  })}
                >
                  {t('admin.users.sessions.end')}
                </Button>
              </li>
            ))}
          </ul>
        )}
        {list.kind === 'shown' ? (
          <NextPage nextCursor={list.nextCursor} href={nextHref} />
        ) : null}
      </section>
      <section
        aria-labelledby="user-sign-out-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="user-sign-out-heading">
          {t('admin.users.sign-out.heading')}
        </Heading>
        <Text>{t('admin.users.sign-out.body')}</Text>
        <div>
          <Button
            type="button"
            variant="destructive"
            disabled={busy || !versioned}
            onClick={reviewSignOut}
          >
            {t('admin.users.sign-out.open')}
          </Button>
        </div>
      </section>
      <Confirmation
        pending={pending}
        onCancel={() => setPending(null)}
        onReview={onReview}
      />
    </div>
  );
}

/** The Consents tab: the clients the account consented to, and the revocation of one. */
export function ConsentsTab({
  list,
  security,
  realmId,
  userId,
  nextHref,
  busy,
  onReview,
}: TabProps<AdminSchemas.AdminUserConsent>) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const clientName = useClientName();
  const [pending, setPending] = useState<PendingChange | null>(null);

  const reviewRevoke = (consent: AdminSchemas.AdminUserConsent) => {
    setPending({
      title: t('admin.users.consents.revoke-confirm-title'),
      body: t('admin.users.consents.revoke-effect'),
      confirmLabel: t('admin.users.consents.revoke-confirm'),
      review: {
        heading: t('admin.users.consents.revoke-review'),
        done: 'consent-revoked',
        note: t('admin.users.consents.revoke-effect'),
        change: describedChange(
          'users.consents.delete',
          { path: { realmId, userId, consentId: consent.id } },
          security,
          [
            {
              path: 'consent',
              label: t('admin.users.consents.field'),
              before: t('admin.users.consents.summary', {
                client: clientName(consent.client),
                scopes: consent.scopes.join(' '),
              }),
              after: null,
              direction: 'tightening',
            },
          ]
        ),
      },
    });
  };

  return (
    <section
      aria-labelledby="user-consents-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-consents-heading">
        {t('admin.users.consents.heading')}
      </Heading>
      <Text>{t('admin.users.consents.body')}</Text>
      {list.kind !== 'shown' ? (
        <ListFailureNotice
          failure={list}
          refused={t('admin.users.consents.refused')}
        />
      ) : list.items.length === 0 ? (
        <Text>
          {list.firstPage
            ? t('admin.users.consents.none')
            : t('admin.users.empty.page')}
        </Text>
      ) : (
        <ul
          className="flex flex-col gap-3"
          aria-labelledby="user-consents-heading"
        >
          {list.items.map((consent) => {
            const resources = Object.entries(consent.resourceScopes);
            return (
              <li
                key={consent.id}
                className="border-border flex flex-wrap items-start justify-between gap-3 border-b pb-3"
                data-consent={consent.id}
              >
                <div className="flex min-w-0 flex-col gap-1">
                  <ClientBlock client={consent.client} />
                  <Text as="span" size="sm" className="break-all">
                    {t('admin.users.consents.scopes', {
                      scopes: consent.scopes.join(' '),
                    })}
                  </Text>
                  {resources.map(([resource, scopes]) => (
                    <Text
                      key={resource}
                      as="span"
                      size="sm"
                      className="break-all"
                    >
                      {t('admin.users.consents.resource', {
                        resourceUri: resource,
                        scopes: scopes.join(' '),
                      })}
                    </Text>
                  ))}
                  <Text as="span" size="sm" tone="muted">
                    {t('admin.users.consents.granted', {
                      time: time(consent.grantedAt),
                    })}
                  </Text>
                </div>
                <Button
                  type="button"
                  variant="outline"
                  disabled={busy}
                  onClick={() => reviewRevoke(consent)}
                  aria-label={t('admin.users.consents.revoke-label', {
                    client: clientName(consent.client),
                  })}
                >
                  {t('admin.users.consents.revoke')}
                </Button>
              </li>
            );
          })}
        </ul>
      )}
      {list.kind === 'shown' ? (
        <NextPage nextCursor={list.nextCursor} href={nextHref} />
      ) : null}
      <Confirmation
        pending={pending}
        onCancel={() => setPending(null)}
        onReview={onReview}
      />
    </section>
  );
}

/** The Linked accounts tab: the account's upstream and wallet accounts, read only. */
export function LinkedAccountsTab({
  list,
  nextHref,
  credentialsHref,
}: Pick<TabProps<AdminSchemas.AdminUserLinkedAccount>, 'list' | 'nextHref'> & {
  /** The account's Credentials tab, where a linked account is unlinked. */
  readonly credentialsHref: string;
}) {
  const { t, rich } = useTranslator();
  const time = useUtcTime();
  return (
    <section
      aria-labelledby="user-linked-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-linked-heading">
        {t('admin.users.linked.heading')}
      </Heading>
      <Text>
        {rich('admin.users.linked.body', {
          link: (chunks) => (
            <a
              href={credentialsHref}
              className="text-primary-text underline underline-offset-4"
            >
              {chunks}
            </a>
          ),
        })}
      </Text>
      {list.kind !== 'shown' ? (
        <ListFailureNotice
          failure={list}
          refused={t('admin.users.linked.refused')}
        />
      ) : list.items.length === 0 ? (
        <Text>
          {list.firstPage
            ? t('admin.users.linked.none')
            : t('admin.users.empty.page')}
        </Text>
      ) : (
        <ul
          className="flex flex-col gap-3"
          aria-labelledby="user-linked-heading"
        >
          {list.items.map((linked) => (
            <li
              key={linked.id}
              className="border-border flex flex-col gap-1 border-b pb-3"
              data-linked-account={linked.id}
              data-kind={linked.kind}
            >
              <Text as="span" className="font-medium break-all">
                {linked.providerName === null
                  ? linked.provider
                  : t('admin.users.linked.provider', {
                      provider: linked.providerName,
                      type: linked.provider,
                    })}
              </Text>
              <Text as="span" size="sm">
                {linked.kind === 'wallet'
                  ? t('admin.users.linked.kind.wallet')
                  : t('admin.users.linked.kind.upstream')}
                {linked.primary ? ` · ${t('admin.users.linked.primary')}` : ''}
                {linked.disabled
                  ? ` · ${t('admin.users.linked.disabled')}`
                  : ''}
              </Text>
              <Text as="span" size="sm" tone="muted">
                {t('admin.users.linked.linked', {
                  time: time(linked.createdAt),
                })}
              </Text>
            </li>
          ))}
        </ul>
      )}
      {list.kind === 'shown' ? (
        <NextPage nextCursor={list.nextCursor} href={nextHref} />
      ) : null}
    </section>
  );
}

/** The overview's export: a link that downloads the account's data as one JSON file. */
export function ExportSection({
  userId,
  href,
}: {
  readonly userId: string;
  /** The export's address, with the realm the page acts on. */
  readonly href: string;
}) {
  const { t } = useTranslator();
  return (
    <section
      aria-labelledby="user-export-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="user-export-heading">
        {t('admin.users.export.heading')}
      </Heading>
      <Text>{t('admin.users.export.body')}</Text>
      <div>
        <a
          href={href}
          download={exportFileName(userId)}
          className={buttonVariants({ variant: 'outline' })}
          data-export=""
        >
          {t('admin.users.export.download')}
        </a>
      </div>
    </section>
  );
}

/** A session's kind in words. Each key is written out, so the catalog check reads it. */
export function useSessionKind(): (
  kind: AdminSchemas.AdminUserSession['kind']
) => string {
  const { t } = useTranslator();
  return (kind) => {
    switch (kind) {
      case 'browser':
        return t('admin.users.sessions.kind.browser');
      case 'registration':
        return t('admin.users.sessions.kind.registration');
      case 'reset':
        return t('admin.users.sessions.kind.reset');
      case 'app_sign_in':
        return t('admin.users.sessions.kind.app-sign-in');
    }
  };
}

/** A client as the admin API's display rules name it. */
type ShownClient = Pick<
  AdminSchemas.AdminUserClient,
  'kind' | 'verifiedDomain' | 'declaredName' | 'newClient' | 'client_id'
>;

/** Whether the lead line is a verified domain, or the words that stand in for one. */
type LeadKind = 'cimd' | 'admin_registered' | 'unverified';

/**
 * The kind the lead line shows. A federation client, or a verified kind whose
 * domain the answer does not hold, claims nothing: it is shown as unverified.
 */
function leadKind(client: ShownClient): LeadKind {
  if (
    (client.kind === 'cimd' || client.kind === 'admin_registered') &&
    client.verifiedDomain
  ) {
    return client.kind;
  }
  return 'unverified';
}

/**
 * A client in one line of text, for a diff and a button's name: the host the
 * server verified, or "Unverified app" and its client ID. A declared name is
 * never the line.
 */
export function useClientName(): (client: ShownClient) => string {
  const { t } = useTranslator();
  return (client) => {
    const verified =
      leadKind(client) === 'unverified' ? undefined : client.verifiedDomain;
    return verified === undefined
      ? t('admin.users.client.unverified-id', {
          clientId: plainText(client.client_id),
        })
      : plainText(verified.host);
  };
}

/**
 * Who a client is, in the order the consent screen names one (ADR-019
 * Decision 6, #593, #900): what the server verified first, as the lead line
 * (the verified host with its registrable domain in bold, or "Unverified
 * app"), then how it was verified or that nothing was, a shared-hosting
 * warning, the name the client declared about itself, labelled as declared,
 * and its client ID. Every value comes from the admin API's display rules;
 * this block computes nothing about the client.
 */
export function ClientBlock({ client }: { readonly client: ShownClient }) {
  const { t } = useTranslator();
  const lead = leadKind(client);
  const verified = lead === 'unverified' ? undefined : client.verifiedDomain;
  return (
    <div className="flex min-w-0 flex-col gap-1" data-client={client.client_id}>
      {verified === undefined ? (
        <span
          className="text-foreground font-medium"
          data-client-lead="unverified"
        >
          {t('admin.users.client.unverified')}
        </span>
      ) : (
        <VerifiedHost
          host={verified.host}
          registrableDomain={verified.registrableDomain}
        />
      )}
      <Text as="span" size="sm" tone="muted">
        {lead === 'cimd'
          ? t('admin.users.client.how.cimd')
          : lead === 'admin_registered'
            ? t('admin.users.client.how.admin-registered')
            : t('admin.users.client.how.unverified')}
      </Text>
      {verified?.sharedHosting ? (
        <Alert variant="warning" role="note" data-shared-hosting="">
          <span>{t('admin.users.client.shared-hosting')}</span>
        </Alert>
      ) : null}
      {client.declaredName === undefined ? null : (
        <Text as="span" size="sm" tone="muted" data-declared-name="">
          {t('admin.users.client.declared')}{' '}
          <bdi className="text-foreground wrap-anywhere">
            {plainText(client.declaredName)}
          </bdi>
        </Text>
      )}
      {client.newClient ? (
        <Alert variant="warning" role="note" data-new-client="">
          <span>{t('admin.users.client.new')}</span>
        </Alert>
      ) : null}
      <Text as="span" size="sm" tone="muted" className="font-mono break-all">
        {t('admin.users.client.id', { clientId: plainText(client.client_id) })}
      </Text>
    </div>
  );
}

/** A verified host, its registrable domain in bold when the host ends in it. */
function VerifiedHost({
  host,
  registrableDomain,
}: {
  readonly host: string;
  readonly registrableDomain: string;
}) {
  const shown = plainText(host.toLowerCase());
  const domain = plainText(registrableDomain.toLowerCase());
  const className = 'text-foreground font-medium wrap-anywhere';
  if (shown === domain) {
    return (
      <span className={className} data-client-lead="verified">
        <strong className="font-semibold">{shown}</strong>
      </span>
    );
  }
  if (domain !== '' && shown.endsWith(`.${domain}`)) {
    return (
      <span className={className} data-client-lead="verified">
        <span className="text-muted-foreground">
          {shown.slice(0, shown.length - domain.length)}
        </span>
        <strong className="font-semibold">{domain}</strong>
      </span>
    );
  }
  return (
    <span className={className} data-client-lead="verified">
      {shown}
    </span>
  );
}

/**
 * The characters a value may not show as they are: controls, format
 * characters (the bidirectional overrides and isolates, zero-width joiners),
 * private-use and unassigned code points, and the line and paragraph
 * separators.
 */
const NOT_SHOWN_AS_IS = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}]/gu;

/** `value` with each character it may not show as it is written out as `\u{XXXX}`. */
export function plainText(value: string): string {
  return value.replace(
    NOT_SHOWN_AS_IS,
    (character) =>
      `\\u{${(character.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}}`
  );
}
