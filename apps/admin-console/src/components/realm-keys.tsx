import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Heading,
  KeyValueList,
  type KeyValueListProps,
  Link,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { useCallback, useEffect, useRef, useState } from 'react';

import type { ConsoleView } from '../server/console-data';
import type { KeyDone, KeysView, KeyView } from '../server/realm-keys';
import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DescribedField,
  type DoneResult,
  ListFailureNotice,
  type ProposedChange,
  type RefusedResult,
  ScreenHeading,
  useUtcTime,
} from './administration';
import { ConsoleShell } from './console-shell';
import { usersHref } from './users';

/**
 * THE KEYS SCREENS (#1510, ADR-019 Decisions 7 and 9, ADR-020 Appendix
 * "Keys"):
 *
 * - The keys page lists the realm's keys by purpose (`keys.list`), each with
 *   its state, algorithm, `kid` and dates, and the next planned rotation; the
 *   JWKS the realm serves; and, read only, the deployment's hybrid-signing
 *   state and rotation windows. It says that the KEK, which seals every
 *   stored key, is rotated by a host command and by no page.
 * - A key's page (`keys.get`) rotates it before it is due (`keys.rotate`) and
 *   retires it in an emergency (`keys.retire`), each a security operation
 *   that names this exact key and its version. Before a retirement it says
 *   what the retirement ends: the tokens the keys signed, and the sessions
 *   and refresh tokens used since they began to sign.
 *
 * The admin API answers a key's metadata alone: neither page holds a private
 * key, a wrapped one, or anything of the KEK.
 */

type RealmKey = AdminSchemas.AdminRealmKey;
type RotationPlan = AdminSchemas.AdminKeyRotationPlan;

/** The documentation of the keys, and of the KEK's rotation. */
const KEYS_GUIDE = 'https://docs.qauth.dev/operate/keys/';
const KEK_GUIDE = `${KEYS_GUIDE}#rotating-the-kek-auth-serverkeysrewrap`;

/** The host command that rotates the KEK: a name, never translated. */
const KEK_COMMAND = 'auth-server:keys:rewrap';

/** The page of one key. */
export const keyPath = (kid: string) => `/keys/${encodeURIComponent(kid)}`;

/** Kids in one line of text. */
const kidsText = (kids: readonly string[]) => kids.join(', ');

/** A key's state in words. Each key is written out, so the catalog check reads it. */
function useKeyStatus(): (status: RealmKey['status']) => {
  readonly name: string;
  readonly explanation: string;
} {
  const { t } = useTranslator();
  return (status) => {
    switch (status) {
      case 'next':
        return {
          name: t('admin.realm-keys.status.next'),
          explanation: t('admin.realm-keys.status.next-body'),
        };
      case 'active':
        return {
          name: t('admin.realm-keys.status.active'),
          explanation: t('admin.realm-keys.status.active-body'),
        };
      case 'retired':
        return {
          name: t('admin.realm-keys.status.retired'),
          explanation: t('admin.realm-keys.status.retired-body'),
        };
      case 'compromised':
        return {
          name: t('admin.realm-keys.status.compromised'),
          explanation: t('admin.realm-keys.status.compromised-body'),
        };
    }
  };
}

/** What a rotation does next and when, in one line. */
function useRotationText(): (plan: RotationPlan) => string {
  const { t } = useTranslator();
  const time = useUtcTime();
  return (plan) =>
    plan.nextKids.length === 0
      ? t('admin.realm-keys.rotation.planned', {
          active: kidsText(plan.activeKids),
          published: time(plan.publishAt),
          takesOver: time(plan.signsAt),
        })
      : t('admin.realm-keys.rotation.waiting', {
          active: kidsText(plan.activeKids),
          next: kidsText(plan.nextKids),
          published: time(plan.publishAt),
          takesOver: time(plan.signsAt),
        });
}

/** The keys page, in the console's shell. */
export function KeysPage({
  data,
  view,
}: {
  readonly data: KeysView;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  return (
    <ConsoleShell view={view} current="keys">
      <section aria-labelledby="keys-heading" className="flex flex-col gap-6">
        <ScreenHeading
          id="keys-heading"
          heading={t('admin.realm-keys.heading')}
          body={t('admin.realm-keys.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <KeysScreen keys={data.keys} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.realm-keys.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

function KeysScreen({
  keys,
  view,
}: {
  readonly keys: AdminSchemas.AdminRealmKeys;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const { hybridSigning, rotationSettings } = keys;
  return (
    <>
      {keys.purposes.length === 0 ? (
        <Text>
          {t('admin.realm-keys.empty', { realm: view.selected.name })}
        </Text>
      ) : (
        keys.purposes.map((purpose) => (
          <PurposeSection key={purpose.purpose} purpose={purpose} view={view} />
        ))
      )}
      <section
        aria-labelledby="keys-jwks-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="keys-jwks-heading">
          {t('admin.realm-keys.jwks.heading')}
        </Heading>
        <Text>
          {t('admin.realm-keys.jwks.body', { count: keys.jwks.keys.length })}
        </Text>
        <details
          className="rounded-surface border-border border p-3"
          data-jwks=""
        >
          <summary className="text-foreground cursor-pointer font-medium">
            {t('admin.realm-keys.jwks.show')}
          </summary>
          <pre className="mt-3 font-mono text-xs break-all whitespace-pre-wrap">
            {JSON.stringify(keys.jwks, null, 2)}
          </pre>
        </details>
      </section>
      <section
        aria-labelledby="keys-signing-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="keys-signing-heading">
          {t('admin.realm-keys.signing.heading')}
        </Heading>
        <Text>{t('admin.realm-keys.signing.body')}</Text>
        <KeyValueList
          aria-labelledby="keys-signing-heading"
          items={[
            {
              key: 'hybrid',
              label: t('admin.realm-keys.signing.hybrid'),
              value: hybridSigning.enabled
                ? t('admin.realm-keys.signing.hybrid-on')
                : t('admin.realm-keys.signing.hybrid-off'),
            },
            {
              key: 'mode',
              label: t('admin.realm-keys.signing.mode'),
              value: hybridSigning.algorithmMode,
              mono: true,
            },
            {
              key: 'algorithms',
              label: t('admin.realm-keys.signing.algorithms'),
              value:
                hybridSigning.tokenAlgorithms.length === 0
                  ? t('admin.realm-keys.signing.no-algorithms')
                  : hybridSigning.tokenAlgorithms.join(', '),
              mono: hybridSigning.tokenAlgorithms.length > 0,
            },
            {
              key: 'period',
              label: t('admin.realm-keys.signing.period'),
              value: t('admin.realm-keys.signing.days', {
                count: rotationSettings.periodDays,
              }),
            },
            {
              key: 'prepublish',
              label: t('admin.realm-keys.signing.prepublish'),
              value: t('admin.realm-keys.signing.days', {
                count: rotationSettings.prepublishDays,
              }),
            },
            {
              key: 'retention',
              label: t('admin.realm-keys.signing.retention'),
              value: t('admin.realm-keys.signing.days', {
                count: rotationSettings.retiredRetentionDays,
              }),
            },
          ]}
        />
      </section>
      <section
        aria-labelledby="keys-kek-heading"
        className="flex flex-col gap-3"
        data-kek=""
      >
        <Heading level={2} id="keys-kek-heading">
          {t('admin.realm-keys.kek.heading')}
        </Heading>
        <Text>{t('admin.realm-keys.kek.body')}</Text>
        <Text>
          <code className="font-mono break-all">{KEK_COMMAND}</code>
        </Text>
        <p>
          <Link href={KEK_GUIDE}>{t('admin.realm-keys.kek.guide')}</Link>
        </p>
      </section>
    </>
  );
}

/** One purpose: what its keys are for, its next planned rotations, and its keys, the active first. */
function PurposeSection({
  purpose,
  view,
}: {
  readonly purpose: AdminSchemas.AdminKeyPurpose;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const rotationText = useRotationText();
  const headingId = `keys-${purpose.purpose}-heading`;
  return (
    <section
      aria-labelledby={headingId}
      className="flex flex-col gap-3"
      data-purpose={purpose.purpose}
    >
      <Heading level={2} id={headingId}>
        <span className="font-mono break-all">{purpose.purpose}</span>
      </Heading>
      <Text>{purpose.description}</Text>
      <Text size="sm" tone="muted">
        {purpose.published
          ? t('admin.realm-keys.purpose.published')
          : t('admin.realm-keys.purpose.unpublished')}
      </Text>
      {!purpose.automaticRotation ? (
        <Text size="sm" tone="muted">
          {t('admin.realm-keys.rotation.none')}
        </Text>
      ) : purpose.rotations.length === 0 ? (
        <Text size="sm" tone="muted">
          {t('admin.realm-keys.rotation.no-active')}
        </Text>
      ) : (
        purpose.rotations.map((plan) => (
          <Text
            key={plan.activeKids.join(' ')}
            size="sm"
            className="wrap-anywhere"
            data-rotation={plan.nextKids.length === 0 ? 'planned' : 'waiting'}
          >
            {rotationText(plan)}
          </Text>
        ))
      )}
      <ul className="flex flex-col gap-3" aria-labelledby={headingId}>
        {purpose.keys.map((key) => (
          <KeyItem key={key.kid} item={key} view={view} />
        ))}
      </ul>
    </section>
  );
}

/** One key of the list: its kid, a link to its page, its algorithm and state, and its dates. */
function KeyItem({
  item,
  view,
}: {
  readonly item: RealmKey;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const keyStatus = useKeyStatus();
  return (
    <li
      className="border-border flex min-w-0 flex-col gap-1 border-b pb-3"
      data-key={item.kid}
      data-status={item.status}
    >
      <a
        href={usersHref(view, keyPath(item.kid))}
        className="text-primary-text font-mono break-all underline underline-offset-4"
      >
        {item.kid}
      </a>
      <Text as="span" size="sm">
        {t('admin.realm-keys.key.summary', {
          algorithm: item.algorithm,
          state: keyStatus(item.status).name,
        })}
      </Text>
      {item.owner === null ? null : (
        <Text as="span" size="sm" tone="muted" className="break-all">
          {t('admin.realm-keys.key.owner', { owner: item.owner })}
        </Text>
      )}
      <Text as="span" size="sm" tone="muted">
        {t('admin.realm-keys.key.created', { time: time(item.createdAt) })}
      </Text>
      {item.status === 'next' && item.publishAt !== null ? (
        <Text as="span" size="sm" tone="muted">
          {t('admin.realm-keys.key.published', { time: time(item.publishAt) })}
        </Text>
      ) : null}
      {item.status !== 'next' && item.activateAt !== null ? (
        <Text as="span" size="sm" tone="muted">
          {t('admin.realm-keys.key.active-from', {
            time: time(item.activateAt),
          })}
        </Text>
      ) : null}
      {item.status === 'retired' && item.retireAt !== null ? (
        <Text as="span" size="sm" tone="muted">
          {item.unpublishAt === null
            ? t('admin.realm-keys.key.retired', { time: time(item.retireAt) })
            : t('admin.realm-keys.key.retired-until', {
                time: time(item.retireAt),
                until: time(item.unpublishAt),
              })}
        </Text>
      ) : null}
      {item.compromisedAt === null ? null : (
        <Text as="span" size="sm" tone="muted">
          {t('admin.realm-keys.key.compromised', {
            time: time(item.compromisedAt),
          })}
        </Text>
      )}
    </li>
  );
}

/** One key's page, in the console's shell. */
export function KeyPage({
  data,
  view,
}: {
  readonly data: KeyView;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  return (
    <ConsoleShell view={view} current="keys">
      <div className="flex flex-col gap-6">
        <p>
          <Link href={usersHref(view, '/keys')}>
            {t('admin.realm-keys.back')}
          </Link>
        </p>
        {data.kind === 'shown' ? (
          <KeyScreen data={data} view={view} />
        ) : data.kind === 'not-found' ? (
          <section
            aria-labelledby="key-heading"
            className="flex flex-col gap-3"
          >
            <ScreenHeading
              id="key-heading"
              heading={t('admin.realm-keys.not-found.heading')}
              body={t('admin.realm-keys.not-found.body', {
                realm: view.selected.name,
              })}
            />
          </section>
        ) : (
          <section
            aria-labelledby="key-heading"
            className="flex flex-col gap-3"
          >
            <Heading level={1} id="key-heading">
              {t('admin.realm-keys.key.title')}
            </Heading>
            <ListFailureNotice
              failure={data}
              refused={t('admin.realm-keys.refused')}
            />
          </section>
        )}
      </div>
    </ConsoleShell>
  );
}

type ShownKey = Extract<KeyView, { readonly kind: 'shown' }>;

interface KeyReview {
  readonly heading: string;
  readonly change: ProposedChange;
  readonly done: KeyDone;
  readonly note: string;
}

/** The id of the sign-out a retirement started, from the admin API's answer. */
function startedSignOut(result: DoneResult): string | null {
  const answer = result.data as Partial<AdminSchemas.AdminKeyRetirement> | null;
  return answer?.sessionRevocation?.id ?? null;
}

/** A refusal the page explains: the key moved meanwhile, or the server that answered holds no keys. */
export type KeyRefusal = 'moved' | 'no-signer';

/**
 * What a refused change means for the page, or `null` when the review's own
 * words say it. A process of the admin role without the signer answers a
 * rotation and a retirement with 503, and leaves the approval unused.
 */
export function keyRefusalOf(
  result: Pick<RefusedResult, 'status'>
): KeyRefusal | null {
  if (result.status === 412) return 'moved';
  if (result.status === 503) return 'no-signer';
  return null;
}

function KeyScreen({
  data,
  view,
}: {
  readonly data: ShownKey;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const { key: held, etag } = data;
  const [review, setReview] = useState<KeyReview | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [refusal, setRefusal] = useState<KeyRefusal | null>(null);
  // The review takes the focus when it opens.
  const reviewRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (review !== null) reviewRef.current?.focus();
  }, [review]);
  const locked = review !== null || etag === null || refusal === 'moved';
  const path = { realmId: data.realm.id, kid: held.kid };

  const done = useCallback(
    (result: DoneResult) => {
      if (review === null) return;
      const signOut = review.done === 'retired' ? startedSignOut(result) : null;
      window.location.assign(
        usersHref(view, keyPath(held.kid), {
          done: review.done,
          ...(signOut === null ? {} : { revocation: signOut }),
        })
      );
    },
    [review, view, held.kid]
  );

  const refused = useCallback((result: RefusedResult) => {
    const found = keyRefusalOf(result);
    if (found === null) return;
    setRefusal(found);
    // The version the review names is gone: only a new page load has the next one.
    if (found === 'moved') setReview(null);
  }, []);

  const reviewRotation = () => {
    setRefusal(null);
    setReview({
      heading: t('admin.realm-keys.rotate.review'),
      done: 'rotated',
      note: t('admin.realm-keys.rotate.effect'),
      change: describedChange(
        'keys.rotate',
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        [
          {
            path: 'next',
            label: t('admin.realm-keys.diff.next'),
            before: null,
            after: t('admin.realm-keys.diff.next-published'),
            direction: 'neutral',
          },
          {
            path: 'takesOver',
            label: t('admin.realm-keys.diff.takes-over'),
            before: held.rotation === null ? null : time(held.rotation.signsAt),
            after: t('admin.realm-keys.diff.after-window'),
            direction: 'neutral',
          },
        ]
      ),
    });
  };

  const reviewRetirement = () => {
    setConfirming(false);
    const impact = held.retirement;
    if (impact === null) return;
    setRefusal(null);
    const fields: DescribedField[] = [
      {
        path: 'tokens',
        label: t('admin.realm-keys.diff.tokens', {
          kids: kidsText(impact.kids),
        }),
        before: t('admin.realm-keys.diff.accepted'),
        after: t('admin.realm-keys.diff.refused'),
        direction: 'tightening',
      },
      {
        path: 'sessions',
        label: t('admin.realm-keys.impact.sessions'),
        before: String(impact.sessions),
        after: '0',
        direction: 'tightening',
      },
      {
        path: 'refreshFamilies',
        label: t('admin.realm-keys.impact.refresh'),
        before: String(impact.refreshFamilies),
        after: '0',
        direction: 'tightening',
      },
      ...(impact.replaced
        ? [
            {
              path: 'replacement',
              label: t('admin.realm-keys.impact.replacement'),
              before: kidsText(impact.kids),
              after: t('admin.realm-keys.diff.new-key'),
              direction: 'neutral' as const,
            },
          ]
        : []),
    ];
    setReview({
      heading: t('admin.realm-keys.retire.review'),
      done: 'retired',
      note: t('admin.realm-keys.retire.effect'),
      change: describedChange(
        'keys.retire',
        { path, headers: { 'if-match': etag ?? '' } },
        data.security,
        fields
      ),
    });
  };

  return (
    <section aria-labelledby="key-heading" className="flex flex-col gap-6">
      <ScreenHeading
        id="key-heading"
        heading={held.kid}
        body={t('admin.realm-keys.key.body', { realm: data.realm.name })}
        className="break-all"
      />
      {data.done === null ? null : (
        <KeyDoneNotice
          done={data.done}
          revocationId={data.revocationId}
          view={view}
        />
      )}
      {refusal === 'moved' ? (
        <Alert variant="warning">
          {t('admin.realm-keys.moved')}{' '}
          <a href={usersHref(view, keyPath(held.kid))}>
            {t('admin.users.moved-action')}
          </a>
        </Alert>
      ) : refusal === 'no-signer' ? (
        <Alert variant="warning">
          {t('admin.realm-keys.no-signer')}{' '}
          <a href={KEYS_GUIDE}>{t('admin.realm-keys.no-signer-guide')}</a>
        </Alert>
      ) : etag === null ? (
        <Alert variant="warning">{t('admin.realm-keys.stale')}</Alert>
      ) : null}
      {review === null ? null : (
        <div ref={reviewRef} tabIndex={-1} className="outline-none">
          <ChangeReview
            heading={review.heading}
            change={review.change}
            csrf={view.csrf}
            onCancel={() => setReview(null)}
            onDone={done}
            onRefused={refused}
          >
            <Text>{review.note}</Text>
          </ChangeReview>
        </div>
      )}
      <KeyFacts held={held} />
      <RotationSection held={held} locked={locked} onRotate={reviewRotation} />
      <RetirementSection
        held={held}
        locked={locked}
        onRetire={() => setConfirming(true)}
      />
      {confirming ? (
        <ConfirmDialog
          title={t('admin.realm-keys.retire.confirm-title', {
            realm: data.realm.name,
          })}
          phrase={data.realm.name}
          confirmLabel={t('admin.realm-keys.retire.confirm')}
          onConfirm={reviewRetirement}
          onCancel={() => setConfirming(false)}
        >
          <p className="wrap-anywhere">
            {t('admin.realm-keys.retire.confirm-key', { kid: held.kid })}
          </p>
          <p>{t('admin.realm-keys.retire.effect')}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** What the key is: its algorithm, purpose, state and every date it holds. */
function KeyFacts({
  held,
}: {
  readonly held: AdminSchemas.AdminRealmKeyDetail;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const state = useKeyStatus()(held.status);
  const date = (
    key: string,
    label: string,
    value: string | null
  ): KeyValueListProps['items'] =>
    value === null ? [] : [{ key, label, value: time(value) }];
  return (
    <section
      aria-labelledby="key-details-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="key-details-heading">
        {t('admin.realm-keys.details')}
      </Heading>
      <Text>{state.explanation}</Text>
      <KeyValueList
        aria-labelledby="key-details-heading"
        items={[
          {
            key: 'kid',
            label: t('admin.realm-keys.field.kid'),
            value: held.kid,
            mono: true,
          },
          {
            key: 'state',
            label: t('admin.realm-keys.field.state'),
            value: state.name,
          },
          {
            key: 'purpose',
            label: t('admin.realm-keys.field.purpose'),
            value: held.purpose,
            mono: true,
          },
          {
            key: 'algorithm',
            label: t('admin.realm-keys.field.algorithm'),
            value: held.algorithm,
            mono: true,
          },
          ...(held.setId === null
            ? []
            : [
                {
                  key: 'set',
                  label: t('admin.realm-keys.field.set'),
                  value: held.setId,
                  mono: true,
                },
              ]),
          ...(held.owner === null
            ? []
            : [
                {
                  key: 'owner',
                  label: t('admin.realm-keys.field.owner'),
                  value: held.owner,
                  mono: true,
                },
              ]),
          ...date(
            'created',
            t('admin.realm-keys.field.created'),
            held.createdAt
          ),
          ...date(
            'published',
            t('admin.realm-keys.field.published'),
            held.publishAt
          ),
          ...date(
            'active',
            t('admin.realm-keys.field.active'),
            held.activateAt
          ),
          ...date(
            'retired',
            t('admin.realm-keys.field.retired'),
            held.retireAt
          ),
          ...date(
            'leaves',
            t('admin.realm-keys.field.leaves'),
            held.unpublishAt
          ),
          ...date(
            'compromised',
            t('admin.realm-keys.field.compromised'),
            held.compromisedAt
          ),
        ]}
      />
    </section>
  );
}

/** The key's next planned rotation, and the rotation before it is due. */
function RotationSection({
  held,
  locked,
  onRotate,
}: {
  readonly held: AdminSchemas.AdminRealmKeyDetail;
  readonly locked: boolean;
  readonly onRotate: () => void;
}) {
  const { t } = useTranslator();
  const rotationText = useRotationText();
  const waits = held.rotation !== null && held.rotation.nextKids.length > 0;
  return (
    <section
      aria-labelledby="key-rotation-heading"
      className="flex flex-col gap-3"
    >
      <Heading level={2} id="key-rotation-heading">
        {t('admin.realm-keys.rotate.heading')}
      </Heading>
      {held.rotation === null ? null : (
        <Text className="wrap-anywhere">{rotationText(held.rotation)}</Text>
      )}
      {!held.rotatable ? (
        <Text>
          {held.status === 'active'
            ? t('admin.realm-keys.rotate.unscheduled')
            : t('admin.realm-keys.rotate.not-active')}
        </Text>
      ) : waits ? (
        <Text>{t('admin.realm-keys.rotate.waiting')}</Text>
      ) : (
        <>
          <Text>{t('admin.realm-keys.rotate.effect')}</Text>
          <div>
            <Button
              type="button"
              variant="outline"
              disabled={locked}
              onClick={onRotate}
            >
              {t('admin.realm-keys.rotate.open')}
            </Button>
          </div>
        </>
      )}
    </section>
  );
}

/** The emergency retirement: what it would end now, and its start. */
function RetirementSection({
  held,
  locked,
  onRetire,
}: {
  readonly held: AdminSchemas.AdminRealmKeyDetail;
  readonly locked: boolean;
  readonly onRetire: () => void;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const impact = held.retirement;
  return (
    <section
      aria-labelledby="key-retirement-heading"
      className="flex flex-col gap-3"
      data-retirement={impact === null ? 'none' : 'offered'}
    >
      <Heading level={2} id="key-retirement-heading">
        {t('admin.realm-keys.retire.heading')}
      </Heading>
      {impact === null ? (
        <Text>
          {held.status === 'compromised'
            ? t('admin.realm-keys.retire.already')
            : t('admin.realm-keys.retire.not-offered')}
        </Text>
      ) : (
        <>
          <Text>{t('admin.realm-keys.retire.effect')}</Text>
          <KeyValueList
            aria-label={t('admin.realm-keys.impact.label')}
            items={[
              {
                key: 'kids',
                label: t('admin.realm-keys.impact.kids'),
                value: kidsText(impact.kids),
                mono: true,
              },
              {
                key: 'since',
                label: t('admin.realm-keys.impact.since'),
                value:
                  impact.signedSince === null
                    ? t('admin.realm-keys.impact.never')
                    : time(impact.signedSince),
              },
              {
                key: 'sessions',
                label: t('admin.realm-keys.impact.sessions'),
                value: String(impact.sessions),
              },
              {
                key: 'refresh',
                label: t('admin.realm-keys.impact.refresh'),
                value: String(impact.refreshFamilies),
              },
              {
                key: 'replacement',
                label: t('admin.realm-keys.impact.replacement'),
                value: impact.replaced
                  ? t('admin.realm-keys.impact.replaced')
                  : t('admin.realm-keys.impact.not-replaced'),
              },
            ]}
          />
          <div>
            <Button
              type="button"
              variant="destructive"
              disabled={locked}
              onClick={onRetire}
            >
              {t('admin.realm-keys.retire.open')}
            </Button>
          </div>
        </>
      )}
    </section>
  );
}

/** What the change before this page load did. Each key is written out, so the catalog check reads it. */
function KeyDoneNotice({
  done,
  revocationId,
  view,
}: {
  readonly done: KeyDone;
  readonly revocationId: string | null;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  switch (done) {
    case 'rotated':
      return (
        <ChangeOutcome>{t('admin.realm-keys.done.rotated')}</ChangeOutcome>
      );
    case 'retired':
      return (
        <ChangeOutcome>
          {t('admin.realm-keys.done.retired')}
          {revocationId === null ? null : (
            <>
              {' '}
              <a
                href={usersHref(view, '/sessions', {
                  revocation: revocationId,
                })}
              >
                {t('admin.realm-keys.done.sign-out')}
              </a>
            </>
          )}
        </ChangeOutcome>
      );
  }
}
