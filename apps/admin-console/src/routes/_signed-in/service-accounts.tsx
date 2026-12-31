import type { AdminSchemas } from '@qauth-labs/admin';
import {
  Alert,
  Button,
  Card,
  Heading,
  Input,
  KeyValueList,
  Label,
  Text,
} from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import {
  type ChangeEvent,
  type ReactNode,
  useCallback,
  useId,
  useState,
} from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  type DoneResult,
  type GrantChoice,
  GrantFields,
  grantRequestOf,
  ListFailureNotice,
  NativeSelect,
  type ProposedChange,
  roleName,
  ScreenHeading,
  useGrantTarget,
  useUtcTime,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { publicKeysOf } from '../../components/public-keys';
import { samePolicyValue } from '../../components/realm-policy';
import { previewOperation } from '../../components/step-up';
import {
  loadServiceAccounts,
  type ServiceAccountRow,
  type ServiceAccountsView,
  type WorkloadIssuer,
} from '../../server/administration';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const serviceAccounts = createServerOnlyFn(loadServiceAccounts);

/** A service account's name, as the admin API takes it. */
const NAME_PATTERN = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
/** The longest service account name. */
const NAME_MAX_LENGTH = 64;
/** The largest key set the page reads from a file. */
const MAX_JWKS_BYTES = 64 * 1024;
/** The setting the workload issuers are, in the realm policy. */
const WORKLOAD_ISSUERS_PATH = 'admin.workloadIssuers';

/**
 * The service accounts page, `/service-accounts` (#679), for an
 * operator-realm admin, as service accounts live in the operator realm: each
 * service account with its client and its admin grants, which an admin adds
 * with its public keys (pasted, uploaded as a JWKS file, or a JWKS URL),
 * disables, enables, deletes and grants a role; and the trusted workload
 * issuers whose CI tokens a service account exchanges for an admin token
 * (#526). Each change shows its diff and runs through the step-up, with an
 * approval; the workload issuers' diff is the admin API's own preview.
 */
export const Route = createFileRoute('/_signed-in/service-accounts')({
  loader: () => serviceAccounts(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.service-accounts.title')
          ),
        },
      ],
    };
  },
  component: ServiceAccountsPage,
});

function ServiceAccountsPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="service-accounts">
      <section
        aria-labelledby="service-accounts-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="service-accounts-heading"
          heading={t('admin.service-accounts.heading')}
          body={t('admin.service-accounts.body')}
        />
        {data.kind === 'shown' ? (
          <ServiceAccountsScreen data={data} view={view} />
        ) : data.kind === 'operator-only' ? (
          <Alert variant="info">
            {t('admin.service-accounts.operator-only')}
          </Alert>
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.service-accounts.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

type Editing =
  | { readonly kind: 'create' }
  | { readonly kind: 'grant'; readonly account: ServiceAccountRow }
  | { readonly kind: 'issuer' }
  | {
      readonly kind: 'review';
      readonly heading: string;
      readonly change: ProposedChange;
      readonly apply: (result: DoneResult) => string;
    };

function ServiceAccountsScreen({
  data,
  view,
}: {
  readonly data: Extract<ServiceAccountsView, { readonly kind: 'shown' }>;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const time = useUtcTime();
  const targetOf = useGrantTarget(view);
  const realmId = data.realm.id;
  const [accounts, setAccounts] = useState<readonly ServiceAccountRow[]>(
    data.serviceAccounts
  );
  const [issuers, setIssuers] = useState<readonly WorkloadIssuer[] | null>(
    data.workloadIssuers
  );
  const [editing, setEditing] = useState<Editing | null>(null);
  const [outcome, setOutcome] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  // While a preview is on its way, nothing else may start: its answer opens the review.
  const [previewing, setPreviewing] = useState(false);
  const busy = editing !== null || previewing;
  const listId = useId();

  const begin = (next: Editing | null) => {
    setOutcome(null);
    setPreviewError(null);
    setEditing(next);
  };
  const done = useCallback(
    (result: DoneResult) => {
      if (editing?.kind !== 'review') return;
      setOutcome(editing.apply(result));
      setEditing(null);
    },
    [editing]
  );
  const grantText = (grant: AdminSchemas.AdminGrant) =>
    t('admin.admins.grant-text', {
      role: roleName(grant.role),
      target: targetOf(grant.targetRealmId),
    });
  const updated = (result: DoneResult) => {
    const account = result.data as AdminSchemas.AdminServiceAccount;
    setAccounts((current) =>
      current.map((entry) =>
        entry.id === account.id ? { ...account, grants: entry.grants } : entry
      )
    );
  };
  const enabledText = (enabled: boolean) =>
    enabled
      ? t('admin.service-accounts.enabled')
      : t('admin.service-accounts.disabled');

  const reviewCreate = (request: ServiceAccountRequest) => {
    begin({
      kind: 'review',
      heading: t('admin.service-accounts.create.review'),
      change: describedChange(
        'serviceAccounts.create',
        { path: { realmId }, body: request.body },
        data.security,
        [
          {
            path: 'name',
            label: t('admin.service-accounts.field.name'),
            before: null,
            after: request.body.name,
            direction: 'neutral',
          },
          {
            path: 'client_id',
            label: t('admin.service-accounts.field.client-id'),
            before: null,
            after: request.body.client_id,
            direction: 'neutral',
          },
          {
            path: 'keys',
            label: t('admin.service-accounts.field.keys'),
            before: null,
            after: request.keysText,
            direction: 'loosening',
          },
        ]
      ),
      apply: (result) => {
        const account = result.data as AdminSchemas.AdminServiceAccount;
        setAccounts((current) => [...current, { ...account, grants: [] }]);
        return t('admin.service-accounts.created', {
          serviceAccount: account.name,
        });
      },
    });
  };

  const reviewGrant = (account: ServiceAccountRow, choice: GrantChoice) => {
    const held = (account.grants ?? []).map(grantText);
    begin({
      kind: 'review',
      heading: t('admin.service-accounts.grant.review', {
        serviceAccount: account.name,
      }),
      change: describedChange(
        'adminGrants.create',
        {
          // A service account's grants are on its account, which `userId` names.
          path: { realmId, accountId: account.userId },
          headers: { 'if-match': '*' },
          body: grantRequestOf(choice, realmId),
        },
        data.security,
        [
          {
            path: 'grants',
            label: t('admin.service-accounts.field.grants', {
              serviceAccount: account.name,
            }),
            before: held,
            after: [
              ...held,
              t('admin.admins.grant-text', {
                role: choice.roleName,
                target: targetOf(choice.targetRealmId),
              }),
            ],
            direction: 'loosening',
          },
        ]
      ),
      apply: (result) => {
        const admin = result.data as AdminSchemas.AdminAccount;
        setAccounts((current) =>
          current.map((entry) =>
            entry.id === account.id ? { ...entry, grants: admin.grants } : entry
          )
        );
        return t('admin.service-accounts.granted', {
          serviceAccount: account.name,
        });
      },
    });
  };

  const reviewState = (account: ServiceAccountRow) => {
    const disable = account.enabled;
    begin({
      kind: 'review',
      heading: disable
        ? t('admin.service-accounts.disable.review', {
            serviceAccount: account.name,
          })
        : t('admin.service-accounts.enable.review', {
            serviceAccount: account.name,
          }),
      change: describedChange(
        disable ? 'serviceAccounts.disable' : 'serviceAccounts.enable',
        {
          path: { realmId, serviceAccountId: account.id },
          headers: { 'if-match': '*' },
        },
        data.security,
        [
          {
            path: 'enabled',
            label: t('admin.service-accounts.field.state'),
            before: enabledText(account.enabled),
            after: enabledText(!disable),
            direction: disable ? 'tightening' : 'loosening',
          },
        ]
      ),
      apply: (result) => {
        updated(result);
        return disable
          ? t('admin.service-accounts.disabled-done', {
              serviceAccount: account.name,
            })
          : t('admin.service-accounts.enabled-done', {
              serviceAccount: account.name,
            });
      },
    });
  };

  const reviewDelete = (account: ServiceAccountRow) => {
    begin({
      kind: 'review',
      heading: t('admin.service-accounts.delete.review', {
        serviceAccount: account.name,
      }),
      change: describedChange(
        'serviceAccounts.delete',
        {
          path: { realmId, serviceAccountId: account.id },
          headers: { 'if-match': '*' },
        },
        data.security,
        [
          {
            path: 'serviceAccount',
            label: t('admin.service-accounts.field.service-account'),
            before: account.name,
            after: null,
            direction: 'tightening',
          },
        ]
      ),
      apply: () => {
        setAccounts((current) =>
          current.filter((entry) => entry.id !== account.id)
        );
        return t('admin.service-accounts.deleted', {
          serviceAccount: account.name,
        });
      },
    });
  };

  /** Preview the workload issuers as `next`, then review the admin API's diff of it. */
  const reviewIssuers = async (
    next: readonly WorkloadIssuer[],
    heading: string
  ) => {
    setPreviewError(null);
    setOutcome(null);
    const request = {
      path: { realmId },
      body: { admin: { workloadIssuers: [...next] } },
    };
    setPreviewing(true);
    const answer = await previewOperation(
      { operation: 'realms.policies.update', request },
      {
        csrf: view.csrf,
        returnTo: `${window.location.pathname}${window.location.search}`,
      }
    ).finally(() => setPreviewing(false));
    if (answer === undefined) {
      setPreviewError(t('admin.step-up.lost'));
      return;
    }
    if (answer.kind === 'signedOut') {
      setPreviewError(t('admin.step-up.signed-out'));
      return;
    }
    if (answer.kind === 'signInAgain') {
      window.location.assign(answer.url);
      return;
    }
    if (answer.kind === 'refused') {
      setPreviewError(t('admin.step-up.refused', { errorCode: answer.code }));
      return;
    }
    const { preview } = answer;
    // The preview read the list as it is stored now; with no change of it, that is already `next`.
    // `next` was made from the list this page shows: where another admin changed the stored one
    // since, saving it would undo their change, so the page says so, and reviews nothing.
    const change = preview.changes.find(
      ({ path }) => path === WORKLOAD_ISSUERS_PATH
    );
    const stored = change === undefined ? next : change.before;
    if (!samePolicyValue(stored, issuers)) {
      setPreviewError(t('admin.service-accounts.issuers.moved'));
      return;
    }
    begin({
      kind: 'review',
      heading,
      change: {
        operation: 'realms.policies.update',
        // The save names the ETag the preview read: a realm changed since is refused, not overwritten.
        request: { ...request, headers: { 'if-match': preview.etag } },
        preview,
        labels: {
          [WORKLOAD_ISSUERS_PATH]: t('admin.service-accounts.issuers.heading'),
        },
      },
      apply: () => {
        setIssuers(next);
        return t('admin.service-accounts.issuers.saved');
      },
    });
  };

  return (
    <>
      {outcome === null ? null : <ChangeOutcome>{outcome}</ChangeOutcome>}
      {previewError === null ? null : (
        <Alert variant="error">{previewError}</Alert>
      )}
      {editing?.kind === 'review' ? (
        <ChangeReview
          heading={editing.heading}
          change={editing.change}
          csrf={view.csrf}
          onCancel={() => setEditing(null)}
          onDone={done}
        />
      ) : null}
      {editing?.kind === 'create' ? (
        <ServiceAccountForm
          onReview={reviewCreate}
          onCancel={() => setEditing(null)}
        />
      ) : null}
      {editing?.kind === 'grant' ? (
        <section
          aria-labelledby="service-account-grant-heading"
          className="rounded-surface border-border flex flex-col gap-4 border p-4"
        >
          <Heading level={2} id="service-account-grant-heading">
            {t('admin.service-accounts.grant.heading', {
              serviceAccount: editing.account.name,
            })}
          </Heading>
          <GrantFields
            view={view}
            customRoles={data.customRoles}
            onReview={(choice) => reviewGrant(editing.account, choice)}
            onCancel={() => setEditing(null)}
            reviewLabel={t('admin.administration.review')}
          />
        </section>
      ) : null}
      {editing?.kind === 'issuer' && issuers !== null ? (
        <WorkloadIssuerForm
          accounts={accounts}
          previewing={previewing}
          onCancel={() => setEditing(null)}
          onReview={(issuer) =>
            void reviewIssuers(
              [...issuers, issuer],
              t('admin.service-accounts.issuers.add-review')
            )
          }
        />
      ) : null}

      <section aria-labelledby={listId} className="flex flex-col gap-3">
        <Heading level={2} id={listId}>
          {t('admin.service-accounts.list')}
        </Heading>
        {editing === null ? (
          <div>
            <Button
              type="button"
              disabled={previewing}
              onClick={() => begin({ kind: 'create' })}
            >
              {t('admin.service-accounts.create.open')}
            </Button>
          </div>
        ) : null}
        {accounts.length === 0 ? (
          <Text>{t('admin.service-accounts.none')}</Text>
        ) : (
          <ul className="flex flex-col gap-3">
            {accounts.map((account) => {
              const headingId = `${listId}-${account.id}`;
              return (
                <li key={account.id}>
                  <Card
                    className="flex flex-col gap-3 p-4"
                    data-service-account={account.name}
                  >
                    <Heading
                      level={3}
                      id={headingId}
                      className="font-mono text-base break-all"
                    >
                      {account.name}
                    </Heading>
                    <KeyValueList
                      aria-labelledby={headingId}
                      items={[
                        {
                          key: 'client_id',
                          label: t('admin.service-accounts.field.client-id'),
                          value: account.client_id,
                          mono: true,
                        },
                        {
                          key: 'state',
                          label: t('admin.service-accounts.field.state'),
                          value: enabledText(account.enabled),
                        },
                        {
                          key: 'created',
                          label: t('admin.service-accounts.field.created'),
                          value: time(account.createdAt),
                        },
                        {
                          key: 'grants',
                          label: t('admin.service-accounts.field.roles'),
                          value:
                            account.grants === null
                              ? t('admin.service-accounts.grants-unknown')
                              : account.grants.length === 0
                                ? t('admin.service-accounts.no-grants')
                                : account.grants.map(grantText).join('; '),
                        },
                      ]}
                    />
                    <div className="flex flex-wrap gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        aria-label={t('admin.service-accounts.grant.label', {
                          serviceAccount: account.name,
                        })}
                        onClick={() => begin({ kind: 'grant', account })}
                      >
                        {t('admin.admins.grant.open')}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        aria-label={
                          account.enabled
                            ? t('admin.service-accounts.disable.label', {
                                serviceAccount: account.name,
                              })
                            : t('admin.service-accounts.enable.label', {
                                serviceAccount: account.name,
                              })
                        }
                        onClick={() => reviewState(account)}
                      >
                        {account.enabled
                          ? t('admin.service-accounts.disable.open')
                          : t('admin.service-accounts.enable.open')}
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        aria-label={t('admin.service-accounts.delete.label', {
                          serviceAccount: account.name,
                        })}
                        onClick={() => reviewDelete(account)}
                      >
                        {t('admin.service-accounts.delete.open')}
                      </Button>
                    </div>
                  </Card>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <WorkloadIssuers
        issuers={issuers}
        busy={busy}
        onAdd={() => begin({ kind: 'issuer' })}
        onRemove={(index) => {
          if (issuers === null) return;
          void reviewIssuers(
            issuers.filter((_issuer, at) => at !== index),
            t('admin.service-accounts.issuers.remove-review')
          );
        }}
      />
    </>
  );
}

/** A service account to create: the request, and its keys as the diff says them. */
interface ServiceAccountRequest {
  readonly body: {
    readonly name: string;
    readonly client_id: string;
    readonly jwks?: { readonly keys: readonly Record<string, unknown>[] };
    readonly jwksUri?: string;
  };
  readonly keysText: string;
}

/** The form of a new service account: its name, its client_id, and its public keys. */
function ServiceAccountForm({
  onReview,
  onCancel,
}: {
  readonly onReview: (request: ServiceAccountRequest) => void;
  readonly onCancel: () => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const nameId = useId();
  const clientId = useId();
  const keysId = useId();
  const fileId = useId();
  const uriId = useId();
  const [name, setName] = useState('');
  const [client, setClient] = useState('');
  const [source, setSource] = useState<'jwks' | 'uri'>('jwks');
  const [jwks, setJwks] = useState('');
  const [uri, setUri] = useState('');
  const [errors, setErrors] = useState<Readonly<Record<string, string>>>({});

  const upload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (file === undefined) return;
    if (file.size > MAX_JWKS_BYTES) {
      setErrors((current) => ({
        ...current,
        keys: t('admin.service-accounts.keys.too-large'),
      }));
      return;
    }
    setJwks(await file.text());
  };

  const review = () => {
    const found: Record<string, string> = {};
    if (!NAME_PATTERN.test(name) || name.length > NAME_MAX_LENGTH) {
      found['name'] = t('admin.service-accounts.name-invalid');
    }
    if (client.trim() === '' || client !== client.trim()) {
      found['client'] = t('admin.service-accounts.client-id-invalid');
    }
    let keys: ServiceAccountRequest['body']['jwks'];
    let keysText = '';
    if (source === 'jwks') {
      const checked = publicKeysOf(jwks);
      if ('problem' in checked) {
        found['keys'] =
          checked.problem === 'private'
            ? t('admin.service-accounts.keys.private')
            : checked.problem === 'empty'
              ? t('admin.service-accounts.keys.empty')
              : t('admin.service-accounts.keys.json');
      } else {
        keys = { keys: checked.keys };
        keysText = t('admin.service-accounts.keys.count', {
          count: checked.keys.length,
          kids: checked.keys
            .map((key) => (typeof key['kid'] === 'string' ? key['kid'] : '?'))
            .join(', '),
        });
      }
    } else if (!uri.startsWith('https://')) {
      found['uri'] = t('admin.service-accounts.keys.uri-invalid');
    } else {
      keysText = uri;
    }
    setErrors(found);
    if (Object.keys(found).length > 0) return;
    onReview({
      body: {
        name,
        client_id: client,
        ...(source === 'jwks' && keys !== undefined
          ? { jwks: keys }
          : { jwksUri: uri }),
      },
      keysText,
    });
  };

  const field = (
    id: string,
    label: string,
    error: string | undefined,
    help: string,
    input: ReactNode
  ) => (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      {input}
      <p
        id={`${id}-help`}
        className={
          error ? 'text-destructive text-sm' : 'text-muted-foreground text-sm'
        }
      >
        {error ?? help}
      </p>
    </div>
  );

  return (
    <section
      aria-labelledby={headingId}
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
    >
      <Heading level={2} id={headingId}>
        {t('admin.service-accounts.create.heading')}
      </Heading>
      <Text>{t('admin.service-accounts.create.body')}</Text>
      {field(
        nameId,
        t('admin.service-accounts.field.name'),
        errors['name'],
        t('admin.service-accounts.name-help'),
        <Input
          id={nameId}
          value={name}
          maxLength={NAME_MAX_LENGTH}
          autoComplete="off"
          spellCheck={false}
          aria-describedby={`${nameId}-help`}
          aria-invalid={errors['name'] === undefined ? undefined : true}
          onChange={(event) => setName(event.target.value)}
          className="max-w-80 font-mono"
        />
      )}
      {field(
        clientId,
        t('admin.service-accounts.field.client-id'),
        errors['client'],
        t('admin.service-accounts.client-id-help'),
        <Input
          id={clientId}
          value={client}
          autoComplete="off"
          spellCheck={false}
          aria-describedby={`${clientId}-help`}
          aria-invalid={errors['client'] === undefined ? undefined : true}
          onChange={(event) => setClient(event.target.value)}
          className="max-w-80 font-mono"
        />
      )}
      <NativeSelect
        label={t('admin.service-accounts.keys.source')}
        options={[
          {
            value: 'jwks',
            label: t('admin.service-accounts.keys.source-jwks'),
          },
          { value: 'uri', label: t('admin.service-accounts.keys.source-uri') },
        ]}
        value={source}
        onChange={(value) => setSource(value === 'uri' ? 'uri' : 'jwks')}
      />
      {source === 'jwks' ? (
        <>
          {field(
            keysId,
            t('admin.service-accounts.field.keys'),
            errors['keys'],
            t('admin.service-accounts.keys.help'),
            <textarea
              id={keysId}
              value={jwks}
              rows={6}
              spellCheck={false}
              aria-describedby={`${keysId}-help`}
              aria-invalid={errors['keys'] === undefined ? undefined : true}
              onChange={(event) => setJwks(event.target.value)}
              className="rounded-control border-input bg-background text-foreground w-full border p-2 font-mono text-sm"
            />
          )}
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={fileId}>
              {t('admin.service-accounts.keys.upload')}
            </Label>
            <input
              id={fileId}
              type="file"
              accept="application/json,.json,.jwks"
              onChange={(event) => void upload(event)}
              className="text-sm"
            />
          </div>
        </>
      ) : (
        field(
          uriId,
          t('admin.service-accounts.field.jwks-uri'),
          errors['uri'],
          t('admin.service-accounts.keys.uri-help'),
          <Input
            id={uriId}
            type="url"
            value={uri}
            autoComplete="off"
            spellCheck={false}
            aria-describedby={`${uriId}-help`}
            aria-invalid={errors['uri'] === undefined ? undefined : true}
            onChange={(event) => setUri(event.target.value)}
            className="font-mono"
          />
        )
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="button" onClick={review}>
          {t('admin.administration.review')}
        </Button>
        <Button type="button" variant="outline" onClick={onCancel}>
          {t('admin.administration.cancel')}
        </Button>
      </div>
    </section>
  );
}

/**
 * The operator realm's trusted workload issuers (`admin.workloadIssuers`,
 * #526): each CI issuer, the audience and subject its token must carry, and
 * the service account it acts as.
 */
function WorkloadIssuers({
  issuers,
  busy,
  onAdd,
  onRemove,
}: {
  readonly issuers: readonly WorkloadIssuer[] | null;
  readonly busy: boolean;
  readonly onAdd: () => void;
  readonly onRemove: (index: number) => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading level={2} id={headingId}>
        {t('admin.service-accounts.issuers.heading')}
      </Heading>
      <Text>{t('admin.service-accounts.issuers.body')}</Text>
      {issuers === null ? (
        <Alert variant="info">
          {t('admin.service-accounts.issuers.refused')}
        </Alert>
      ) : (
        <>
          {busy ? null : (
            <div>
              <Button type="button" onClick={onAdd}>
                {t('admin.service-accounts.issuers.add-open')}
              </Button>
            </div>
          )}
          {issuers.length === 0 ? (
            <Text>{t('admin.service-accounts.issuers.none')}</Text>
          ) : (
            <ul className="flex flex-col gap-3">
              {issuers.map((issuer, index) => (
                <li
                  key={`${issuer.issuer} ${issuer.audience} ${issuer.subject}`}
                >
                  <Card
                    className="flex flex-col gap-3 p-4"
                    data-workload-issuer={issuer.issuer}
                  >
                    <KeyValueList
                      aria-label={t('admin.service-accounts.issuers.entry', {
                        issuerUrl: issuer.issuer,
                      })}
                      items={[
                        {
                          key: 'issuer',
                          label: t('admin.service-accounts.issuers.issuer'),
                          value: issuer.issuer,
                          mono: true,
                        },
                        {
                          key: 'audience',
                          label: t('admin.service-accounts.issuers.audience'),
                          value: issuer.audience,
                          mono: true,
                        },
                        {
                          key: 'subject',
                          label: t('admin.service-accounts.issuers.subject'),
                          value: issuer.subject,
                          mono: true,
                        },
                        {
                          key: 'serviceAccount',
                          label: t(
                            'admin.service-accounts.issuers.service-account'
                          ),
                          value: issuer.serviceAccount,
                          mono: true,
                        },
                      ]}
                    />
                    <div>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        aria-label={t(
                          'admin.service-accounts.issuers.remove-label',
                          {
                            issuerUrl: issuer.issuer,
                            subject: issuer.subject,
                          }
                        )}
                        onClick={() => onRemove(index)}
                      >
                        {t('admin.service-accounts.issuers.remove-open')}
                      </Button>
                    </div>
                  </Card>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  );
}

/** The form of a new workload issuer: the admin API checks each field, and its preview says what fails. */
function WorkloadIssuerForm({
  accounts,
  previewing,
  onReview,
  onCancel,
}: {
  readonly accounts: readonly ServiceAccountRow[];
  /** Whether the preview of this entry is on its way: Review waits for it. */
  readonly previewing: boolean;
  readonly onReview: (issuer: WorkloadIssuer) => void;
  readonly onCancel: () => void;
}) {
  const { t } = useTranslator();
  const headingId = useId();
  const issuerId = useId();
  const audienceId = useId();
  const subjectId = useId();
  const [issuer, setIssuer] = useState('');
  const [audience, setAudience] = useState('');
  const [subject, setSubject] = useState('');
  const [serviceAccount, setServiceAccount] = useState<string>(
    accounts[0]?.name ?? ''
  );
  const [error, setError] = useState<string | undefined>();
  const review = () => {
    if (
      issuer === '' ||
      audience === '' ||
      subject === '' ||
      serviceAccount === ''
    ) {
      setError(t('admin.service-accounts.issuers.incomplete'));
      return;
    }
    setError(undefined);
    onReview({ issuer, audience, subject, serviceAccount });
  };
  const input = (
    id: string,
    label: string,
    help: string,
    value: string,
    set: (value: string) => void,
    type = 'text'
  ) => (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        type={type}
        value={value}
        autoComplete="off"
        spellCheck={false}
        aria-describedby={`${id}-help`}
        onChange={(event) => set(event.target.value)}
        className="font-mono"
      />
      <p id={`${id}-help`} className="text-muted-foreground text-sm">
        {help}
      </p>
    </div>
  );
  return (
    <section
      aria-labelledby={headingId}
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
    >
      <Heading level={2} id={headingId}>
        {t('admin.service-accounts.issuers.add-heading')}
      </Heading>
      {input(
        issuerId,
        t('admin.service-accounts.issuers.issuer'),
        t('admin.service-accounts.issuers.issuer-help'),
        issuer,
        setIssuer,
        'url'
      )}
      {input(
        audienceId,
        t('admin.service-accounts.issuers.audience'),
        t('admin.service-accounts.issuers.audience-help'),
        audience,
        setAudience
      )}
      {input(
        subjectId,
        t('admin.service-accounts.issuers.subject'),
        t('admin.service-accounts.issuers.subject-help'),
        subject,
        setSubject
      )}
      <NativeSelect
        label={t('admin.service-accounts.issuers.service-account')}
        options={accounts.map((account) => ({
          value: account.name,
          label: account.name,
        }))}
        value={serviceAccount}
        onChange={setServiceAccount}
      />
      {error === undefined ? null : (
        <p role="alert" className="text-destructive text-sm">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="button" loading={previewing} onClick={review}>
          {t('admin.administration.review')}
        </Button>
        <Button
          type="button"
          variant="outline"
          disabled={previewing}
          onClick={onCancel}
        >
          {t('admin.administration.cancel')}
        </Button>
      </div>
    </section>
  );
}
