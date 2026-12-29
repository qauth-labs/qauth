import { Alert, Button, Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import {
  type ChangeEvent,
  useCallback,
  useId,
  useMemo,
  useRef,
  useState,
} from 'react';

import {
  ListFailureNotice,
  NativeCheckbox,
  ScreenHeading,
} from '../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
  sectionHref,
} from '../../components/console-shell';
import {
  type EnvironmentOption,
  environmentOptionsOf,
  ImportIssues,
  ImportReview,
  planRealmImport,
} from '../../components/realm-file';
import { StepUpOutcome } from '../../components/step-up';
import type { ConsoleView } from '../../server/console-data';
import {
  type ImportPlan,
  type ImportSourceInput,
  loadRealmFileImport,
  type PlanResult,
  type PromotionView,
  type RealmFileImportView,
} from '../../server/realm-file';
import {
  PROMOTION_SOURCE,
  promotionHref,
  REALM_FILE_IMPORT_PATH,
  REALM_FILE_PATH,
} from '../../server/realm-file-path';
import { useConsoleView } from '../_signed-in';

const realmFileImport = createServerOnlyFn(loadRealmFileImport);

/** The largest file the page reads: the import route takes 1 MiB, the JSON around the file included. */
const MAX_FILE_BYTES = 1_000_000;

/**
 * The Review diff and import screen, `/realm-file/import` (#707, ADR-020
 * fork G, ADR-019 Decision 11): the admin picks a realm file, the page asks
 * the admin API for its dry run (`realms.imports.plan`) and shows the plan
 * (`ImportReview`): every change, which way it moves, its class and the
 * permissions it needs, deletions apart and only on a prune, and the secrets
 * to set after it. Apply runs the import through the step-up function, bound
 * to the plan's digest.
 *
 * With `?source=sandbox`, the screen promotes the realm's paired sandbox: the
 * plan is made on the server as the page loads, and every value that
 * describes the sandbox's environment (its ceiling, a client's environment,
 * an `http` or loopback redirect URI) is left out until the admin selects
 * it, one by one, in a form that plans the promotion again (`?select=`), so
 * the selection works without JavaScript.
 */
export const Route = createFileRoute('/_signed-in/realm-file_/import')({
  loader: () => realmFileImport(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    const data = matches.find(
      (match) => match.routeId === '/_signed-in/realm-file_/import'
    )?.loaderData as RealmFileImportView | undefined;
    const title =
      data?.promotion === null || data === undefined
        ? translator.t('admin.realm-file.import.title')
        : translator.t('admin.realm-file.promote.title');
    return { meta: [{ title: pageTitle(translator, title) }] };
  },
  component: RealmFileImportPage,
});

function RealmFileImportPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="realm-file">
      <section
        aria-labelledby="realm-import-heading"
        className="flex flex-col gap-6"
      >
        {data.promotion === null ? (
          <>
            <ScreenHeading
              id="realm-import-heading"
              heading={t('admin.realm-file.import.heading')}
              body={t('admin.realm-file.import.body', {
                realm: data.realm.name,
              })}
            />
            <FileImport view={view} />
          </>
        ) : (
          <>
            <ScreenHeading
              id="realm-import-heading"
              heading={t('admin.realm-file.promote.heading')}
              body={t('admin.realm-file.promote.body', {
                realm: data.realm.name,
              })}
            />
            <Promotion view={view} data={data} promotion={data.promotion} />
          </>
        )}
        <Text size="sm">
          <Link href={sectionHref(REALM_FILE_PATH, view)}>
            {t('admin.realm-file.back')}
          </Link>
        </Text>
      </section>
    </ConsoleShell>
  );
}

/** What the page's last dry run of a file answered. */
type FilePlanState =
  | { readonly kind: 'none' }
  | { readonly kind: 'planning' }
  /** The file is not JSON, or is too large to send. */
  | { readonly kind: 'unreadable'; readonly reason: 'json' | 'size' }
  | { readonly kind: 'lost' }
  | PlanResult;

/** A file's import: pick it, see its plan, apply it. */
function FileImport({ view }: { readonly view: ConsoleView }) {
  const { t } = useTranslator();
  const inputId = useId();
  const [file, setFile] = useState<Readonly<Record<string, unknown>> | null>(
    null
  );
  const [prune, setPrune] = useState(false);
  // The prune box as it stands now, which a file read before it changed plans with.
  const pruneNow = useRef(false);
  const [state, setState] = useState<FilePlanState>({ kind: 'none' });
  // An apply runs or waits for its approval: nothing plans again until it ends.
  const [applying, setApplying] = useState(false);
  // The last dry run asked: an answer to an earlier one, which a later pick or prune replaced, is
  // not shown.
  const latest = useRef(0);
  const source = useMemo<ImportSourceInput | null>(
    () => (file === null ? null : { file }),
    [file]
  );

  const plan = useCallback(
    async (content: Readonly<Record<string, unknown>>, withPrune: boolean) => {
      latest.current += 1;
      const asked = latest.current;
      setState({ kind: 'planning' });
      const answer = await planRealmImport(
        {
          realmId: view.selected.id,
          prune: withPrune,
          source: { file: content },
        },
        { csrf: view.csrf }
      );
      if (asked === latest.current) setState(answer ?? { kind: 'lost' });
    },
    [view.selected.id, view.csrf]
  );

  const pick = async (event: ChangeEvent<HTMLInputElement>) => {
    const picked = event.target.files?.[0];
    latest.current += 1;
    // A file picked after this one, while this one is read, replaces it.
    const picking = latest.current;
    setFile(null);
    if (picked === undefined) {
      setState({ kind: 'none' });
      return;
    }
    if (picked.size > MAX_FILE_BYTES) {
      setState({ kind: 'unreadable', reason: 'size' });
      return;
    }
    let content: unknown;
    try {
      const text = await picked.text();
      if (picking !== latest.current) return;
      content = JSON.parse(text);
    } catch {
      if (picking === latest.current)
        setState({ kind: 'unreadable', reason: 'json' });
      return;
    }
    if (
      typeof content !== 'object' ||
      content === null ||
      Array.isArray(content)
    ) {
      setState({ kind: 'unreadable', reason: 'json' });
      return;
    }
    const record = content as Readonly<Record<string, unknown>>;
    setFile(record);
    await plan(record, pruneNow.current);
  };

  const togglePrune = (on: boolean) => {
    setPrune(on);
    pruneNow.current = on;
    if (file !== null) void plan(file, on);
  };

  return (
    <div className="flex flex-col gap-6">
      <section
        aria-labelledby="realm-import-file-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="realm-import-file-heading">
          {t('admin.realm-file.file.heading')}
        </Heading>
        <div className="flex flex-col gap-1">
          <label
            htmlFor={inputId}
            className="text-foreground text-sm font-medium"
          >
            {t('admin.realm-file.file.label')}
          </label>
          <input
            id={inputId}
            type="file"
            accept="application/json,.json"
            onChange={(event) => {
              void pick(event);
            }}
            disabled={state.kind === 'planning' || applying}
            data-realm-file-input=""
            className="text-body file:rounded-control file:border-input file:bg-background file:text-foreground text-sm file:me-3 file:min-h-10 file:border file:px-3"
          />
          <p className="text-muted-foreground text-sm">
            {t('admin.realm-file.file.help')}
          </p>
        </div>
        <NativeCheckbox
          checked={prune}
          onChange={togglePrune}
          disabled={applying}
          description={t('admin.realm-file.prune.help')}
        >
          {t('admin.realm-file.prune.label')}
        </NativeCheckbox>
      </section>
      <FilePlan
        view={view}
        state={state}
        source={source}
        onPlanAgain={() => {
          if (file !== null) void plan(file, prune);
        }}
        onApplying={setApplying}
      />
    </div>
  );
}

/** What the file's dry run answered: its plan and Apply, or why there is none. */
function FilePlan({
  view,
  state,
  source,
  onPlanAgain,
  onApplying,
}: {
  readonly view: ConsoleView;
  readonly state: FilePlanState;
  readonly source: ImportSourceInput | null;
  readonly onPlanAgain: () => void;
  readonly onApplying: (applying: boolean) => void;
}) {
  const { t } = useTranslator();
  switch (state.kind) {
    case 'none':
      return null;
    case 'planning':
      return (
        <Alert variant="info" role="status">
          {t('admin.realm-file.planning')}
        </Alert>
      );
    case 'unreadable':
      return (
        <Alert variant="error">
          {state.reason === 'size'
            ? t('admin.realm-file.file.too-large')
            : t('admin.realm-file.file.not-json')}
        </Alert>
      );
    case 'lost':
      return <Alert variant="error">{t('admin.step-up.lost')}</Alert>;
    case 'invalid':
      return (
        <ImportIssues
          heading={t('admin.realm-file.invalid')}
          issues={state.issues}
          traceId={state.traceId}
        />
      );
    case 'plan':
      return source === null ? null : (
        <ImportReview
          key={state.plan.digest}
          view={view}
          plan={state.plan}
          source={source}
          onPlanAgain={onPlanAgain}
          onApplying={onApplying}
        />
      );
    default:
      return <StepUpOutcome result={state} />;
  }
}

/** The promotion of the realm's paired sandbox, as the page's load planned it. */
function Promotion({
  view,
  data,
  promotion,
}: {
  readonly view: ConsoleView;
  readonly data: RealmFileImportView;
  readonly promotion: PromotionView;
}) {
  const { t } = useTranslator();
  switch (promotion.kind) {
    case 'no-sandbox':
      return (
        <Alert variant="info">{t('admin.realm-file.promote.no-sandbox')}</Alert>
      );
    case 'refused':
    case 'failed':
      return (
        <ListFailureNotice
          failure={promotion}
          refused={t('admin.realm-file.promote.refused')}
        />
      );
    case 'invalid':
      return (
        <div className="flex flex-col gap-3">
          <ImportIssues
            heading={t('admin.realm-file.promote.invalid')}
            issues={promotion.issues}
            traceId={promotion.traceId}
          />
          <Text>
            <Link href={promotionHref(data.realm.id)}>
              {t('admin.realm-file.promote.restart')}
            </Link>
          </Text>
        </div>
      );
    case 'plan':
      return <PromotionPlan view={view} data={data} plan={promotion.plan} />;
  }
}

/** A planned promotion: the values to select, the plan, and Apply. */
function PromotionPlan({
  view,
  data,
  plan,
}: {
  readonly view: ConsoleView;
  readonly data: RealmFileImportView;
  readonly plan: ImportPlan;
}) {
  const { t } = useTranslator();
  // An apply runs or waits for its approval: the selection form does not plan again meanwhile.
  const [applying, setApplying] = useState(false);
  const sandboxId = plan.source.realmId ?? '';
  const select = plan.source.select;
  const source = useMemo<ImportSourceInput>(
    () => ({ source: { type: PROMOTION_SOURCE, realmId: sandboxId, select } }),
    [sandboxId, select]
  );
  return (
    <div className="flex flex-col gap-6">
      {data.query.dropped ? (
        <Alert variant="warning" data-selection-dropped="">
          {t('admin.realm-file.environment.dropped')}
        </Alert>
      ) : null}
      <EnvironmentSelection
        realmId={data.realm.id}
        plan={plan}
        prune={data.query.prune}
        locked={applying}
      />
      <ImportReview
        view={view}
        plan={plan}
        source={source}
        // Planned again from what this plan selected, by a navigation of the page's own.
        onPlanAgain={() =>
          window.location.assign(
            promotionHref(data.realm.id, { prune: data.query.prune, select })
          )
        }
        onApplying={setApplying}
      />
    </div>
  );
}

/**
 * The form that selects, one by one, the values of the sandbox that describe its environment, and
 * whether the promotion prunes: a `GET` form that loads the page with the new plan, so it works
 * without JavaScript. Every value starts unselected.
 */
function EnvironmentSelection({
  realmId,
  plan,
  prune,
  locked,
}: {
  readonly realmId: string;
  readonly plan: ImportPlan;
  readonly prune: boolean;
  /** An apply runs or waits: Update the plan, which would leave the page, waits too. */
  readonly locked: boolean;
}) {
  const { t } = useTranslator();
  const legendId = useId();
  const options = environmentOptionsOf(plan);
  return (
    <form
      method="get"
      action={REALM_FILE_IMPORT_PATH}
      className="rounded-surface border-border flex flex-col gap-4 border p-4"
      data-environment-selection=""
    >
      <input type="hidden" name="realm" value={realmId} />
      <input type="hidden" name="source" value={PROMOTION_SOURCE} />
      <fieldset
        aria-describedby={`${legendId}-help`}
        className="flex flex-col gap-3"
      >
        <legend id={legendId} className="text-foreground font-semibold">
          {t('admin.realm-file.environment.heading')}
        </legend>
        <p id={`${legendId}-help`} className="text-body text-sm">
          {t('admin.realm-file.environment.body')}
        </p>
        {options.length === 0 ? (
          <p className="text-body text-sm">
            {t('admin.realm-file.environment.none')}
          </p>
        ) : (
          options.map((option) => (
            <EnvironmentCheckbox key={option.path} option={option} />
          ))
        )}
      </fieldset>
      <PruneCheckbox prune={prune} />
      <div>
        <Button type="submit" variant="outline" disabled={locked}>
          {t('admin.realm-file.environment.update')}
        </Button>
      </div>
    </form>
  );
}

function EnvironmentCheckbox({
  option,
}: {
  readonly option: EnvironmentOption;
}) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <div
      className="flex items-start gap-2"
      data-environment-option={option.path}
    >
      <input
        id={id}
        type="checkbox"
        name="select"
        value={option.path}
        defaultChecked={option.selected}
        aria-describedby={`${id}-help`}
        className="accent-primary mt-0.5 size-5 shrink-0"
      />
      <div className="flex min-w-0 flex-col gap-0.5">
        <label
          htmlFor={id}
          className="text-foreground text-sm font-medium wrap-anywhere"
        >
          <code className="font-mono">{option.path}</code>
        </label>
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {option.reason ?? t('admin.realm-file.environment.selected')}
        </p>
      </div>
    </div>
  );
}

function PruneCheckbox({ prune }: { readonly prune: boolean }) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <div className="flex items-start gap-2">
      <input
        id={id}
        type="checkbox"
        name="prune"
        value="true"
        defaultChecked={prune}
        aria-describedby={`${id}-help`}
        className="accent-primary mt-0.5 size-5 shrink-0"
      />
      <div className="flex min-w-0 flex-col gap-0.5">
        <label htmlFor={id} className="text-foreground text-sm font-medium">
          {t('admin.realm-file.prune.label')}
        </label>
        <p id={`${id}-help`} className="text-muted-foreground text-sm">
          {t('admin.realm-file.prune.help')}
        </p>
      </div>
    </div>
  );
}
