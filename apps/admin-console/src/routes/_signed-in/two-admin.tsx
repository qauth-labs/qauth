import { Alert, Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';
import { Fragment, useCallback, useId, useMemo, useState } from 'react';

import {
  ChangeOutcome,
  ChangeReview,
  ListFailureNotice,
  NativeCheckbox,
  type ProposedChange,
  ScreenHeading,
} from '../../components/administration';
import {
  ApproversNotice,
  MANDATORY_SET_PATH,
  ruleMovedSince,
  setChangeNeeds,
} from '../../components/approvals';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { RealmSettingRow } from '../../components/settings';
import { previewOperation } from '../../components/step-up';
import {
  loadTwoAdminRule,
  type TwoAdminRuleView,
} from '../../server/approvals';
import type { ConsoleView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const twoAdminRule = createServerOnlyFn(loadTwoAdminRule);

/** The realm policy the screen edits. */

/**
 * The two-admin rule page, `/two-admin` (#680, ADR-019 Decision 7, ADR-020
 * §4): the security operations the realm the pages act on makes two-admin,
 * its policy `admin.twoAdminMandatoryOperations`, with its explanation, docs
 * link and default mark, and every security operation of the server to pick
 * from (`securityOperations.list`). A second admin's approval is recommended
 * for every security operation; the realm makes it mandatory for the ones it
 * picks.
 *
 * As the admin ticks and unticks operations, the page says what the change
 * will take, by the rule's own protection: one that only adds operations takes
 * the admin's own approval alone; any other takes a second admin's too while
 * the set holds any operation. Review asks the admin API for the change's
 * preview, whose word on it is the one the diff shows, and Save runs it
 * through the step-up, naming the ETag the preview read. A realm where fewer
 * than two admins may approve shows a warning that links the break-glass
 * runbook.
 */
export const Route = createFileRoute('/_signed-in/two-admin')({
  loader: () => twoAdminRule(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        { title: pageTitle(translator, translator.t('admin.two-admin.title')) },
      ],
    };
  },
  component: TwoAdminPage,
});

function TwoAdminPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const data = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="two-admin">
      <section
        aria-labelledby="two-admin-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="two-admin-heading"
          heading={t('admin.two-admin.heading')}
          body={t('admin.two-admin.body', { realm: view.selected.name })}
        />
        {data.kind === 'shown' ? (
          <TwoAdminScreen data={data} view={view} />
        ) : (
          <ListFailureNotice
            failure={data}
            refused={t('admin.two-admin.refused')}
          />
        )}
      </section>
    </ConsoleShell>
  );
}

function TwoAdminScreen({
  data,
  view,
}: {
  readonly data: Extract<TwoAdminRuleView, { readonly kind: 'shown' }>;
  readonly view: ConsoleView;
}) {
  const { t } = useTranslator();
  const realmId = data.realm.id;
  const [saved, setSaved] = useState<readonly string[]>(data.mandatory);
  const [chosen, setChosen] = useState<ReadonlySet<string>>(
    () => new Set(data.mandatory)
  );
  const [review, setReview] = useState<{
    readonly change: ProposedChange;
    readonly next: readonly string[];
  } | null>(null);
  const [outcome, setOutcome] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const busy = review !== null || previewing;
  const editorId = useId();
  const whichId = useId();

  // The server's operations, then any the set names that the server no longer lists.
  const listed = useMemo(
    () => new Set(data.operations.map((entry) => entry.operation)),
    [data]
  );
  const retired = saved.filter((operation) => !listed.has(operation));
  const needs = setChangeNeeds(saved, chosen);

  const toggle = (operation: string, on: boolean) => {
    setOutcome(false);
    setChosen((current) => {
      const next = new Set(current);
      if (on) next.add(operation);
      else next.delete(operation);
      return next;
    });
  };

  const startReview = async () => {
    setPreviewError(null);
    setOutcome(false);
    const next = [
      ...data.operations.map((entry) => entry.operation),
      ...retired,
    ].filter((operation) => chosen.has(operation));
    const request = {
      path: { realmId },
      body: { admin: { twoAdminMandatoryOperations: next } },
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
    // The preview read the rule as it is stored now. A rule another admin changed since this
    // page loaded would be replaced by a set made from the old one: the page says so, and
    // reviews nothing, rather than describe the change against the set it shows.
    if (ruleMovedSince(saved, next, preview.changes)) {
      setPreviewError(t('admin.two-admin.moved'));
      return;
    }
    setReview({
      next,
      change: {
        operation: 'realms.policies.update',
        // The save names the ETag the preview read: a realm changed since is refused, not overwritten.
        request: { ...request, headers: { 'if-match': preview.etag } },
        preview,
        labels: { [MANDATORY_SET_PATH]: t('admin.two-admin.setting') },
      },
    });
  };

  const done = useCallback(() => {
    if (review === null) return;
    setSaved(review.next);
    setChosen(new Set(review.next));
    setOutcome(true);
    setReview(null);
  }, [review]);

  return (
    <>
      <ApproversNotice count={data.approvers} realm={data.realm.name} />
      <Text>{t('admin.two-admin.rule')}</Text>
      {outcome ? (
        <ChangeOutcome>{t('admin.two-admin.saved')}</ChangeOutcome>
      ) : null}
      {previewError === null ? null : (
        <Alert variant="error">{previewError}</Alert>
      )}
      {review === null ? null : (
        <ChangeReview
          heading={t('admin.two-admin.review-heading')}
          change={review.change}
          csrf={view.csrf}
          onCancel={() => setReview(null)}
          onDone={done}
        />
      )}
      <RealmSettingRow
        path="admin.twoAdminMandatoryOperations"
        label={t('admin.two-admin.setting')}
        value={saved}
        control={(field) => (
          <output
            {...field}
            data-mandatory={saved.join(' ')}
            className="text-sm wrap-anywhere"
          >
            {saved.length === 0
              ? t('admin.two-admin.none')
              : saved.map((operation, index) => (
                  <Fragment key={operation}>
                    {index === 0 ? null : ', '}
                    <code className="font-mono">{operation}</code>
                  </Fragment>
                ))}
          </output>
        )}
      />
      <section aria-labelledby={editorId} className="flex flex-col gap-4">
        <Heading level={2} id={editorId}>
          {t('admin.two-admin.editor')}
        </Heading>
        <Text>{t('admin.two-admin.editor-body')}</Text>
        <fieldset className="flex flex-col gap-3" aria-describedby={whichId}>
          <legend className="sr-only">{t('admin.two-admin.setting')}</legend>
          {data.operations.map((entry) => (
            <NativeCheckbox
              key={entry.operation}
              checked={chosen.has(entry.operation)}
              onChange={(on) => toggle(entry.operation, on)}
              description={`${entry.description} ${t(
                'admin.two-admin.effects',
                {
                  effects: entry.effects.join(', '),
                }
              )}`}
            >
              <code className="font-mono" data-operation={entry.operation}>
                {entry.operation}
              </code>
            </NativeCheckbox>
          ))}
          {retired.map((operation) => (
            <NativeCheckbox
              key={operation}
              checked={chosen.has(operation)}
              onChange={(on) => toggle(operation, on)}
              description={t('admin.two-admin.retired')}
            >
              <code className="font-mono" data-operation={operation}>
                {operation}
              </code>
            </NativeCheckbox>
          ))}
        </fieldset>
        <p
          id={whichId}
          role="status"
          data-needs={needs}
          className="text-foreground text-sm"
        >
          {needs === 'none'
            ? t('admin.two-admin.which.none')
            : needs === 'one'
              ? t('admin.two-admin.which.one')
              : t('admin.two-admin.which.two')}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            disabled={busy || needs === 'none'}
            loading={previewing}
            onClick={() => void startReview()}
          >
            {t('admin.administration.review')}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy || needs === 'none'}
            onClick={() => setChosen(new Set(saved))}
          >
            {t('admin.two-admin.reset')}
          </Button>
        </div>
      </section>
    </>
  );
}
