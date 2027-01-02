import { useEffect, useId, useState } from 'react';

import { useTranslator } from '../i18n/context';
import type { Translator } from '../i18n/translator';
import { cn } from '../lib/utils';
import { Alert } from '../primitives/alert';
import { Button } from '../primitives/button';
import { formatSettingValue } from '../primitives/setting-value';
import { Text } from '../primitives/text';
import { StepUpDialog, type StepUpState } from './step-up-dialog';

/** Which way one change moves, as the preview says (ADR-019 Decision 11). */
export type ChangeDirection = 'tightening' | 'loosening' | 'neutral';

/** One changed field of a preview: the admin API's `AdminChange` (#589), the members shown. */
export interface ChangePreviewEntryData {
  /** The dotted path of the field, such as `password.minLength`. */
  readonly path: string;
  /** The stored value, a text of several lines shown as them; for a secret, `set` or `not set`. */
  readonly before: unknown;
  /** The value the save would store; for a secret, `set` or `not set`. */
  readonly after: unknown;
  readonly direction: ChangeDirection;
  /** `security` when this change needs `qauth:admin:security` and an approval. */
  readonly class: 'write' | 'security';
  /** The field is a secret: only whether it is set is shown. */
  readonly secret: boolean;
}

/** The preview of a save: the admin API's `AdminChangePreview` (#589), the members shown. */
export interface ChangePreviewData {
  /** The strictest class of the save. */
  readonly class: 'write' | 'security';
  /** The save runs only with an approval. */
  readonly approvalRequired: boolean;
  readonly twoAdmin: 'recommended' | 'mandatory' | null;
  readonly eligibleApprovers: number | null;
  /** Every field the save changes, in the schema's order. */
  readonly changes: readonly ChangePreviewEntryData[];
  /** For a save that lowers what an agent client may do: how many live agents it ends (#1725). */
  readonly endingAgentNodes?: number | undefined;
}

export interface DiffBeforeSaveProps {
  /** The admin API's preview of the save. */
  preview: ChangePreviewData;
  /** A field's label, by its path; the path is shown where it gives none. */
  labelOf?: (path: string) => string | undefined;
  /**
   * Save an ordinary change; a security change goes through `stepUp` instead. The page saves exactly what the preview showed: it sends the
   * preview's ETag in `If-Match`, so a realm changed since the preview is refused, not overwritten.
   */
  onSave: () => void;
  /** Back to editing. */
  onCancel: () => void;
  /** The save runs. */
  saving?: boolean;
  /** Why the last save failed. */
  error?: { readonly message: string; readonly traceId?: string };
  /**
   * The step-up of a save that needs an approval. `state` is where it stands, or `null` once the
   * operation ran: the dialog then closes. `onOpen` is called as Save opens the dialog, so the page
   * starts a fresh step-up (ready) rather than show the last one's outcome; `onClose` when the
   * admin closes it.
   */
  stepUp: {
    readonly state: StepUpState | null;
    readonly onStart: (note: string | undefined) => void;
    readonly onOpen?: () => void;
    readonly onClose?: () => void;
  };
  className?: string;
}

/** The words of a change's direction. Each key is written out, so the catalog check reads it. */
function directionText(t: Translator['t'], direction: ChangeDirection): string {
  switch (direction) {
    case 'tightening':
      return t('ui.diff-before-save.direction.tightening');
    case 'loosening':
      return t('ui.diff-before-save.direction.loosening');
    case 'neutral':
      return t('ui.diff-before-save.direction.neutral');
  }
}

const DIRECTION_TONES: Record<ChangeDirection, string> = {
  tightening: 'border-success/40 text-success',
  loosening: 'border-warning/40 text-warning',
  neutral: 'border-border text-muted-foreground',
};

/**
 * Whether a save needs the step-up, as the preview says: an approval, or a security class on the
 * save or on any change of it. Each is the server's word (#589); a screen never decides what is a
 * security change, and any one of them is enough.
 */
export function needsStepUp(preview: ChangePreviewData): boolean {
  return (
    preview.approvalRequired ||
    preview.class !== 'write' ||
    preview.changes.some((change) => change.class !== 'write')
  );
}

/**
 * The review before a save (ADR-020 §5, criterion 1; #678): each field the save changes, its
 * current and its new value side by side, and whether the change tightens, loosens or does
 * neither, and is a security change, all as the admin API's preview says (#589). It lists only the
 * fields the preview lists, and a secret field shows "Set" or "Not set" on both sides, never a
 * value. Above the table it says what the save needs, and how many running agents it stops where the
 * preview counts them. Save calls `onSave` for a save that needs no
 * approval; for one that does, it opens the `StepUpDialog`, which starts the step-up.
 *
 * **Role:** a `table` named by its caption, each changed field a row headed by its label; what the
 * save needs is a `status`, a failed save an `alert`.
 *
 * **Keyboard:** Tab reaches "Back to editing" and "Save changes"; the step-up dialog keeps Tab
 * inside it and gives the focus back to Save when it closes.
 *
 * **States:** a write (no approval); a security change; a second admin mandatory; a secret;
 * nothing changed; saving; failed.
 */
export function DiffBeforeSave({
  preview,
  labelOf,
  onSave,
  onCancel,
  saving = false,
  error,
  stepUp,
  className,
}: DiffBeforeSaveProps) {
  const { t, rich } = useTranslator();
  const captionId = useId();
  const [stepUpOpen, setStepUpOpen] = useState(false);
  const security = needsStepUp(preview);
  const empty = preview.changes.length === 0;
  const save = () => {
    if (!security) {
      onSave();
      return;
    }
    stepUp.onOpen?.();
    setStepUpOpen(true);
  };
  // The operation ran: the dialog closes, and stays closed until Save opens a fresh step-up.
  const ran = stepUp.state === null;
  useEffect(() => {
    if (ran) setStepUpOpen(false);
  }, [ran]);

  return (
    <div className={cn('flex flex-col gap-4', className)}>
      {empty ? (
        <Text size="sm">{t('ui.diff-before-save.none')}</Text>
      ) : (
        <>
          <Alert
            variant="info"
            data-save-class={security ? 'security' : 'write'}
          >
            <p>
              {security
                ? rich('ui.diff-before-save.security', {
                    scope: 'qauth:admin:security',
                    code: (chunks) => (
                      <code className="font-mono">{chunks}</code>
                    ),
                  })
                : t('ui.diff-before-save.write')}
            </p>
            {security && preview.twoAdmin !== null ? (
              <p>
                {preview.twoAdmin === 'mandatory'
                  ? t('ui.diff-before-save.two-admin.mandatory')
                  : t('ui.diff-before-save.two-admin.recommended')}
              </p>
            ) : null}
            {security && preview.eligibleApprovers === 0 ? (
              <p className="font-semibold">
                {t('ui.diff-before-save.single-admin')}
              </p>
            ) : null}
            {preview.endingAgentNodes !== undefined ? (
              <p
                className={
                  preview.endingAgentNodes > 0 ? 'font-semibold' : undefined
                }
              >
                {t('ui.diff-before-save.ending-agent-nodes', {
                  count: preview.endingAgentNodes,
                })}
              </p>
            ) : null}
          </Alert>
          <table
            aria-labelledby={captionId}
            className="w-full table-fixed border-collapse text-start text-sm"
          >
            <caption
              id={captionId}
              className="text-foreground pb-2 text-start font-semibold"
            >
              {t('ui.diff-before-save.caption')}
            </caption>
            <thead>
              <tr className="border-border text-muted-foreground border-b">
                <th scope="col" className="py-2 pe-3 font-medium">
                  {t('ui.diff-before-save.setting')}
                </th>
                <th scope="col" className="py-2 pe-3 font-medium">
                  {t('ui.diff-before-save.before')}
                </th>
                <th scope="col" className="py-2 pe-3 font-medium">
                  {t('ui.diff-before-save.after')}
                </th>
                <th scope="col" className="py-2 font-medium">
                  {t('ui.diff-before-save.change')}
                </th>
              </tr>
            </thead>
            <tbody>
              {preview.changes.map((change) => {
                const label = labelOf?.(change.path);
                const direction: ChangeDirection = Object.hasOwn(
                  DIRECTION_TONES,
                  change.direction
                )
                  ? change.direction
                  : 'loosening';
                const changeClass =
                  change.class === 'write' ? 'write' : 'security';
                return (
                  <tr
                    key={change.path}
                    data-path={change.path}
                    data-direction={direction}
                    data-class={changeClass}
                    className="border-border border-b"
                  >
                    <th
                      scope="row"
                      className="text-foreground py-2 pe-3 align-top font-medium wrap-anywhere"
                    >
                      {label ?? (
                        <code className="font-mono">{change.path}</code>
                      )}
                    </th>
                    <td className="text-body py-2 pe-3 align-top wrap-anywhere whitespace-pre-line">
                      {formatSettingValue(t, change.before, change.secret)}
                    </td>
                    <td className="text-foreground py-2 pe-3 align-top font-medium wrap-anywhere whitespace-pre-line">
                      {formatSettingValue(t, change.after, change.secret)}
                    </td>
                    <td className="py-2 align-top">
                      <span className="flex flex-col items-start gap-1">
                        <span
                          className={cn(
                            'rounded-control border px-1.5 py-0.5 text-xs font-medium',
                            DIRECTION_TONES[direction]
                          )}
                        >
                          {directionText(t, direction)}
                        </span>
                        <span className="text-muted-foreground text-xs">
                          {changeClass === 'security'
                            ? t('ui.diff-before-save.class.security')
                            : t('ui.diff-before-save.class.write')}
                        </span>
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </>
      )}

      {error ? (
        <Alert variant="error" title={t('ui.diff-before-save.failed')}>
          <p>{error.message}</p>
          {error.traceId ? (
            <p className="font-mono text-xs">
              {t('ui.failure.trace-id', { traceId: error.traceId })}
            </p>
          ) : null}
        </Alert>
      ) : null}

      <div className="flex flex-wrap justify-end gap-3">
        <Button
          type="button"
          variant="outline"
          onClick={onCancel}
          disabled={saving}
        >
          {t('ui.diff-before-save.cancel')}
        </Button>
        <Button type="button" loading={saving} disabled={empty} onClick={save}>
          {t('ui.diff-before-save.save')}
        </Button>
      </div>

      {stepUpOpen && stepUp.state !== null ? (
        <StepUpDialog
          approval={{
            twoAdmin: preview.twoAdmin,
            eligibleApprovers: preview.eligibleApprovers,
          }}
          state={stepUp.state}
          onStart={stepUp.onStart}
          onClose={() => {
            setStepUpOpen(false);
            stepUp.onClose?.();
          }}
        />
      ) : null}
    </div>
  );
}
