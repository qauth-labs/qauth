import {
  REALM_POLICY_SETTINGS,
  type RealmPolicySetting,
} from '@qauth-labs/shared-admin-settings';
import { type SettingControlProps, SettingRow } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type {
  DiffBeforeSaveProps,
  StepUpState,
} from '@qauth-labs/ui/interactive';
import type { ReactNode } from 'react';

import type { OperationRequestInput, StepUpResult } from '../server/step-up';
import { type SecurityOperationState, useSecurityOperation } from './step-up';

/**
 * THE SETTINGS SCREENS' GLUE (#678): the realm policy settings metadata the
 * admin API generates (#589, `@qauth-labs/shared-admin-settings`) and the
 * step-up of the console (#677), handed to the design system's components as
 * plain data. A screen renders a setting with {@link RealmSettingRow}, whose
 * `path` is a literal: the console's settings check (`settings-metadata.test.ts`)
 * reads each one and fails the build when the metadata gives it no
 * explanation or docs link.
 */

const SETTINGS: ReadonlyMap<string, RealmPolicySetting> = new Map(
  REALM_POLICY_SETTINGS.settings.map((setting) => [setting.path, setting])
);

/**
 * The metadata of the realm policy setting at `path`.
 *
 * @throws Error when the metadata has no such setting: a screen never renders
 *   one it cannot explain.
 */
export function realmPolicySetting(path: string): RealmPolicySetting {
  return settingAt(path);
}

/** {@link realmPolicySetting}, under a name the settings check does not read. */
function settingAt(path: string): RealmPolicySetting {
  const setting = SETTINGS.get(path);
  if (setting === undefined)
    throw new Error(`no realm policy setting ${path} in the metadata`);
  return setting;
}

export interface RealmSettingRowProps {
  /** The setting's dotted path, such as `password.minLength`: a literal, which the settings check reads. */
  readonly path: string;
  /** The setting's name on the screen. */
  readonly label: string;
  /** The realm's value; a secret's is the admin API's `set` or `not set`. */
  readonly value: unknown;
  readonly control: (field: SettingControlProps) => ReactNode;
  readonly error?: string;
}

/** One realm policy setting, explained by its metadata: {@link SettingRow}. */
export function RealmSettingRow({ path, ...props }: RealmSettingRowProps) {
  return <SettingRow setting={settingAt(path)} {...props} />;
}

/**
 * Where the step-up dialog stands, from where the page's security operation
 * stands (`useSecurityOperation`). `null` once the operation ran: the dialog
 * closes, and the page shows the outcome. An operation that got no answer is a
 * failure, which says that it may have run.
 */
export function useStepUpState(
  state: SecurityOperationState
): StepUpState | null {
  const { t } = useTranslator();
  switch (state.kind) {
    case 'idle':
      return { kind: 'ready' };
    case 'running':
      return { kind: 'pending' };
    case 'waiting':
      return { kind: 'waiting', approvalUrl: state.approval.approvalUrl };
    case 'lost':
      return {
        kind: 'failed',
        message: t('admin.step-up.lost'),
        mayHaveRun: true,
      };
    case 'finished':
      break;
  }
  const { result } = state;
  switch (result.kind) {
    case 'done':
      return null;
    case 'approval':
      return { kind: 'waiting', approvalUrl: result.approval.approvalUrl };
    case 'closed':
      return {
        kind: 'failed',
        message: t('admin.step-up.closed', { reason: result.reason }),
      };
    case 'refused':
      return {
        kind: 'failed',
        message: t('admin.step-up.refused', { errorCode: result.code }),
        ...(result.traceId === undefined ? {} : { traceId: result.traceId }),
      };
    case 'signInAgain':
      return { kind: 'signInAgain', url: result.url };
    case 'signedOut':
      return { kind: 'failed', message: t('admin.step-up.signed-out') };
  }
}

/**
 * The step-up of a settings save, as DiffBeforeSave takes it (`stepUp`): Continue runs `operation`
 * with `request` through the console's step-up function, with the note as its reason; Save starts
 * a fresh one each time it opens the dialog; the dialog closes once the operation ran. `result`
 * is the last operation's answer, for the page to show (StepUpOutcome).
 */
export function useSettingsStepUp(
  csrf: string,
  operation: string,
  request: OperationRequestInput
): {
  readonly stepUp: DiffBeforeSaveProps['stepUp'];
  readonly result: StepUpResult | undefined;
} {
  const { state, run, reset } = useSecurityOperation(csrf);
  const stepUpState = useStepUpState(state);
  return {
    stepUp: {
      state: stepUpState,
      onStart: (note) => {
        void run(operation, request, note);
      },
      onOpen: reset,
    },
    result: state.kind === 'finished' ? state.result : undefined,
  };
}
