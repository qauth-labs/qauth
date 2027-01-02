import type {
  ApprovalParams,
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';

/**
 * An admin's approval of a security operation (#617, #622; ADR-019 Decision
 * 7), or a person's of a change they asked for on their own account (#1665):
 * the one step the approval page of an approval's `approvalUrl` opens.
 */
export const APPROVAL_STEP = 'urn:qauth:ia:approval:v1-rc.0' satisfies StepName;

/** The `approval` step's params in the read: the WebAuthn request options, and whose operation it is. */
export function approvalParams(
  interaction: Pick<Interaction, 'params'>
): ApprovalParams | undefined {
  return interaction.params[APPROVAL_STEP];
}

/**
 * Whether the read asks the person to approve a change of their own account
 * (#1665). Any other value of `operationOf`, and none, is an admin's security
 * operation.
 */
export function approvesOwnChange(
  interaction: Pick<Interaction, 'params'>
): boolean {
  return approvalParams(interaction)?.operationOf === 'account';
}
