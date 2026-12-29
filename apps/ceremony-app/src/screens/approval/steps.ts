import type {
  ApprovalParams,
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';

/**
 * An admin's approval of a security operation (#617, #622; ADR-019 Decision
 * 7): the one step the approval page of an approval's `approvalUrl` opens.
 */
export const APPROVAL_STEP = 'urn:qauth:ia:approval:v1-rc.0' satisfies StepName;

/** The `approval` step's params in the read: the WebAuthn request options of the approval. */
export function approvalParams(
  interaction: Pick<Interaction, 'params'>
): ApprovalParams | undefined {
  return interaction.params[APPROVAL_STEP];
}
