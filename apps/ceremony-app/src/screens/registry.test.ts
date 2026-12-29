import { STEPS } from '@qauth-labs/shared-interaction-contract';
import { describe, expect, it } from 'vitest';

import { SCREENS } from './registry';

/**
 * The path markers: a read lists them among its alternatives alone, as the
 * paths a page links to, and an answer to one leads to another step. None is
 * ever the current step, so none has a screen.
 */
const PATH_MARKERS = ['register', 'sign_in', 'add_account'];

describe('the screen registry', () => {
  it('has a screen for every step the Interaction API serves, save the path markers', () => {
    const served = STEPS.filter((step) =>
      step.transports.includes('interaction')
    );
    const without = served
      .filter((step) => !SCREENS.has(step.urn))
      .map((step) => step.name);
    expect(without.toSorted()).toEqual(PATH_MARKERS.toSorted());
  });

  it('has no screen for a step the contract does not have', () => {
    const urns: readonly string[] = STEPS.map((step) => step.urn);
    expect([...SCREENS.keys()].filter((step) => !urns.includes(step))).toEqual(
      []
    );
  });
});
