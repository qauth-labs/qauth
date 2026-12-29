/**
 * TEST SUPPORT — the manual clock, shared with the libraries' suites since
 * the delivery role (#460) takes the same clock shape as the job runner.
 */
export {
  createManualClock,
  type ManualClock,
} from '@qauth-labs/shared-testing';
