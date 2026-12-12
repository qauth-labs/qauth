import { Button, Heading } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../components/step-form';
import type { CeremonyScreen, ScreenProps } from '../screens/registry';

/** The step the tests' screen shows. */
export const TEST_SCREEN_STEP = 'urn:qauth:ia:password:v1-rc.0';

/**
 * A screen for the tests, while the app registers none of its own: a heading
 * and the step's form, with one submit button.
 */
function TestScreen({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  return (
    <StepForm interactionId={interactionId} interaction={interaction}>
      <Heading level={1}>{t('ceremony.title')}</Heading>
      <Button type="submit">{t('ceremony.title')}</Button>
    </StepForm>
  );
}

/**
 * The registry the tests use (`vi.mock('../screens/registry', …)`): the
 * test screen for {@link TEST_SCREEN_STEP}, and nothing else.
 */
export const TEST_SCREENS: ReadonlyMap<string, CeremonyScreen> = new Map([
  [TEST_SCREEN_STEP, TestScreen],
]);
