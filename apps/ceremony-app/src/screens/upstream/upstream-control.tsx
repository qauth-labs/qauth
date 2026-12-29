import { Button } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';

import { StepForm } from '../../components/step-form';
import { OrDivider } from '../passkey/passkey-control';
import type { ScreenProps } from '../registry';
import { IDENTIFIER_STEP, offers, UPSTREAM_STEP } from '../sign-in/steps';

/**
 * "Sign in with …", one button for each of the realm's upstream identity
 * providers (#639), in the read's order: one plain form that answers the
 * `upstream` step with the provider of the button pressed. The auth server
 * answers it with a page of the realm origin that leads on to the provider,
 * so it works without JavaScript and under `form-action 'self'`.
 *
 * It stands under the address form of the sign-in's first page, after an
 * "or", and on the page of the `upstream` step itself (`upstream-screen.tsx`).
 * The list is the same for every account. A provider's name is the
 * operator's, shown as text. Its icon (#714), when it has one, stands before
 * the name as decoration: the name says all it says. The page loader made it a
 * path of the page's own host (`provider-icons.ts`).
 */
export function UpstreamControl({ interactionId, interaction }: ScreenProps) {
  const { t } = useTranslator();
  const providers = interaction.params[UPSTREAM_STEP]?.providers ?? [];
  if (providers.length === 0) return null;
  const underAddress =
    interaction.step !== UPSTREAM_STEP ||
    offers(interaction.alternatives, IDENTIFIER_STEP);
  return (
    <div className="flex flex-col gap-6">
      {underAddress ? <OrDivider /> : null}
      <StepForm
        interactionId={interactionId}
        interaction={{ step: UPSTREAM_STEP, csrf: interaction.csrf }}
        className="flex flex-col gap-2"
      >
        {providers.map(({ provider, name, icon }) => (
          <Button
            key={provider}
            type="submit"
            name="provider"
            value={provider}
            variant="outline"
            className="w-full wrap-anywhere"
          >
            {icon === undefined ? null : (
              <img
                src={icon}
                alt=""
                width={20}
                height={20}
                className="size-5 object-contain"
              />
            )}
            {t('ceremony.upstream.sign-in', { provider: name })}
          </Button>
        ))}
      </StepForm>
    </div>
  );
}
