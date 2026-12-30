import type { Interaction } from '@qauth-labs/shared-interaction-client';

import { sameOriginImage } from '../../brand';
import { UPSTREAM_STEP } from '../sign-in/steps';

/**
 * The step read with each upstream provider's `icon` (#714) as the page may
 * load it: a root-relative path on the page's own host, or none. The contract
 * gives an absolute URL on the realm origin, and the proxy's policy allows
 * images of that origin alone (`img-src 'self'`): a URL of any other host is
 * dropped, and the button keeps its name.
 */
export function withProviderIcons(
  interaction: Interaction,
  host: string
): Interaction {
  const params = interaction.params[UPSTREAM_STEP];
  // The client checks no body: `providers` may not be the list the contract types.
  if (!Array.isArray(params?.providers)) return interaction;
  return {
    ...interaction,
    params: {
      ...interaction.params,
      [UPSTREAM_STEP]: {
        ...params,
        providers: params.providers.map(({ icon, ...provider }) => {
          const image =
            icon === undefined
              ? undefined
              : sameOriginImage({ url: icon }, host);
          return image === undefined
            ? provider
            : { ...provider, icon: image.src };
        }),
      },
    },
  };
}
