import { createFileRoute } from '@tanstack/react-router';

import {
  previewSearch,
  SectionFailed,
  sectionHead,
  SectionPending,
  SectionRoutePage,
} from '../../components/section-route';

/**
 * The connected-apps section, `/connected-apps`: its heading, its line and its body, which is
 * empty until the section is built; its loading and error states render
 * inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/connected-apps')({
  validateSearch: previewSearch,
  head: sectionHead('connected-apps'),
  pendingComponent: () => <SectionPending section="connected-apps" />,
  errorComponent: () => <SectionFailed section="connected-apps" />,
  component: () => <SectionRoutePage section="connected-apps" />,
});
