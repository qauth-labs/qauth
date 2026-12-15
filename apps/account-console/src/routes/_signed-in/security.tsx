import { createFileRoute } from '@tanstack/react-router';

import {
  previewSearch,
  SectionFailed,
  sectionHead,
  SectionPending,
  SectionRoutePage,
} from '../../components/section-route';

/**
 * The security section, `/security`: its heading, its line and its body, which is
 * empty until the section is built; its loading and error states render
 * inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/security')({
  validateSearch: previewSearch,
  head: sectionHead('security'),
  pendingComponent: () => <SectionPending section="security" />,
  errorComponent: () => <SectionFailed section="security" />,
  component: () => <SectionRoutePage section="security" />,
});
