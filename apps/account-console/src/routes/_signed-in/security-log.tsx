import { createFileRoute } from '@tanstack/react-router';

import {
  previewSearch,
  SectionFailed,
  sectionHead,
  SectionPending,
  SectionRoutePage,
} from '../../components/section-route';

/**
 * The security-log section, `/security-log`: its heading, its line and its body, which is
 * empty until the section is built; its loading and error states render
 * inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/security-log')({
  validateSearch: previewSearch,
  head: sectionHead('security-log'),
  pendingComponent: () => <SectionPending section="security-log" />,
  errorComponent: () => <SectionFailed section="security-log" />,
  component: () => <SectionRoutePage section="security-log" />,
});
