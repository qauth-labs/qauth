import { createFileRoute } from '@tanstack/react-router';

import {
  previewSearch,
  SectionFailed,
  sectionHead,
  SectionPending,
  SectionRoutePage,
} from '../../components/section-route';

/**
 * The profile section, `/profile`: its heading, its line and its body, which is
 * empty until the section is built; its loading and error states render
 * inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/profile')({
  validateSearch: previewSearch,
  head: sectionHead('profile'),
  pendingComponent: () => <SectionPending section="profile" />,
  errorComponent: () => <SectionFailed section="profile" />,
  component: () => <SectionRoutePage section="profile" />,
});
