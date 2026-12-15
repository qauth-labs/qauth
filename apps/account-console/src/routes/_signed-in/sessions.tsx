import { createFileRoute } from '@tanstack/react-router';

import {
  previewSearch,
  SectionFailed,
  sectionHead,
  SectionPending,
  SectionRoutePage,
} from '../../components/section-route';

/**
 * The sessions section, `/sessions`: its heading, its line and its body, which is
 * empty until the section is built; its loading and error states render
 * inside the shell (`components/section-route.tsx`).
 */
export const Route = createFileRoute('/_signed-in/sessions')({
  validateSearch: previewSearch,
  head: sectionHead('sessions'),
  pendingComponent: () => <SectionPending section="sessions" />,
  errorComponent: () => <SectionFailed section="sessions" />,
  component: () => <SectionRoutePage section="sessions" />,
});
