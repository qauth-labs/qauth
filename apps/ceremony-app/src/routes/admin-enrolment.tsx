import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import { AdminEnrolmentPage } from '../components/admin-enrolment-page';
import { ADMIN_ENROLMENT_SCRIPT_URL } from '../enhance/scripts';
import { requestTranslator } from '../server/pages';

const translator = createServerOnlyFn(requestTranslator);

/**
 * The admin enrolment page, `/ui/admin-enrolment` (#622): the page the
 * break-glass CLI's enrolment URL opens. It has no loader: the token is in
 * the URL's fragment, which only its script reads, and the page reads nothing
 * else of the request. Its one script is the enrolment page's.
 */
export const Route = createFileRoute('/admin-enrolment')({
  head: () => ({
    meta: [{ title: translator().t('ceremony.admin-enrolment.title') }],
    scripts: [{ src: ADMIN_ENROLMENT_SCRIPT_URL, defer: true }],
  }),
  component: AdminEnrolmentPage,
});
