import { Button } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useCallback, useEffect, useState } from 'react';

import { THEME_STORAGE_KEY } from '../theme/script';

/** The system's scheme, as the browser reports it. */
const DARK_QUERY = '(prefers-color-scheme: dark)';

/** Whether the page is dark now: the person's choice on the root, else the system's. */
function pageIsDark(): boolean {
  const chosen = document.documentElement.getAttribute('data-theme');
  return chosen === null ? matchMedia(DARK_QUERY).matches : chosen === 'dark';
}

/**
 * The dark mode switch of the account console (ADR-020 §5, criterion 10):
 * the pages follow the system until the person picks the other mode here.
 * It is a toggle button (`aria-pressed`: pressed is dark), drawn invisible by
 * the server and shown once the page's script runs, so a page without
 * JavaScript offers no control it cannot work: invisible, it takes no focus
 * and is no part of the accessibility tree. It keeps its place meanwhile, so
 * the header does not grow when it shows, which at 360 px moved the whole
 * page 40 px down under the reader. A choice that matches the
 * system is not kept: the page follows the system again. The choice lives in
 * the browser's localStorage alone (`theme/script.ts`).
 */
export function ThemeSwitch() {
  const { t } = useTranslator();
  // `undefined` until the script runs: the server knows nothing of the browser's mode.
  const [dark, setDark] = useState<boolean | undefined>(undefined);

  useEffect(() => {
    const media = matchMedia(DARK_QUERY);
    const show = () => setDark(pageIsDark());
    show();
    media.addEventListener('change', show);
    return () => media.removeEventListener('change', show);
  }, []);

  const toggle = useCallback(() => {
    const next = pageIsDark() ? 'light' : 'dark';
    const system = matchMedia(DARK_QUERY).matches ? 'dark' : 'light';
    const root = document.documentElement;
    try {
      if (next === system) localStorage.removeItem(THEME_STORAGE_KEY);
      else localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // No storage: the choice holds for this page.
    }
    if (next === system) root.removeAttribute('data-theme');
    else root.setAttribute('data-theme', next);
    setDark(next === 'dark');
  }, []);

  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      className={dark === undefined ? 'invisible' : undefined}
      aria-pressed={dark ?? false}
      onClick={toggle}
      data-theme-toggle=""
    >
      {t('account.shell.dark-mode')}
    </Button>
  );
}
