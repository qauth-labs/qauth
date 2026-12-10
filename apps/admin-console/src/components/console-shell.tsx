import { AppShell, Text } from '@qauth-labs/ui';
import type { ReactNode } from 'react';

/** The console's name, in its header and its page titles. */
export const CONSOLE_NAME = 'Admin console';

/**
 * The admin console's page: `libs/ui`'s `AppShell`, desktop first, which
 * still works on a 360 px phone (ADR-020 §5, criterion 7). The console has no
 * screens yet, so no page passes `navigation`: its sections, the federation
 * section among them, come with the admin API.
 */
export function ConsoleShell({
  children,
  navigation,
}: {
  children: ReactNode;
  navigation?: ReactNode;
}) {
  return (
    <AppShell
      layout="desktop-first"
      header={
        <Text as="span" className="text-foreground font-semibold">
          {CONSOLE_NAME}
        </Text>
      }
      navigationLabel={CONSOLE_NAME}
      navigation={navigation}
    >
      {children}
    </AppShell>
  );
}

/** A page's title: the page, then the console. */
export function pageTitle(page: string): string {
  return `${page} · ${CONSOLE_NAME}`;
}
