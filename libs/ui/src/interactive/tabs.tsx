import type { ReactNode } from 'react';
import {
  Tab,
  TabList,
  TabPanel,
  Tabs as AriaTabs,
} from 'react-aria-components';

import { cn } from '../lib/utils';

/** One tab and its panel. */
export interface TabItem {
  /** A stable id, unique among the tabs. */
  readonly id: string;
  /** The tab's text, which also names its panel. */
  readonly label: string;
  /** The panel's content. */
  readonly content: ReactNode;
  /** Shown, but cannot be chosen. */
  readonly disabled?: boolean;
}

export interface TabsProps {
  /** Names the list of tabs for screen readers, such as "Client settings". */
  label: string;
  tabs: readonly TabItem[];
  /** The tab shown (controlled). */
  selected?: string;
  /** The tab shown at first (uncontrolled); the first by default. */
  defaultSelected?: string;
  /** Called with the tab the admin picks. */
  onChange?: (id: string) => void;
  className?: string;
}

/**
 * Tabs on React Aria Components (#678): the parts of one thing on one page, such as a client's
 * settings, its secrets and its sessions. Each panel is the content of its tab; only the chosen
 * one is shown. The tabs render on the server, the chosen one marked; switching needs JavaScript,
 * so a page that must work without it links to each part instead.
 *
 * **Role:** a `tablist` named by `label`, of `tab`s; each panel a `tabpanel` named by its tab.
 *
 * The focus ring is base.css's, as on every native control.
 *
 * **Keyboard:** Tab reaches the chosen tab, then its panel; the arrows move between tabs and show
 * each one; Home and End go to the first and the last.
 *
 * **States:** default; focus; disabled (a tab). It has no invalid or loading state.
 */
export function Tabs({
  label,
  tabs,
  selected,
  defaultSelected,
  onChange,
  className,
}: TabsProps) {
  return (
    <AriaTabs
      selectedKey={selected}
      defaultSelectedKey={defaultSelected ?? tabs[0]?.id}
      onSelectionChange={onChange ? (key) => onChange(String(key)) : undefined}
      disabledKeys={tabs.filter((tab) => tab.disabled).map((tab) => tab.id)}
      className={cn('flex flex-col gap-4', className)}
    >
      <TabList
        aria-label={label}
        className="border-border flex flex-wrap gap-1 border-b"
      >
        {tabs.map((tab) => (
          <Tab
            key={tab.id}
            id={tab.id}
            className={cn(
              'text-muted-foreground -mb-px flex min-h-10 cursor-default items-center border-b-2 border-transparent px-3 text-sm font-medium',
              'ease-standard transition-colors duration-(--duration-fast)',
              'data-[hovered]:text-foreground',
              'data-[selected]:border-primary data-[selected]:text-foreground',
              'data-[disabled]:cursor-not-allowed data-[disabled]:opacity-50'
            )}
          >
            {tab.label}
          </Tab>
        ))}
      </TabList>
      {tabs.map((tab) => (
        <TabPanel key={tab.id} id={tab.id}>
          {tab.content}
        </TabPanel>
      ))}
    </AriaTabs>
  );
}
