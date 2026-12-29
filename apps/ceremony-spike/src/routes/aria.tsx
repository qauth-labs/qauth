import { createFileRoute } from '@tanstack/react-router';
import {
  Button as AriaButton,
  Checkbox,
  Label,
  ListBox,
  ListBoxItem,
  Popover,
  Select,
  SelectValue,
} from 'react-aria-components';

import { CeremonyPage } from '../components/ceremony-page';

/**
 * One React Aria `Checkbox` and one `Select` under the proxy's policy
 * (ADR-020 §6, decided 2026-10-19). `libs/ui` has no interactive entry yet
 * (#556 adds it); this page renders the library the way that entry will wrap
 * it, with `root.css`'s `sr-only` rules in place of the inline `style` the
 * library writes. The form posts to the stub's echo endpoint, so the checks
 * can read what each control submitted. The ceremony pages themselves use
 * native elements only.
 */
export const Route = createFileRoute('/aria')({
  component: AriaPage,
});

function AriaPage() {
  return (
    <CeremonyPage title="React Aria under the policy">
      <form method="post" action="/stub/echo" className="flex flex-col gap-4">
        <Checkbox
          name="remember"
          value="yes"
          className="spike-checkbox flex cursor-pointer items-center gap-2 text-sm"
        >
          <span
            aria-hidden="true"
            className="spike-checkbox-box border-input rounded-control inline-block size-4 border"
          />
          Remember this device
        </Checkbox>
        <Select
          name="locale"
          defaultSelectedKey="en"
          className="spike-select flex flex-col gap-1.5"
        >
          <Label className="text-sm font-medium">Language</Label>
          <AriaButton className="border-input rounded-control flex h-9 items-center border px-3 text-sm">
            <SelectValue />
          </AriaButton>
          <Popover className="bg-card border-border border">
            <ListBox className="p-1">
              <ListBoxItem id="en" className="px-2 py-1 text-sm">
                English
              </ListBoxItem>
              <ListBoxItem id="ja" className="px-2 py-1 text-sm">
                日本語
              </ListBoxItem>
            </ListBox>
          </Popover>
        </Select>
        <button
          type="submit"
          className="bg-primary text-primary-foreground h-9 px-4 text-sm"
        >
          Save
        </button>
      </form>
    </CeremonyPage>
  );
}
