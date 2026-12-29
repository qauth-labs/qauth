import { Card, CardContent, CardHeader } from '@qauth-labs/ui';
import type { ReactNode } from 'react';

/** One ceremony screen: a single column, phone first, in a `libs/ui` card. */
export function CeremonyPage({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <main className="bg-background flex min-h-dvh items-start justify-center px-4 py-12">
      <Card className="w-full max-w-sm">
        <CardHeader>
          {/* CardTitle's own heading is an h3: a page's one title is its h1. */}
          <h1 className="font-sans text-lg leading-snug font-semibold tracking-tight">
            {title}
          </h1>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">{children}</CardContent>
      </Card>
    </main>
  );
}
