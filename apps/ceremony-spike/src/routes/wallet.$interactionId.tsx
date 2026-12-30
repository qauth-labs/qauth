import { createFileRoute } from '@tanstack/react-router';

import { CeremonyPage } from '../components/ceremony-page';
import {
  CEREMONY_PAGE_PREFIX,
  INTERACTION_API_PREFIX,
  WALLET_STEP,
} from '../contract';
import walletPollScript from '../enhance/wallet-poll.js?url';
import { readStep } from '../server/read-step';

/** How often the page asks whether the wallet has answered. */
const POLL_INTERVAL_MS = 500;

/**
 * The wallet sign-in's QR page, `/ui/wallet/{id}`: a stand-in for the auth
 * server's pending page (#620 moves the real one). The QR code is inline SVG,
 * as the auth server's encoder writes it, with no `style` attribute. The
 * poller is a file from 'self' (enhance/wallet-poll.js).
 */
export const Route = createFileRoute('/wallet/$interactionId')({
  loader: ({ params }) => readStep({ data: params.interactionId }),
  head: () => ({ scripts: [{ src: walletPollScript, type: 'module' }] }),
  component: WalletPage,
});

function WalletPage() {
  const result = Route.useLoaderData();
  if (result.kind === 'gone' || result.read.step !== WALLET_STEP) {
    return (
      <CeremonyPage title="This sign-in has moved on">
        <p>Reload the page to continue.</p>
      </CeremonyPage>
    );
  }
  const { interactionId } = result;
  return (
    <CeremonyPage title="Present a credential">
      <p>Scan this code with the wallet on your other device.</p>
      <QrPlaceholder />
      <div
        id="wallet-status"
        role="status"
        aria-live="polite"
        data-status-url={`${INTERACTION_API_PREFIX}/${interactionId}/wallet-status`}
        data-poll-ms={POLL_INTERVAL_MS}
      >
        Waiting for your wallet…
      </div>
      <noscript>
        <p className="text-muted-foreground text-sm">
          This page updates itself when JavaScript is enabled.{' '}
          <a href={`${CEREMONY_PAGE_PREFIX}${interactionId}`}>
            Check whether your wallet has responded
          </a>
          .
        </p>
      </noscript>
    </CeremonyPage>
  );
}

/** A fixed 21×21 pattern in the QR code's markup: `<svg>` and `<rect>`, no `style`. */
function QrPlaceholder() {
  const cells: Array<[number, number]> = [];
  for (let y = 0; y < 21; y += 1) {
    for (let x = 0; x < 21; x += 1) {
      if ((x * 7 + y * 13 + x * y) % 3 === 0) cells.push([x, y]);
    }
  }
  return (
    <svg
      role="img"
      aria-label="QR code for your wallet"
      viewBox="0 0 21 21"
      width="168"
      height="168"
      shapeRendering="crispEdges"
    >
      <rect width="21" height="21" fill="#fff" />
      {cells.map(([x, y]) => (
        <rect key={`${x}-${y}`} x={x} y={y} width="1" height="1" fill="#000" />
      ))}
    </svg>
  );
}
