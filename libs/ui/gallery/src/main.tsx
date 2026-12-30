import './gallery.css';

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import { App } from './app';

// `?theme=light` or `?theme=dark` fixes the whole page, so the overlays (a dialog, a select's
// list), which open in a portal on <body>, show that mode too. Without it the system decides.
const theme = new URLSearchParams(window.location.search).get('theme');
if (theme === 'light' || theme === 'dark')
  document.documentElement.dataset['theme'] = theme;

const root = document.getElementById('root');
if (!root) throw new Error('index.html has no #root');
createRoot(root).render(
  <StrictMode>
    <App path={window.location.pathname} />
  </StrictMode>
);
