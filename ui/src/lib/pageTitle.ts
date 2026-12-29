/**
 * The browser tab title for a page. Every route used to say "Cloistr Signer",
 * so history, tabs and screen readers could not tell the pages apart.
 */
const APP = 'Cloistr Signer';

const PAGES: Record<string, string> = {
  '/dashboard': 'Dashboard',
  '/keys': 'Keys',
  '/requests': 'Requests',
  '/apps': 'Apps',
  '/frost': 'Threshold keys',
  '/settings': 'Settings',
  '/users': 'Users',
};

export function pageTitle(pathname: string, signedIn: boolean): string {
  if (!signedIn) return `Welcome · ${APP}`;
  const page = PAGES[pathname.replace(/\/+$/, '') || '/'];
  return page ? `${page} · ${APP}` : APP;
}
