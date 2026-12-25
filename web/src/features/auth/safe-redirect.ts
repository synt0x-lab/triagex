/**
 * Returns target if it is a safe place to go after login, otherwise "/".
 *
 * The target comes from the URL (?redirect=…), i.e. from whoever crafted the link.
 * Only same-origin paths are accepted, so a link like
 * /login?redirect=https://evil.example cannot turn the login page into an open
 * redirect that sends freshly logged-in users to a phishing site.
 */
export function safeRedirect(target: unknown): string {
  if (typeof target !== 'string' || !target.startsWith('/')) {
    return '/';
  }
  // Protocol-relative URLs ("//evil.example") and backslash variants that some
  // browsers normalize to them ("/\evil.example").
  if (target.startsWith('//') || target.startsWith('/\\')) {
    return '/';
  }

  let url: URL;
  try {
    url = new URL(target, globalThis.location.origin);
  } catch {
    return '/';
  }
  if (url.origin !== globalThis.location.origin || url.pathname === '/login') {
    return '/';
  }
  return url.pathname + url.search + url.hash;
}
