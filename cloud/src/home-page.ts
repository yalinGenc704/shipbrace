/**
 * The home page's headers, set here in code instead of in app/public/_headers.
 *
 * The home page is the one page that loads a script from another site
 * (Cloudflare Turnstile, the waitlist's spam check) and the one page search
 * engines should list. _headers says so with a "/" rule that detaches the
 * strict policy and the "noindex" set for every path, but on the live site
 * (29 November 2026) the home page still answered with both policies and
 * "noindex", even with a second rule for /index.html. Browsers enforce every
 * policy they get, so the strict one blocked the spam check. Here the Worker
 * fetches the page itself and sends exactly one set of headers.
 *
 * The other security headers repeat the "/*" rule in _headers: keep the two in
 * step. cloud/wrangler.jsonc sends "/" to the Worker first (`run_worker_first`).
 */

/** The strict policy plus Turnstile's script and frame, from challenges.cloudflare.com only. */
export const HOME_POLICY =
  "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const SECURITY_HEADERS: Record<string, string> = {
  "Content-Security-Policy": HOME_POLICY,
  "Strict-Transport-Security": "max-age=15552000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
};

/** Whether this request is for the home page itself (not a file, not another page). */
export function isHomePage(request: Request): boolean {
  return (request.method === "GET" || request.method === "HEAD") && new URL(request.url).pathname === "/";
}

/** The home page from the site's own files, with one policy and nothing that keeps it out of search. */
export async function homePage(request: Request, assets: { fetch: (request: Request) => Promise<Response> }): Promise<Response> {
  const page = await assets.fetch(request);
  const headers = new Headers(page.headers);
  // Whatever the files' rules added: these are set once, below.
  headers.delete("Content-Security-Policy");
  headers.delete("X-Robots-Tag");
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) headers.set(name, value);
  return new Response(page.body, { status: page.status, statusText: page.statusText, headers });
}
