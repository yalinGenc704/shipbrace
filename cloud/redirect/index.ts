/**
 * app.shipbrace.com and www.shipbrace.com: the site lives on the bare domain
 * since 2026-11-29. Every visit is sent to the same page there, so old links
 * keep working, including the report links in GitHub checks posted before the
 * move.
 *
 * A temporary redirect (302) for the first week: browsers keep a permanent one
 * for good, which would trap visitors in a loop if the move had to be undone.
 * Change it to 301 once the move has held (domain-move-plan-2026-11-29.md,
 * parent folder, step 7).
 *
 * GitHub's push messages are the one exception. GitHub does not follow
 * redirects, so a message still addressed to the old host is passed on to the
 * new one: the body unchanged (the signature covers it) and only GitHub's own
 * headers. The GitHub App's webhook address points to the new host once the
 * move is done; this keeps pushes reviewed in between.
 *
 * Anything else that is not a page visit (a form or button in a tab left open
 * on the old address) gets a short note to reload, since a redirected POST
 * would arrive as a different request and fail in a confusing way.
 */
const SITE = "https://shipbrace.com";
const WEBHOOK = "/api/github/webhook";
/** The old hosts say it themselves, for someone who opens an old link and has never visited the new address. */
const HSTS = "max-age=15552000; includeSubDomains";

/** The headers GitHub's push messages need: what the message is, and its signature. */
function githubHeaders(from: Headers): Headers {
  const headers = new Headers();
  for (const [name, value] of from) {
    if (name === "content-type" || name === "user-agent" || name.startsWith("x-github-") || name.startsWith("x-hub-signature")) {
      headers.set(name, value);
    }
  }
  return headers;
}

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === WEBHOOK) {
      return fetch(`${SITE}${WEBHOOK}`, { method: "POST", headers: githubHeaders(request.headers), body: request.body });
    }
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("ShipBrace has moved to https://shipbrace.com. Reload the page there and try again.\n", {
        status: 410,
        headers: { "content-type": "text/plain; charset=utf-8", "strict-transport-security": HSTS },
      });
    }
    return new Response(null, { status: 302, headers: { location: `${SITE}${url.pathname}${url.search}`, "strict-transport-security": HSTS } });
  },
};
