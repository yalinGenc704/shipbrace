import assert from "node:assert/strict";
import { test } from "node:test";
import { HOME_POLICY, homePage, isHomePage, STRICT_POLICY } from "../src/home-page.ts";

/** The site's files as Cloudflare served the home page on 29 November 2026: two policies and "noindex". */
function filesAnswering(status = 200) {
  const asked: string[] = [];
  return {
    asked,
    fetch: async (request: Request) => {
      asked.push(new URL(request.url).pathname);
      const headers = new Headers({ "content-type": "text/html", etag: '"abc"', "x-robots-tag": "noindex" });
      headers.append("content-security-policy", HOME_POLICY);
      headers.append("content-security-policy", "default-src 'self'; script-src 'self'");
      return new Response(status === 304 ? null : "<!doctype html><title>ShipBrace</title>", { status, headers });
    },
  };
}

test("the home page is sent with exactly one policy, the one that allows the spam check", async () => {
  const files = filesAnswering();
  const page = await homePage(new Request("https://example.test/"), files);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("content-security-policy"), HOME_POLICY, "one policy, not two joined");
  assert.match(page.headers.get("content-security-policy")!, /script-src 'self' https:\/\/challenges\.cloudflare\.com;/);
  assert.equal(page.headers.get("x-robots-tag"), null, "search engines may list it");
  assert.equal(await page.text(), "<!doctype html><title>ShipBrace</title>", "the page itself is unchanged");
  assert.deepEqual(files.asked, ["/"]);
});

test("the home page keeps every other security header and the file's own caching headers", async () => {
  const page = await homePage(new Request("https://example.test/"), filesAnswering());
  for (const name of ["strict-transport-security", "x-content-type-options", "x-frame-options", "referrer-policy", "cross-origin-opener-policy", "cross-origin-resource-policy", "permissions-policy"]) {
    assert.ok(page.headers.get(name), name);
  }
  assert.equal(page.headers.get("x-frame-options"), "DENY");
  assert.equal(page.headers.get("etag"), '"abc"');
  assert.equal(page.headers.get("content-type"), "text/html");
});

test("someone signed in gets the strict policy: their repositories and reports are on this address too", async () => {
  const cookie = `__Host-shipbrace=${"a".repeat(43)}`;
  const page = await homePage(new Request("https://example.test/", { headers: { cookie } }), filesAnswering());
  assert.equal(page.headers.get("content-security-policy"), STRICT_POLICY);
  assert.doesNotMatch(page.headers.get("content-security-policy")!, /challenges\.cloudflare\.com/);
  // Something that is not shaped like a sign-in changes nothing.
  const other = await homePage(new Request("https://example.test/", { headers: { cookie: "__Host-shipbrace=x; theme=dark" } }), filesAnswering());
  assert.equal(other.headers.get("content-security-policy"), HOME_POLICY);
});

test("the answer is never shared between visitors or reused without asking again", async () => {
  const page = await homePage(new Request("https://example.test/"), filesAnswering());
  assert.equal(page.headers.get("cache-control"), "private, no-cache");
  assert.match(page.headers.get("vary") ?? "", /cookie/i);
});

test("a 'not changed' answer keeps its status", async () => {
  const page = await homePage(new Request("https://example.test/"), filesAnswering(304));
  assert.equal(page.status, 304);
  assert.equal(page.headers.get("x-robots-tag"), null);
});

test("only a plain request for the home page itself is handled this way", () => {
  assert.equal(isHomePage(new Request("https://example.test/")), true);
  assert.equal(isHomePage(new Request("https://example.test/?ref=x")), true);
  assert.equal(isHomePage(new Request("https://example.test/", { method: "HEAD" })), true);
  assert.equal(isHomePage(new Request("https://example.test/", { method: "POST" })), false);
  assert.equal(isHomePage(new Request("https://example.test/privacy")), false);
  assert.equal(isHomePage(new Request("https://example.test/reviews/x")), false);
  assert.equal(isHomePage(new Request("https://example.test/index.html")), false);
});
