import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { beforeEach, test } from "node:test";
import { runSecurityReview, snapshotFromFiles } from "@shipbrace/guardrails";
import { Hono } from "hono";
import { allowHit } from "../src/rate-window.ts";
import { accountRoutes, allowed, forgetInstallation, networkOf, PER_MINUTE, reviewsPushes, installationIsSetUp, installationSwitches, NOTICE_VERSION } from "../src/accounts.ts";
import { decrypt, encrypt, randomToken } from "../src/crypto.ts";
import type { Env } from "../src/env.ts";
import { parseRepoLink } from "../src/github-user.ts";
import { d1History } from "../src/history-d1.ts";
import { fakeD1 } from "./fake-d1.ts";
import { forgetOldProblems, recordProblem } from "../src/problems.ts";

/**
 * Sign-in and paste-a-link, against a stand-in GitHub. Each test is one way
 * someone could try to get more than they should.
 */

const ORIGIN = "https://app.shipbrace.test";
const KEY = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
const PEM = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" }).toString();

/** Repositories the stand-in GitHub knows, and what our test person may do with each. */
const REPOS: Record<string, { id: number; private: boolean; push: boolean; pull: boolean; admin?: boolean; installed: number | null }> = {
  "ada/shop": { id: 101, private: true, push: true, pull: true, installed: 7 },
  "ada/fresh": { id: 102, private: false, push: true, pull: true, installed: null },
  "stranger/bank": { id: 201, private: false, push: false, pull: true, installed: 9 },
};

let queued: unknown[];
let env: Env;
let app: Hono<{ Bindings: Env }>;

function fakeGitHub(): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const path = url.pathname;
    if (url.host === "github.com" && path === "/login/oauth/access_token") {
      return Response.json({ access_token: "user-token", expires_in: 28800, refresh_token: "refresh-token" });
    }
    if (path === "/user") return Response.json({ id: 5, login: "ada" });
    if (path === "/user/installations") return Response.json({ installations: [{ id: 7, account: { login: "ada", id: 5, type: "User" } }] });
    if (path === "/user/installations/7/repositories") {
      return Response.json({ repositories: [repoBody("ada/shop")] });
    }
    const byName = path.match(/^\/repos\/([^/]+)\/([^/]+)(\/.*)?$/);
    if (byName) {
      const full = `${byName[1]}/${byName[2]}`;
      const repo = REPOS[full];
      if (!repo) return new Response("not found", { status: 404 });
      if (byName[3] === "/installation") {
        return repo.installed ? Response.json({ id: repo.installed }) : new Response("not found", { status: 404 });
      }
      if (byName[3]?.startsWith("/commits/")) return Response.json({ sha: "c".repeat(40) });
      // A private repository the App is not on is invisible, as on GitHub.
      if (repo.private && !repo.installed) return new Response("not found", { status: 404 });
      return Response.json(repoBody(full));
    }
    const byId = path.match(/^\/repositories\/(\d+)$/);
    if (byId) {
      const entry = Object.entries(REPOS).find(([, r]) => r.id === Number(byId[1]));
      return entry && entry[1].pull ? Response.json(repoBody(entry[0])) : new Response("not found", { status: 404 });
    }
    return new Response("unexpected call in test", { status: 500 });
  }) as typeof fetch;
}

function repoBody(full: string) {
  const [owner, name] = full.split("/");
  const r = REPOS[full]!;
  return { id: r.id, name, private: r.private, default_branch: "main", owner: { login: owner, id: 1 }, permissions: { push: r.push, pull: r.pull, admin: Boolean(r.admin) } };
}

beforeEach(() => {
  globalThis.fetch = fakeGitHub();
  queued = [];
  env = {
    DB: fakeD1(),
    REVIEWS: { send: async (job: unknown) => void queued.push(job) } as never,
    REVIEWER: {} as never,
    ASSETS: {} as never,
    PUBLIC_URL: ORIGIN,
    AI_REVIEW: "off",
    ALLOWED_GITHUB_IDS: "everyone",
    PACKAGE_LOOKUP: "on",
    GITHUB_APP_ID: "12345",
    DAILY_REVIEW_LIMIT: "200",
    GITHUB_CLIENT_ID: "client-id",
    GITHUB_APP_SLUG: "shipbrace-test",
    GITHUB_PRIVATE_KEY: PEM,
    GITHUB_CLIENT_SECRET: "client-secret",
    SESSION_KEY: KEY,
  };
  app = new Hono<{ Bindings: Env }>().route("/", accountRoutes() as never);
});

const call = (path: string, init: RequestInit = {}, cookie = "") =>
  app.request(`${ORIGIN}${path}`, { ...init, headers: { ...(cookie ? { cookie } : {}), ...init.headers } }, env);

const post = (path: string, body: unknown, cookie: string, origin = ORIGIN) =>
  call(path, { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json", origin } }, cookie);

/** Signs the test person in the way a browser would, and returns their cookie. */
async function signIn(acceptNotice = true): Promise<string> {
  const start = await call("/auth/login?return=/reviews/x");
  const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  const back = await call(`/auth/callback?code=abc&state=${state}`, {}, stateCookie);
  assert.equal(back.status, 302);
  assert.equal(back.headers.get("location"), "/reviews/x", "returned where they started");
  const session = back.headers.getSetCookie().find((c) => c.startsWith("__Host-shipbrace="))!.split(";")[0]!;
  if (acceptNotice) assert.equal((await post("/api/notice", { version: NOTICE_VERSION }, session)).status, 200);
  return session;
}

// --- signing in ---------------------------------------------------------------------

test("a sign-in cookie that opens nothing is taken back, and nothing is sent when none came", async () => {
  const dead = `__Host-shipbrace=${"a".repeat(43)}`;
  for (const path of ["/api/me", "/api/repos"]) {
    const answer = await call(path, {}, dead);
    assert.match(answer.headers.get("set-cookie") ?? "", /^__Host-shipbrace=; .*Max-Age=0/, path);
    assert.equal((await call(path)).headers.get("set-cookie"), null, `${path} without a cookie`);
  }
  // A real sign-in is left alone.
  const cookie = await signIn();
  assert.equal((await call("/api/me", {}, cookie)).headers.get("set-cookie"), null);
});

test("a return address that points to another site is not followed after sign-in", async () => {
  const start = await call("/auth/login?return=/reviews/x");
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  const back = await call(`/auth/callback?code=abc&state=${state}`, {}, `__Host-shipbrace-state=${state}.${encodeURIComponent("//evil.example/x")}`);
  assert.equal(back.status, 302);
  assert.equal(back.headers.get("location"), "/");
});

test("a return address with a dot in it is kept whole", async () => {
  const start = await call("/auth/login?return=/reviews/a.b.c");
  const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  const back = await call(`/auth/callback?code=abc&state=${state}`, {}, stateCookie);
  assert.equal(back.status, 302);
  assert.equal(back.headers.get("location"), "/reviews/a.b.c");
});

test("a sign-in that this browser did not start is refused", async () => {
  const start = await call("/auth/login");
  const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
  assert.equal((await call(`/auth/callback?code=abc&state=${randomToken()}`, {}, stateCookie)).status, 400, "wrong state");
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  assert.equal((await call(`/auth/callback?code=abc&state=${state}`)).status, 400, "no state cookie");
});

test("the session cookie cannot be read by page scripts or sent by other sites", async () => {
  const start = await call("/auth/login");
  const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  const back = await call(`/auth/callback?code=abc&state=${state}`, {}, stateCookie);
  const cookie = back.headers.getSetCookie().find((c) => c.startsWith("__Host-shipbrace="))!;
  for (const flag of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"]) assert.ok(cookie.includes(flag), flag);
});

test("after sign-in, nobody is sent anywhere else than this site", async () => {
  const start = await call("/auth/login?return=//evil.example/steal");
  const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  const back = await call(`/auth/callback?code=abc&state=${state}`, {}, stateCookie);
  assert.equal(back.headers.get("location"), "/");
});

test("the stored GitHub token is encrypted, and the cookie itself is not stored", async () => {
  const cookie = await signIn();
  const value = cookie.split("=")[1]!;
  const row = await env.DB.prepare("SELECT * FROM sessions").first<Record<string, string>>();
  assert.ok(row);
  assert.ok(!JSON.stringify(row).includes(value), "cookie value not in the database");
  assert.ok(!JSON.stringify(row).includes("user-token"), "token not stored in the clear");
  assert.equal(await decrypt(KEY, row.token!), "user-token");
});

test("signing out ends the session on the server, not only in the browser", async () => {
  const cookie = await signIn();
  assert.equal((await call("/auth/logout", { method: "POST", headers: { origin: ORIGIN } }, cookie)).status, 200);
  assert.equal((await call("/api/repos", {}, cookie)).status, 401, "the old cookie no longer works");
});

// --- changes only from this site's own pages ------------------------------------------

test("another website cannot make a signed-in visitor start a review", async () => {
  const cookie = await signIn();
  assert.equal((await post("/api/repos", { link: "ada/shop" }, cookie, "https://evil.example")).status, 403);
  const form = await call("/api/repos", { method: "POST", body: "link=ada/shop", headers: { origin: ORIGIN, "content-type": "application/x-www-form-urlencoded" } }, cookie);
  assert.equal(form.status, 403, "a plain form post is refused");
  assert.equal(queued.length, 0);
});

// --- pasting a link ---------------------------------------------------------------------

test("nothing is reviewed before the notices are accepted", async () => {
  const cookie = await signIn(false);
  const response = await post("/api/repos", { link: "https://github.com/ada/shop" }, cookie);
  assert.equal(response.status, 403);
  assert.equal(((await response.json()) as { status: string }).status, "notice");
  assert.equal(queued.length, 0);
});

test("pasting your own repository queues a review of its latest commit and sets the installation up", async () => {
  const cookie = await signIn();
  const response = await post("/api/repos", { link: "https://github.com/ada/shop.git" }, cookie);
  assert.equal(((await response.json()) as { status: string }).status, "queued");
  assert.deepEqual(queued, [{ installationId: 7, githubId: 101, ranBy: ME, owner: "ada", repo: "shop", sha: "c".repeat(40) }]);
  assert.equal(await installationIsSetUp(env.DB, 7), true, "its later pushes are reviewed too");
});

test("someone else's repository cannot be reviewed, even a public one", async () => {
  const cookie = await signIn();
  const response = await post("/api/repos", { link: "https://github.com/stranger/bank" }, cookie);
  assert.equal(response.status, 403);
  assert.equal(((await response.json()) as { status: string }).status, "not-yours");
  assert.equal(queued.length, 0);
  assert.equal(await installationIsSetUp(env.DB, 9), false);
});

test("a repository the App is not on yet asks for one click on GitHub", async () => {
  const cookie = await signIn();
  const body = (await (await post("/api/repos", { link: "ada/fresh" }, cookie)).json()) as { status: string; installUrl: string };
  assert.equal(body.status, "needs-install");
  assert.equal(body.installUrl, "https://github.com/apps/shipbrace-test/installations/new");
});

test("a link that isn't a GitHub repository is refused plainly", async () => {
  const cookie = await signIn();
  for (const link of ["https://gitlab.com/ada/shop", "not a link", "https://github.com/ada", "https://evil.example/github.com/ada/shop"]) {
    assert.equal((await post("/api/repos", { link }, cookie)).status, 400, link);
  }
});

test("one person can start only so many reviews an hour", async () => {
  const cookie = await signIn();
  for (let i = 0; i < 10; i++) await post("/api/repos", { link: "ada/shop" }, cookie);
  assert.equal((await post("/api/repos", { link: "ada/shop" }, cookie)).status, 429);
  assert.equal(queued.length, 10);
});

test("setting up an installation that isn't yours is refused", async () => {
  const cookie = await signIn();
  assert.equal((await post("/api/installations/9/setup", {}, cookie)).status, 403);
  assert.equal((await post("/api/installations/7/setup", {}, cookie)).status, 200);
  assert.equal(await installationIsSetUp(env.DB, 9), false);
});

// --- reading kept reviews -----------------------------------------------------------------

/** The test person is GitHub user 5; `ranBy` is who started the review. */
const ME = 5;

async function keep(githubId: number, repo: string, ranBy?: number) {
  const result = await runSecurityReview(snapshotFromFiles([{ path: "a.ts", content: "export const x = 1;" }]));
  return d1History(env.DB).record({
    githubId,
    installationId: 7,
    ...(ranBy === undefined ? {} : { ranBy }),
    owner: repo.split("/")[0]!,
    repo: repo.split("/")[1]!,
    commitSha: "d".repeat(40),
    conclusion: "success",
    title: "No proven problems",
    result,
    skipped: { notReadable: 0, tooLarge: 0, overLimit: 0, treeTruncated: false },
  });
}

test("a kept review opens only for someone GitHub lets see the repository", async () => {
  const mine = await keep(101, "ada/shop", ME);
  const cookie = await signIn();
  assert.equal((await call(`/api/reviews/${mine.reviewId}`, {}, cookie)).status, 200);
  assert.equal((await call(`/api/history/${mine.historyId}`, {}, cookie)).status, 200);
  assert.equal((await call(`/api/reviews/${mine.reviewId}`)).status, 401, "the link alone is no longer enough");

  REPOS["ada/shop"]!.pull = false;
  REPOS["ada/shop"]!.push = false;
  const other = await signIn();
  assert.equal((await call(`/api/reviews/${mine.reviewId}`, {}, other)).status, 404, "removed from the repository, removed from its reviews");
  assert.equal((await call(`/api/history/${mine.historyId}`, {}, other)).status, 404, "and from its history");
  REPOS["ada/shop"]!.pull = true;
  REPOS["ada/shop"]!.push = true;
});

test("being able to read a public repository is not enough to open its reports", async () => {
  const theirs = await keep(201, "stranger/bank", 99);
  const cookie = await signIn();
  const opened = await call(`/api/reviews/${theirs.reviewId}`, {}, cookie);
  assert.equal(opened.status, 404);
  assert.match(((await opened.json()) as { error: string }).error, /started a review/);
  const history = (await (await call(`/api/history/${theirs.historyId}`, {}, cookie)).json()) as { reviews: unknown[] };
  assert.deepEqual(history.reviews, [], "the history lists none of someone else's reviews");
});

test("someone else's review and a review that does not exist answer exactly alike", async () => {
  const theirs = await keep(201, "stranger/bank", 99);
  const cookie = await signIn();
  const real = await call(`/api/reviews/${theirs.reviewId}`, {}, cookie);
  const made_up = await call(`/api/reviews/${"x".repeat(theirs.reviewId.length)}`, {}, cookie);
  assert.equal(real.status, made_up.status);
  assert.deepEqual(await real.json(), await made_up.json());

  // A history opens (listing only one's own reviews) for anyone who can read
  // the repository on GitHub; for anyone else it answers like a made-up one.
  // (A new sign-in: what GitHub says about access is remembered per session for five minutes.)
  REPOS["stranger/bank"]!.pull = false;
  try {
    const fresh = await signIn();
    const realHistory = await call(`/api/history/${theirs.historyId}`, {}, fresh);
    const madeUpHistory = await call(`/api/history/${"y".repeat(theirs.historyId.length)}`, {}, fresh);
    assert.equal(realHistory.status, 404);
    assert.equal(realHistory.status, madeUpHistory.status);
    assert.deepEqual(await realHistory.json(), await madeUpHistory.json());
  } finally {
    REPOS["stranger/bank"]!.pull = true;
  }
});

test("when GitHub does not answer, a real review is refused like a missing one, not with an error", async () => {
  const theirs = await keep(201, "stranger/bank", 99);
  const cookie = await signIn();
  const working = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (url.includes("/repositories/")) throw new TypeError("network down");
    return working(input, init);
  }) as typeof fetch;
  try {
    const opened = await call(`/api/reviews/${theirs.reviewId}`, {}, cookie);
    assert.equal(opened.status, 404);
  } finally {
    globalThis.fetch = working;
  }
});

test("a teammate who is not an admin opens only the reviews they started", async () => {
  const theirs = await keep(101, "ada/shop", 99);
  const mine = await keep(101, "ada/shop", ME);
  const cookie = await signIn();
  assert.equal((await call(`/api/reviews/${theirs.reviewId}`, {}, cookie)).status, 404);
  assert.equal((await call(`/api/reviews/${mine.reviewId}`, {}, cookie)).status, 200);
  const history = (await (await call(`/api/history/${mine.historyId}`, {}, cookie)).json()) as { reviews: Array<{ id: string }> };
  assert.deepEqual(history.reviews.map((r) => r.id), [mine.reviewId]);
  const repos = (await (await call("/api/repos", {}, cookie)).json()) as { repositories: Array<{ latest: { id: string } | null }> };
  assert.equal(repos.repositories[0]?.latest?.id, mine.reviewId, "the dashboard shows the latest one they may open");
});

test("the repository's admins open every review of it, even ones kept before anyone was recorded", async () => {
  const theirs = await keep(101, "ada/shop", 99);
  const older = await keep(101, "ada/shop");
  REPOS["ada/shop"]!.admin = true;
  try {
    const cookie = await signIn();
    assert.equal((await call(`/api/reviews/${theirs.reviewId}`, {}, cookie)).status, 200);
    assert.equal((await call(`/api/reviews/${older.reviewId}`, {}, cookie)).status, 200);
    const history = (await (await call(`/api/history/${theirs.historyId}`, {}, cookie)).json()) as { reviews: unknown[] };
    assert.equal(history.reviews.length, 2);
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
});

test("pasting a link records who started the review", async () => {
  const cookie = await signIn();
  await post("/api/repos", { link: "ada/shop" }, cookie);
  assert.equal((queued[0] as { ranBy?: number }).ranBy, ME);
});

test("uninstalling deletes that installation's reviews and nothing else", async () => {
  const gone = await keep(101, "ada/shop");
  await env.DB.prepare("INSERT INTO installations (installation_id) VALUES (7)").run();
  await forgetInstallation(env.DB, 7, "all");
  assert.equal(await d1History(env.DB).review(gone.reviewId), null);
  assert.equal(await installationIsSetUp(env.DB, 7), false);
});

// --- the small pieces ------------------------------------------------------------------------

test("links are read the way people paste them", () => {
  for (const link of ["https://github.com/ada/shop", "github.com/ada/shop", "https://www.github.com/ada/shop/", "https://github.com/ada/shop.git", "git@github.com:ada/shop.git", "https://github.com/ada/shop/tree/main/src", "ada/shop"]) {
    assert.deepEqual(parseRepoLink(link), { owner: "ada", repo: "shop" }, link);
  }
  assert.equal(parseRepoLink("https://github.com/ada/.."), null);
});

test("an encrypted token cannot be altered or opened with another key", async () => {
  const sealed = await encrypt(KEY, "secret-token");
  assert.equal(await decrypt(KEY, sealed), "secret-token");
  // Change the second-to-last character to a different one. (It used to pick
  // the replacement by looking at the last character, so about one run in 64
  // "changed" an A into an A and the untouched token rightly opened.)
  const at = sealed.length - 2;
  const tampered = sealed.slice(0, at) + (sealed[at] === "A" ? "B" : "A") + sealed.slice(at + 1);
  assert.notEqual(tampered, sealed);
  await assert.rejects(decrypt(KEY, tampered));
  const otherKey = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
  await assert.rejects(decrypt(otherKey, sealed));
});

// --- invite-only ----------------------------------------------------------------------

test("while invite-only, an account not on the list gets no session at all", async () => {
  env.ALLOWED_GITHUB_IDS = "999";
  const start = await call("/auth/login");
  const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  const back = await call(`/auth/callback?code=abc&state=${state}`, {}, stateCookie);
  assert.equal(back.headers.get("location"), "/?invite-only=1");
  assert.ok(!back.headers.getSetCookie().some((c) => c.startsWith("__Host-shipbrace=")));
  assert.equal(await env.DB.prepare("SELECT count(*) AS n FROM users").first<{ n: number }>().then((r) => r?.n), 0, "nothing stored about them");
});

test("taking someone off the invite list ends their access immediately", async () => {
  env.ALLOWED_GITHUB_IDS = "5, 174497899";
  const cookie = await signIn();
  assert.equal((await call("/api/repos", {}, cookie)).status, 200);
  env.ALLOWED_GITHUB_IDS = "999";
  assert.equal((await call("/api/repos", {}, cookie)).status, 401);
  assert.equal(await env.DB.prepare("SELECT count(*) AS n FROM sessions").first<{ n: number }>().then((r) => r?.n), 0, "their session and stored token are gone");
});

test("the invite list goes by account number, and a lost setting lets nobody in", () => {
  assert.equal(allowed({ ALLOWED_GITHUB_IDS: "174497899" }, 174497899), true);
  assert.equal(allowed({ ALLOWED_GITHUB_IDS: "174497899" }, 5), false);
  assert.equal(allowed({ ALLOWED_GITHUB_IDS: "everyone" }, 5), true);
  // Missing, empty, or a name where a number belongs: closed, not open.
  assert.equal(allowed({}, 5), false, "missing");
  for (const setting of ["", " , ", "ada", "everyone, 5x", "*"]) {
    assert.equal(allowed({ ALLOWED_GITHUB_IDS: setting }, 5), false, setting);
  }
  assert.equal(allowed({ ALLOWED_GITHUB_IDS: "5,everyone" }, 7), false, "\"everyone\" only on its own");
  assert.equal(allowed({ ALLOWED_GITHUB_IDS: "NaN" }, Number.NaN), false);
});

test("a signed-in request larger than a link or a switch is refused", async () => {
  const cookie = await signIn();
  const big = await post("/api/notice", { version: "x".repeat(20_000) }, cookie);
  assert.equal(big.status, 413);
});

// --- the off switches ----------------------------------------------------------------

test("the package check can be switched off for your installation, and only yours", async () => {
  const cookie = await signIn();
  assert.equal((await post("/api/installations/7/settings", { packageLookup: false }, cookie)).status, 409, "not set up yet");
  await post("/api/repos", { link: "ada/shop" }, cookie);
  assert.deepEqual(await installationSwitches(env.DB, 7), { packageLookup: true, aiReview: false }, "the defaults the notices describe");

  assert.equal((await post("/api/installations/7/settings", { packageLookup: false }, cookie)).status, 200);
  assert.deepEqual(await installationSwitches(env.DB, 7), { packageLookup: false, aiReview: false });
  const listed = (await (await call("/api/installations", {}, cookie)).json()) as { installations: Array<{ id: number; packageLookup: boolean }> };
  assert.deepEqual(listed.installations.map((i) => [i.id, i.packageLookup]), [[7, false]]);

  assert.equal((await post("/api/installations/9/settings", { packageLookup: false }, cookie)).status, 403, "someone else's");
});

test("changing one switch leaves the other as it was", async () => {
  env.AI_REVIEW = "on";
  env.ANTHROPIC_API_KEY = "k";
  env.AI_ALLOWED_GITHUB_IDS = "5";
  const cookie = await signIn();
  await post("/api/repos", { link: "ada/shop" }, cookie);
  assert.equal((await post("/api/installations/7/settings", { aiReview: true }, cookie)).status, 200);
  assert.equal((await post("/api/installations/7/settings", { packageLookup: false }, cookie)).status, 200);
  assert.deepEqual(await installationSwitches(env.DB, 7), { packageLookup: false, aiReview: true });
  // Sending the value it already has is still a success, not "set up first".
  assert.equal((await post("/api/installations/7/settings", { packageLookup: false }, cookie)).status, 200);
  assert.equal((await post("/api/installations/7/settings", { packageLookup: true, aiReview: false }, cookie)).status, 200);
  assert.deepEqual(await installationSwitches(env.DB, 7), { packageLookup: true, aiReview: false });
});

test("the AI step cannot be switched on before it is offered", async () => {
  const cookie = await signIn();
  await post("/api/repos", { link: "ada/shop" }, cookie);
  assert.equal((await post("/api/installations/7/settings", { aiReview: true }, cookie)).status, 403);
  assert.deepEqual(await installationSwitches(env.DB, 7), { packageLookup: true, aiReview: false });
});

test("an installation nobody set up sends nothing anywhere", async () => {
  assert.deepEqual(await installationSwitches(env.DB, 12345), { packageLookup: false, aiReview: false });
});

test("only the account's owner or a repository admin can set up or change an organisation's installation", async () => {
  const base = fakeGitHub();
  // ada sees two organisation installations: one where she can only read, one where she is an admin.
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const org = (id: number, admin: boolean) =>
      Response.json({ repositories: [{ id: 300 + id, name: "site", private: true, default_branch: "main", owner: { login: "acme", id: 2 }, permissions: { pull: true, push: admin, admin } }] });
    if (url.pathname === "/user/installations") {
      return Response.json({
        installations: [
          { id: 7, account: { login: "ada", id: 5, type: "User" } },
          { id: 11, account: { login: "acme", id: 50, type: "Organization" } },
          { id: 12, account: { login: "acme-labs", id: 51, type: "Organization" } },
        ],
      });
    }
    if (url.pathname === "/user/installations/11/repositories") return org(11, false);
    if (url.pathname === "/user/installations/12/repositories") return org(12, true);
    return base(input, init);
  }) as typeof fetch;

  const cookie = await signIn();
  assert.equal((await post("/api/installations/11/setup", {}, cookie)).status, 403, "read-only member");
  assert.equal(await installationIsSetUp(env.DB, 11), false);
  assert.equal((await post("/api/installations/12/setup", {}, cookie)).status, 200, "admin of a repository");
  assert.equal((await post("/api/installations/7/setup", {}, cookie)).status, 200, "her own account");
  await env.DB.prepare("INSERT INTO installations (installation_id, set_up_by) VALUES (11, 5)").run();
  assert.equal((await post("/api/installations/11/settings", { packageLookup: false }, cookie)).status, 403);
  const listed = (await (await call("/api/installations", {}, cookie)).json()) as { installations: Array<{ id: number }> };
  assert.deepEqual(listed.installations.map((i) => i.id).sort((a, b) => a - b), [7, 12], "a read-only member does not see the switches");
});

test("pasting a link with write access reviews it once, but sets up the installation only for a manager", async () => {
  const base = fakeGitHub();
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    // Same installation number as ada's, but now owned by an organisation where she is not an admin.
    if (url.pathname === "/user/installations") {
      return Response.json({ installations: [{ id: 7, account: { login: "acme", id: 50, type: "Organization" } }] });
    }
    if (url.pathname === "/user/installations/7/repositories") {
      return Response.json({ repositories: [{ id: 101, name: "shop", private: false, default_branch: "main", owner: { login: "acme", id: 50 }, permissions: { pull: true, push: true, admin: false } }] });
    }
    return base(input, init);
  }) as typeof fetch;
  const cookie = await signIn();
  assert.equal((await post("/api/repos", { link: "ada/shop" }, cookie)).status, 200);
  assert.equal(queued.length, 1, "the review she asked for still runs");
  assert.equal(await installationIsSetUp(env.DB, 7), false, "but later pushes are not signed up");
});

test("an account whose name matches someone's old name is not theirs", async () => {
  const base = fakeGitHub();
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    if (url.pathname === "/user/installations") return Response.json({ installations: [{ id: 13, account: { login: "ada", id: 77, type: "Organization" } }] });
    if (url.pathname === "/user/installations/13/repositories") return Response.json({ repositories: [] });
    return base(input, init);
  }) as typeof fetch;
  const cookie = await signIn();
  assert.equal((await post("/api/installations/13/setup", {}, cookie)).status, 403);
});

test("signing in, setting up, changing a switch, signing out and removal are recorded", async () => {
  const cookie = await signIn();
  await post("/api/installations/7/setup", {}, cookie);
  await post("/api/installations/7/setup", {}, cookie);
  await post("/api/installations/9/settings", { packageLookup: false }, cookie);
  await post("/api/installations/7/settings", { packageLookup: false }, cookie);
  await post("/auth/logout", {}, cookie);
  await forgetInstallation(env.DB, 7, "all");
  const { results } = await env.DB.prepare("SELECT actor, action, target, detail FROM audit_log ORDER BY id").all<{
    actor: number | null;
    action: string;
    target: string | null;
    detail: string | null;
  }>();
  assert.deepEqual(results.map((r) => r.action), [
    "sign-in",
    "notices-accepted",
    "installation-set-up",
    "refused",
    "switches-changed",
    "sign-out",
    "installation-removed",
  ]);
  const changed = results.find((r) => r.action === "switches-changed")!;
  assert.equal(changed.actor, 5);
  assert.equal(changed.target, "7");
  assert.deepEqual(JSON.parse(changed.detail!), { package_lookup: 0 });
  assert.ok(!results.some((r) => /user-token|refresh-token/.test(JSON.stringify(r))), "no token is ever recorded");
});

test("only people on the AI list can switch the AI step on or see it offered", async () => {
  env.AI_REVIEW = "on";
  env.ANTHROPIC_API_KEY = "k";
  const cookie = await signIn();
  await post("/api/repos", { link: "ada/shop" }, cookie);
  env.AI_ALLOWED_GITHUB_IDS = "999";
  assert.equal((await post("/api/installations/7/settings", { aiReview: true }, cookie)).status, 403);
  let listed = (await (await call("/api/installations", {}, cookie)).json()) as { aiAvailable: boolean };
  assert.equal(listed.aiAvailable, false);
  env.AI_ALLOWED_GITHUB_IDS = "5";
  assert.equal((await post("/api/installations/7/settings", { aiReview: true }, cookie)).status, 200);
  listed = (await (await call("/api/installations", {}, cookie)).json()) as { aiAvailable: boolean };
  assert.equal(listed.aiAvailable, true);
});

/** A stand-in for the rate counters, using the real counting rule with smaller limits. */
const seen: number[] = [];
function fakeCounters(limit: number): NonNullable<Env["RATE_COUNTER"]> {
  const times = new Map<string, number[]>();
  return {
    idFromName: (name: string) => name,
    get: (id: string) => ({
      hit: async (_key: string, asked: number) => {
        seen.push(asked);
        const list = times.get(id) ?? [];
        times.set(id, list);
        return allowHit(list, Date.now(), Math.min(limit, asked), 60_000);
      },
    }),
  } as unknown as NonNullable<Env["RATE_COUNTER"]>;
}

test("a signed-in person sending too many requests a minute is told to wait", async () => {
  const cookie = await signIn();
  env.RATE_COUNTER = fakeCounters(3);
  for (let i = 0; i < 3; i++) assert.equal((await call("/api/me", {}, cookie)).status, 200);
  assert.equal((await call("/api/me", {}, cookie)).status, 429);
});

test("too many sign-in attempts or pasted links a minute are refused", async () => {
  env.RATE_COUNTER = fakeCounters(1);
  const login = () => app.request("/auth/login", { headers: { "cf-connecting-ip": "203.0.113.9" } }, env);
  assert.equal((await login()).status, 302);
  assert.equal((await login()).status, 429);
  env.RATE_COUNTER = undefined;
  const cookie = await signIn();
  env.RATE_COUNTER = fakeCounters(1);
  assert.equal((await post("/api/repos", { link: "ada/shop" }, cookie)).status, 200);
  assert.equal((await post("/api/repos", { link: "ada/shop" }, cookie)).status, 429);
});

test("the settings list says how many of the month's reviews an account has used", async () => {
  const cookie = await signIn();
  await post("/api/repos", { link: "ada/shop" }, cookie);
  await env.DB.prepare("INSERT INTO review_starts (installation_id) VALUES (7), (7)").run();
  const listed = (await (await call("/api/installations", {}, cookie)).json()) as {
    installations: Array<{ reviews: { used: number; limit: number; resetsOn: string } }>;
  };
  assert.equal(listed.installations[0]?.reviews.used, 2);
  assert.equal(listed.installations[0]?.reviews.limit, 50);
  assert.match(listed.installations[0]?.reviews.resetsOn ?? "", /^\d{4}-\d{2}-01T00:00:00\.000Z$/);
});

test("the limits asked for are 60 requests and 10 attempts a minute, and IPv6 counts by network", async () => {
  seen.length = 0;
  const cookie = await signIn();
  env.RATE_COUNTER = fakeCounters(1_000);
  await call("/api/me", {}, cookie);
  await post("/api/repos", { link: "ada/shop" }, cookie);
  await app.request("/auth/login", { headers: { "cf-connecting-ip": "203.0.113.9" } }, env);
  assert.deepEqual([...new Set(seen)].sort((a, b) => a - b), [PER_MINUTE.attempts, PER_MINUTE.api]);
  assert.deepEqual(PER_MINUTE, { api: 60, attempts: 10 });
  assert.equal(networkOf("2001:db8:aa:bb:1:2:3:4"), "2001:db8:aa:bb::/64");
  assert.equal(networkOf("2001:db8:aa:bb::9"), "2001:db8:aa:bb::/64");
  assert.equal(networkOf("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(networkOf("203.0.113.9"), "203.0.113.9");
});

test("only a repository's admins can switch push reviews off, and the webhook then ignores pushes", async () => {
  const cookie = await signIn();
  assert.equal((await post("/api/repos/101/settings", { reviewPushes: false }, cookie)).status, 403, "write access is not enough");
  assert.equal(await reviewsPushes(env.DB, 101), true, "on by default");
  REPOS["ada/shop"]!.admin = true;
  try {
    assert.equal((await post("/api/repos/101/settings", { reviewPushes: false }, cookie)).status, 200);
    assert.equal(await reviewsPushes(env.DB, 101), false);
    const listed = (await (await call("/api/repos", {}, cookie)).json()) as { repositories: Array<{ githubId: number; reviewPushes: boolean; canManage: boolean }> };
    assert.deepEqual(listed.repositories.find((r) => r.githubId === 101), { ...listed.repositories.find((r) => r.githubId === 101), reviewPushes: false, canManage: true });
    assert.equal((await post("/api/repos/101/settings", { reviewPushes: true }, cookie)).status, 200);
    assert.equal(await reviewsPushes(env.DB, 101), true);
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
});

test("before the current notices are accepted, switches can be turned off but not on", async () => {
  env.AI_REVIEW = "on";
  env.ANTHROPIC_API_KEY = "k";
  env.AI_ALLOWED_GITHUB_IDS = "5";
  const cookie = await signIn();
  await post("/api/repos", { link: "ada/shop" }, cookie);
  // The notices change after this person accepted them.
  await env.DB.prepare("UPDATE users SET notice_version = 'older' WHERE github_id = ?").bind(ME).run();
  assert.equal((await post("/api/installations/7/settings", { aiReview: true }, cookie)).status, 403, "the AI step stays off");
  assert.equal((await post("/api/installations/7/settings", { packageLookup: false }, cookie)).status, 200, "off never waits");
  assert.equal((await post("/api/installations/7/settings", { packageLookup: true }, cookie)).status, 403, "on waits");
  assert.deepEqual(await installationSwitches(env.DB, 7), { packageLookup: false, aiReview: false });
  REPOS["ada/shop"]!.admin = true;
  try {
    assert.equal((await post("/api/repos/101/settings", { reviewPushes: false }, cookie)).status, 200, "off never waits");
    assert.equal((await post("/api/repos/101/settings", { reviewPushes: true }, cookie)).status, 403, "on waits");
    assert.equal(await reviewsPushes(env.DB, 101), false);
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
});

test("a repository's admins can clear its history; everyone can clear the reviews they started", async () => {
  await keep(101, "ada/shop", ME);
  await keep(101, "ada/shop", 99);
  const cookie = await signIn();
  assert.equal((await post("/api/repos/101/clear-history", {}, cookie)).status, 403, "not an admin");
  const mine = (await (await post("/api/history/clear-mine", {}, cookie)).json()) as { deleted: number; hidden: number };
  assert.deepEqual([mine.deleted, mine.hidden], [0, 1], "not an admin: her review leaves her view but stays for the admins");
  const kept = await env.DB.prepare("SELECT count(*) AS n FROM reviews WHERE ran_by IS NULL").first<{ n: number }>();
  assert.equal(kept?.n, 1);
  REPOS["ada/shop"]!.admin = true;
  try {
    const all = (await (await post("/api/repos/101/clear-history", {}, cookie)).json()) as { deleted: number };
    assert.equal(all.deleted, 2, "both reviews, as an admin");
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
  const left = await env.DB.prepare("SELECT count(*) AS n FROM reviews").first<{ n: number }>();
  assert.equal(left?.n, 0);
  const actions = (await env.DB.prepare("SELECT action FROM audit_log WHERE action IN ('history-cleared', 'refused')").all<{ action: string }>()).results.map((r) => r.action);
  assert.deepEqual(actions, ["refused", "history-cleared", "history-cleared"]);
});

// --- why a review stopped without a report (the dashboard used to wait for ever) ------

const stoppedBy = (ranBy: number | undefined, title = "Too many files to read right now") =>
  recordProblem(env.DB, {
    githubId: 101,
    installationId: 7,
    ...(ranBy === undefined ? {} : { ranBy }),
    commitSha: "c".repeat(40),
    title,
    message: "Nothing in this commit was checked. Push again after 06:25 UTC.",
  });

type Listed = { repositories: Array<{ githubId: number; problem: { title: string; message: string; createdAt: string } | null }> };

test("why a review stopped shows for whoever started it, and for the repository's admins", async () => {
  await stoppedBy(99, "someone else's");
  const cookie = await signIn();
  let listed = (await (await call("/api/repos", {}, cookie)).json()) as Listed;
  assert.equal(listed.repositories[0]?.problem, null, "a teammate does not see another's");

  await stoppedBy(ME);
  listed = (await (await call("/api/repos", {}, cookie)).json()) as Listed;
  assert.equal(listed.repositories[0]?.problem?.title, "Too many files to read right now");
  assert.match(listed.repositories[0]?.problem?.message ?? "", /Push again after/);

  await stoppedBy(99, "someone else's, newer");
  REPOS["ada/shop"]!.admin = true;
  try {
    listed = (await (await call("/api/repos", {}, cookie)).json()) as Listed;
    assert.equal(listed.repositories[0]?.problem?.title, "someone else's, newer", "an admin sees the newest");
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
});

test("why a review stopped is deleted with the history, the person's reviews, the repository, and after a week", async () => {
  const count = async () => (await env.DB.prepare("SELECT count(*) AS n FROM review_problems").first<{ n: number }>())?.n;
  const cookie = await signIn();

  await stoppedBy(ME);
  await stoppedBy(99);
  await post("/api/history/clear-mine", {}, cookie);
  assert.equal(await count(), 1, "hers went; the teammate's stays");

  await stoppedBy(undefined);
  REPOS["ada/shop"]!.admin = true;
  try {
    await post("/api/history/clear-mine", {}, cookie);
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
  assert.equal(await count(), 1, "as an admin, the unattributed one goes too, like the reports");

  REPOS["ada/shop"]!.admin = true;
  try {
    await post("/api/repos/101/clear-history", {}, cookie);
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
  assert.equal(await count(), 0, "clearing the repository's history clears these too");

  await stoppedBy(ME);
  await forgetInstallation(env.DB, 7, [101]);
  assert.equal(await count(), 0, "a repository removed from the App");
  await stoppedBy(ME);
  await forgetInstallation(env.DB, 7, "all");
  assert.equal(await count(), 0, "the App uninstalled");

  await stoppedBy(ME);
  await env.DB.prepare("UPDATE review_problems SET created_at = '2000-01-01T00:00:00.000Z'").run();
  await forgetOldProblems(env.DB).run();
  assert.equal(await count(), 0, "older than a week");
});

test("an old reason is not shown: only the last day's", async () => {
  await stoppedBy(ME);
  await env.DB.prepare("UPDATE review_problems SET created_at = '2000-01-01T00:00:00.000Z'").run();
  const cookie = await signIn();
  const listed = (await (await call("/api/repos", {}, cookie)).json()) as Listed;
  assert.equal(listed.repositories[0]?.problem, null);
});

test("someone who can edit an organisation's repository but not add it is told to ask its owners", async () => {
  REPOS["acme/site"] = { id: 301, private: false, push: true, pull: true, installed: null };
  try {
    const cookie = await signIn();
    const outcome = (await (await post("/api/repos", { link: "acme/site" }, cookie)).json()) as { status: string; message: string };
    assert.equal(outcome.status, "needs-install");
    assert.match(outcome.message, /Only the owners of acme/);
    const own = (await (await post("/api/repos", { link: "ada/fresh" }, cookie)).json()) as { message: string };
    assert.match(own.message, /review starts by itself/);
  } finally {
    delete REPOS["acme/site"];
  }
});

test("in a repository she administers, clearing her own reviews deletes them, and older unrecorded ones", async () => {
  REPOS["ada/shop"]!.admin = true;
  try {
    await keep(101, "ada/shop", ME);
    await keep(101, "ada/shop");
    await keep(101, "ada/shop", 99);
    const cookie = await signIn();
    const mine = (await (await post("/api/history/clear-mine", {}, cookie)).json()) as { deleted: number; hidden: number };
    assert.deepEqual([mine.deleted, mine.hidden], [2, 0], "hers and the unrecorded one; a teammate's stays");
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
});

test("uninstalling forgets the push switches, so a reinstall starts from the defaults", async () => {
  await keep(101, "ada/shop", ME);
  await env.DB.prepare("INSERT INTO repo_settings (github_id, review_pushes) VALUES (101, 0)").run();
  await forgetInstallation(env.DB, 7, "all");
  assert.equal(await reviewsPushes(env.DB, 101), true);
});

// --- deleting an account ----------------------------------------------------------------

const count = (table: string, where = "1") =>
  env.DB.prepare(`SELECT count(*) AS n FROM ${table} WHERE ${where}`).first<{ n: number }>().then((r) => r?.n ?? 0);

test("deleting an account needs the person's own name typed, and comes from this site", async () => {
  const cookie = await signIn();
  assert.equal((await post("/api/account/delete", {}, cookie)).status, 400);
  assert.equal((await post("/api/account/delete", { confirm: "someone-else" }, cookie)).status, 400);
  assert.equal((await post("/api/account/delete", { confirm: "ada" }, cookie, "https://evil.example")).status, 403);
  assert.equal(await count("users"), 1, "nothing deleted yet");
});

test("deleting an account removes the person, their sessions and tokens, and the reviews that are theirs", async () => {
  REPOS["ada/shop"]!.admin = true;
  const asked: Array<{ url: string; method: string; auth: string | null }> = [];
  const base = fakeGitHub();
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(typeof input === "string" || input instanceof URL ? input : input.url);
    asked.push({ url, method: init?.method ?? "GET", auth: new Headers(init?.headers).get("authorization") });
    if (url.includes("/applications/")) return new Response(null, { status: 204 });
    return base(input as never, init);
  }) as typeof fetch;
  try {
    const mine = await keep(101, "ada/shop", ME);
    const teammates = await keep(101, "ada/shop", 99);
    const elsewhere = await keep(201, "stranger/bank", ME);
    const cookie = await signIn();
    const second = await signIn();
    await post("/api/repos", { link: "ada/shop" }, cookie);
    assert.equal(await count("sessions"), 2);

    const gone = await post("/api/account/delete", { confirm: "ada" }, cookie);
    assert.equal(gone.status, 200);
    assert.match(gone.headers.get("set-cookie") ?? "", /__Host-shipbrace=; .*Max-Age=0/);

    assert.equal(await count("users"), 0);
    assert.equal(await count("sessions"), 0, "every session, with its stored token");
    assert.equal(await count("review_requests"), 0);
    assert.equal(await d1History(env.DB).review(mine.reviewId), null, "deleted where she is an admin");
    assert.notEqual(await d1History(env.DB).review(teammates.reviewId), null, "a teammate's review stays");
    assert.notEqual(await d1History(env.DB).review(elsewhere.reviewId), null, "kept for that repository's admins");
    assert.equal(await count("reviews", "ran_by = 5"), 0, "and no longer linked to her");
    assert.equal(await count("installations", "set_up_by = 5"), 0);
    assert.equal(await count("installations"), 1, "the installation belongs to the GitHub account, not the person");
    assert.equal(await count("audit_log", "action = 'account-deleted'"), 1);

    // Both cookies are dead, and GitHub was asked to end ShipBrace's access as the App, not as her.
    assert.equal((await call("/api/repos", {}, cookie)).status, 401);
    assert.equal((await call("/api/repos", {}, second)).status, 401);
    const revoke = asked.find((a) => a.url.includes("/applications/client-id/grant"));
    assert.equal(revoke?.method, "DELETE");
    assert.match(revoke?.auth ?? "", /^Basic /);
  } finally {
    REPOS["ada/shop"]!.admin = false;
  }
});

test("when GitHub cannot say what the person administers, nothing is deleted yet", async () => {
  const base = fakeGitHub();
  const cookie = await signIn();
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(typeof input === "string" || input instanceof URL ? input : input.url));
    if (url.pathname === "/user") return new Response("rate limited", { status: 403 });
    return base(input as never, init);
  }) as typeof fetch;
  const answer = await post("/api/account/delete", { confirm: "ada" }, cookie);
  assert.equal(answer.status, 502);
  assert.equal(await count("users"), 1);
  assert.equal(await count("sessions"), 1);
});

test("an account is deleted even when GitHub does not answer the request to end its access", async () => {
  const base = fakeGitHub();
  const cookie = await signIn();
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    if (String(typeof input === "string" || input instanceof URL ? input : input.url).includes("/applications/")) throw new Error("network");
    return base(input as never, init);
  }) as typeof fetch;
  assert.equal((await post("/api/account/delete", { confirm: "ada" }, cookie)).status, 200);
  assert.equal(await count("users"), 0);
});

test("a refused sign-in is counted without keeping who it was", async () => {
  env.ALLOWED_GITHUB_IDS = "999";
  const start = await call("/auth/login");
  const stateCookie = start.headers.get("set-cookie")!.split(";")[0]!;
  const state = new URL(start.headers.get("location")!).searchParams.get("state")!;
  await call(`/auth/callback?code=abc&state=${state}`, {}, stateCookie);
  const row = await env.DB.prepare("SELECT actor, target, detail FROM audit_log WHERE action = 'refused'").first<{ actor: number | null; target: string | null; detail: string }>();
  assert.deepEqual({ ...row }, { actor: null, target: null, detail: '{"attempt":"sign in"}' });
});
