import { appJwt } from "@shipbrace/server/github/auth.ts";
import { Hono, type Context } from "hono";
import { bodyLimit } from "hono/body-limit";
import { randomToken } from "./crypto.ts";
import type { Env } from "./env.ts";
import {
  authorizeUrl,
  currentUser,
  exchangeCode,
  installationRepos,
  parseRepoLink,
  repoAccess,
  repoAccessById,
  revokeGrant,
  userInstallations,
  type OAuthApp,
} from "./github-user.ts";
import { d1History } from "./history-d1.ts";
import { aiAllowedFor } from "./ai-access.ts";
import { nextReset, reviewLimits, usedThisMonth } from "./limits.ts";
import { record } from "./audit.ts";
import { carriesSession, clearedSessionCookie, closeSession, cookieValue, openSession, readSession, sessionCookie, type Session } from "./session.ts";

/**
 * Everything a signed-in person does: sign in and out, accept the notices,
 * paste a repository link, finish setting up the GitHub App, and read kept
 * reviews -- each one only for repositories GitHub says they may see.
 *
 * The rules, in order of importance:
 *  - A review can only be *started* on a repository the person can change.
 *    Otherwise ShipBrace would map the weak spots of other people's sites.
 *  - A kept review can only be *read* by someone GitHub lets see the repository,
 *    asked again (at most five minutes stale) every time.
 *  - Nothing is reviewed, so nothing is sent anywhere, until the person has
 *    accepted the current notices.
 */

/**
 * Bump when the notices or the terms of service change in a way people must
 * agree to again; everyone is asked again. 2026-11-28.1: the notice step now
 * records agreement to the terms of service (app/src/components/Terms.tsx).
 * 2026-11-29.1: the AI step is described as the two requests it is (the old
 * text gave only the first one's size).
 */
export const NOTICE_VERSION = "2026-11-29.1";
const REVIEWS_PER_HOUR = 10;
/** The largest body any signed-in request may send, counted as it arrives. */
const MAX_API_BYTES = 16 * 1024;
const GITHUB_TIMEOUT_MS = 15_000;
const STATE_COOKIE = "__Host-shipbrace-state";

type C = Context<{ Bindings: Env; Variables: { session: Session } }>;

const oauthApp = (env: Env): OAuthApp => ({
  clientId: env.GITHUB_CLIENT_ID,
  clientSecret: env.GITHUB_CLIENT_SECRET ?? "",
  redirectUri: `${env.PUBLIC_URL.replace(/\/+$/, "")}/auth/callback`,
});

const configured = (env: Env) => Boolean(env.GITHUB_CLIENT_SECRET && env.SESSION_KEY && env.GITHUB_PRIVATE_KEY);

/** Where to send someone after signing in: a path on this site, never elsewhere. */
const safeReturn = (path: string | undefined) => (path && /^\/(?!\/)[\w\-./?=&%]*$/.test(path) ? path : "/");

/**
 * Who may sign in (ALLOWED_GITHUB_IDS): GitHub's permanent account numbers,
 * comma-separated, or the single word `everyone` once ShipBrace is open.
 * Numbers, not names: a name can be given up and taken by someone else, a
 * number cannot. A missing or empty setting lets nobody in, so a deploy that
 * loses the setting closes sign-in instead of opening it.
 */
export function allowed(env: { ALLOWED_GITHUB_IDS?: string }, githubId: number): boolean {
  const list = (env.ALLOWED_GITHUB_IDS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  if (list.length === 1 && list[0] === "everyone") return true;
  return Number.isSafeInteger(githubId) && list.includes(String(githubId));
}

/** Two strings compared without leaking, through timing, how much matched. */
function sameString(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Answers to "what may this person do with repository N", per session, for five minutes. */
const accessCache = new Map<string, { read: boolean; admin: boolean; until: number }>();

async function accessTo(session: Session, githubId: number): Promise<{ read: boolean; admin: boolean }> {
  const key = `${session.idHash}:${githubId}`;
  const cached = accessCache.get(key);
  if (cached && cached.until > Date.now()) return cached;
  // GitHub not answering is "no access" (refused, not an error that only a
  // real id could cause), and is not remembered, so the next try asks again.
  const access = await repoAccessById(session.token, githubId).catch(() => undefined);
  if (access === undefined) return { read: false, admin: false };
  const answer = { read: Boolean(access?.read), admin: Boolean(access?.admin) };
  if (accessCache.size > 5_000) accessCache.clear();
  accessCache.set(key, { ...answer, until: Date.now() + 5 * 60_000 });
  return answer;
}

/**
 * A kept review opens for the person who started it and for the repository's
 * admins, and only while GitHub still lets them see the repository: being
 * able to read a repository, even a public one, is not enough on its own.
 */
const mayOpen = (session: Session, access: { read: boolean; admin: boolean }, ranBy: number | null) =>
  access.read && (access.admin || ranBy === session.githubId);

// A review or history someone may not open answers exactly like one that does
// not exist, so a stranger holding a link cannot tell which it is.
const NO_REVIEW = "No review you can open at this address. Only the person who started a review and the repository's admins can open it.";
const NO_HISTORY = "No review history you can open at this address. Only people with access to the repository on GitHub can open it.";

/** The per-minute limits: requests per signed-in person, and sign-in attempts or pasted links. */
export const PER_MINUTE = { api: 60, attempts: 10 } as const;

/**
 * True when this key is still under its per-minute limit (or no counter is
 * configured). The counter is exact (rate-counter.ts). If it fails to answer,
 * the request goes through and the failure is logged: the review limits stay
 * exact regardless, so costs stay capped.
 */
export async function underLimit(counters: Env["RATE_COUNTER"], key: string, limit: number, windowMs = 60_000): Promise<boolean> {
  if (!counters) return true;
  try {
    return await counters.get(counters.idFromName(key)).hit(key, limit, windowMs);
  } catch (error) {
    console.error("rate counter did not answer; request let through:", error instanceof Error ? error.message : "unknown");
    return true;
  }
}

const TOO_MANY = { error: "Too many requests. Please wait a minute and try again." };

/**
 * The visitor's network as Cloudflare saw it; used only before anyone is
 * signed in. An IPv6 address is cut to its first four groups (the /64 a home
 * or office is usually given), since one such network holds countless
 * addresses and each would otherwise get its own allowance.
 */
export function networkOf(address: string | undefined): string {
  if (!address) return "unknown";
  if (!address.includes(":")) return address;
  const groups = address.split("::")[0]!.split(":");
  const full = address.includes("::") ? [...groups, ...Array(8).fill("0")].slice(0, 8) : groups;
  return `${full.slice(0, 4).map((g) => g.toLowerCase() || "0").join(":")}::/64`;
}

const addressOf = (c: { req: { header: (name: string) => string | undefined } }) =>
  networkOf(c.req.header("cf-connecting-ip"));

/**
 * The repositories this person administers (GitHub ids, at most 90 from 10
 * installations), and the piece of a query that limits it to reviews in
 * them: one `?` per id, to be bound in order. With none it matches nothing.
 */
async function adminRepos(token: string): Promise<{ adminOf: number[]; inAdminRepos: string }> {
  const installations = (await userInstallations(token)).slice(0, 10);
  const adminOf = (await Promise.all(installations.map(({ id }) => installationRepos(token, id))))
    .flat()
    .filter((r) => r.admin)
    .map((r) => r.githubId)
    .slice(0, 90);
  const inAdminRepos =
    adminOf.length > 0 ? `repository_id IN (SELECT id FROM repositories WHERE github_id IN (${adminOf.map(() => "?").join(",")}))` : "0";
  return { adminOf, inAdminRepos };
}

export function accountRoutes() {
  const app = new Hono<{ Bindings: Env; Variables: { session: Session } }>();

  // --- signing in and out --------------------------------------------------------

  app.get("/auth/login", async (c) => {
    if (!configured(c.env)) return c.text("Sign-in is not set up yet.", 503);
    if (!(await underLimit(c.env.RATE_COUNTER, `sign-in:${addressOf(c)}`, PER_MINUTE.attempts))) return c.text(TOO_MANY.error, 429);
    const state = randomToken();
    const back = safeReturn(c.req.query("return"));
    c.header("Set-Cookie", `${STATE_COOKIE}=${state}.${encodeURIComponent(back)}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600`);
    return c.redirect(authorizeUrl(oauthApp(c.env), state));
  });

  app.get("/auth/callback", async (c) => {
    if (!configured(c.env)) return c.text("Sign-in is not set up yet.", 503);
    if (!(await underLimit(c.env.RATE_COUNTER, `sign-in:${addressOf(c)}`, PER_MINUTE.attempts))) return c.text(TOO_MANY.error, 429);
    // "<state>.<where to return>": cut at the first dot only, since the return address may hold dots.
    const kept = cookieValue(c.req.header("cookie"), STATE_COOKIE) ?? "";
    const cut = kept.indexOf(".");
    const [expected, back] = cut < 0 ? [kept, ""] : [kept.slice(0, cut), kept.slice(cut + 1)];
    const state = c.req.query("state") ?? "";
    const code = c.req.query("code");
    // The state ties this callback to the sign-in this browser started; without
    // it, another site could sign a visitor into the attacker's account.
    if (!expected || !code || !sameString(expected, state)) return c.text("Sign-in expired. Please try again.", 400);
    try {
      const tokens = await exchangeCode(oauthApp(c.env), code);
      const user = await currentUser(tokens.accessToken);
      // Not on the invite list: no session, nothing stored about them.
      if (!allowed(c.env, user.id)) {
        // Counted for the nightly alert; who it was is deliberately not kept.
        await record(c.env.DB, { action: "refused", detail: { attempt: "sign in" } });
        return c.redirect("/?invite-only=1");
      }
      const value = await openSession(c.env.DB, c.env.SESSION_KEY!, user, tokens);
      await record(c.env.DB, { actor: user.id, action: "sign-in", target: user.login });
      c.header("Set-Cookie", sessionCookie(value), { append: true });
      c.header("Set-Cookie", `${STATE_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`, { append: true });
      return c.redirect(safeReturn(decodeURIComponent(back ?? "")));
    } catch (error) {
      console.error("sign-in failed:", error instanceof Error ? error.message : "unknown");
      return c.text("Sign-in did not complete. Please try again.", 502);
    }
  });

  // --- everything below needs a session ---------------------------------------------

  // Nothing a signed-in person sends here is more than a link or a switch.
  app.use("/api/*", bodyLimit({ maxSize: MAX_API_BYTES, onError: (c) => c.json({ error: "Too large." }, 413) }));

  app.use("/api/*", async (c, next) => {
    // Changes must come from this site's own pages: same origin, sent as JSON
    // (which another site cannot do without the browser asking first).
    if (c.req.method !== "GET") {
      const origin = c.req.header("origin");
      if (origin !== new URL(c.env.PUBLIC_URL).origin || !c.req.header("content-type")?.startsWith("application/json")) {
        return c.json({ error: "Refused." }, 403);
      }
    }
    if (!configured(c.env)) return c.json({ error: "Sign-in is not set up yet." }, 503);
    const session = await readSession(c.env.DB, c.env.SESSION_KEY!, oauthApp(c.env), c.req.header("cookie"));
    // Someone taken off the invite list loses access at once, not at session expiry.
    const current = session && allowed(c.env, session.githubId) ? session : null;
    // And nothing of theirs is kept: the session and its stored GitHub token go.
    if (session && !current) await closeSession(c.env.DB, c.req.header("cookie"));
    // A sign-in cookie that no longer opens anything is taken back, so the browser stops sending it
    // (the home page is sent with the stricter policy while one is carried: home-page.ts).
    if (!current && carriesSession(c.req.header("cookie"))) c.header("Set-Cookie", clearedSessionCookie());
    if (!current && c.req.path === "/api/me") return c.json({ signedIn: false, noticeVersion: NOTICE_VERSION });
    if (!current) return c.json({ error: "Please sign in." }, 401);
    if (!(await underLimit(c.env.RATE_COUNTER, `api:${current.githubId}`, PER_MINUTE.api))) return c.json(TOO_MANY, 429);
    c.set("session", current);
    c.header("Cache-Control", "no-store");
    c.header("X-Robots-Tag", "noindex");
    await next();
  });

  app.get("/api/me", (c) => {
    const s = c.get("session");
    return c.json({ signedIn: true, login: s.login, noticeVersion: NOTICE_VERSION, noticeAccepted: s.noticeVersion === NOTICE_VERSION });
  });

  app.post("/auth/logout", async (c) => {
    if (c.req.header("origin") !== new URL(c.env.PUBLIC_URL).origin) return c.json({ error: "Refused." }, 403);
    const who = await closeSession(c.env.DB, c.req.header("cookie"));
    if (who !== undefined) await record(c.env.DB, { actor: who, action: "sign-out" });
    c.header("Set-Cookie", clearedSessionCookie());
    return c.json({ ok: true });
  });

  /**
   * Deletes the signed-in person's account: every session (with its stored
   * GitHub token), their record, and the reviews they started -- by the same
   * rule as "Clear the reviews I started": deleted in repositories they
   * administer, elsewhere only unlinked from them, so a collaborator cannot
   * erase the record of their own failed push from its admins' view. GitHub
   * is asked to end ShipBrace's access to their account as well. What stays:
   * installations and repository settings (they belong to the GitHub account
   * the App is installed on, and go when it is uninstalled), and the audit
   * log's entries, kept up to a year as the security record.
   */
  app.post("/api/account/delete", async (c) => {
    const session = c.get("session");
    const body = (await c.req.json().catch(() => ({}))) as { confirm?: unknown };
    // Typed by the person, so a stray request cannot delete an account.
    if (body.confirm !== session.login) return c.json({ error: "Type your GitHub name to confirm." }, 400);

    // Which reports are deleted depends on what GitHub says this person
    // administers. If GitHub is not answering, nothing is deleted yet:
    // otherwise their reports would only be unlinked, with the account gone.
    try {
      await currentUser(session.token);
    } catch {
      return c.json({ error: "GitHub did not answer, so nothing was deleted. Please try again in a moment." }, 502);
    }

    const { adminOf, inAdminRepos } = await adminRepos(session.token);
    const [deleted] = await c.env.DB.batch([
      c.env.DB.prepare(`DELETE FROM reviews WHERE ran_by = ? AND ${inAdminRepos}`).bind(session.githubId, ...adminOf),
      c.env.DB.prepare("UPDATE reviews SET ran_by = NULL WHERE ran_by = ?").bind(session.githubId),
      c.env.DB.prepare("UPDATE installations SET set_up_by = NULL WHERE set_up_by = ?").bind(session.githubId),
      c.env.DB.prepare("UPDATE repo_settings SET changed_by = NULL WHERE changed_by = ?").bind(session.githubId),
      c.env.DB.prepare("DELETE FROM review_requests WHERE github_id = ?").bind(session.githubId),
      c.env.DB.prepare("DELETE FROM review_problems WHERE ran_by = ?").bind(session.githubId),
      c.env.DB.prepare("DELETE FROM sessions WHERE github_id = ?").bind(session.githubId),
      c.env.DB.prepare("DELETE FROM users WHERE github_id = ?").bind(session.githubId),
    ]);
    await record(c.env.DB, { actor: session.githubId, action: "account-deleted", detail: { reviews: deleted?.meta.changes ?? 0 } });
    // Best effort: the account is already gone here; GitHub's side can also
    // be ended by the person, under their GitHub settings.
    await revokeGrant(oauthApp(c.env), session.token).catch(() => {});
    c.header("Set-Cookie", clearedSessionCookie());
    return c.json({ ok: true });
  });

  app.post("/api/notice", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as { version?: string };
    if (body.version !== NOTICE_VERSION) return c.json({ error: "Please reload and read the current notices." }, 409);
    await c.env.DB.prepare("UPDATE users SET notice_version = ?, notice_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE github_id = ?")
      .bind(NOTICE_VERSION, c.get("session").githubId)
      .run();
    await record(c.env.DB, { actor: c.get("session").githubId, action: "notices-accepted", detail: { version: NOTICE_VERSION } });
    return c.json({ ok: true });
  });

  // --- pasting a link -------------------------------------------------------------------

  app.post("/api/repos", async (c) => (await pasted(c)) as Response);

  async function pasted(c: C) {
    const session = c.get("session");
    if (!(await underLimit(c.env.RATE_COUNTER, `paste:${session.githubId}`, PER_MINUTE.attempts))) return c.json({ status: "limit", ...TOO_MANY }, 429);
    if (session.noticeVersion !== NOTICE_VERSION) return c.json({ status: "notice", error: "Please read the notices first." }, 403);

    const { link } = (await c.req.json().catch(() => ({}))) as { link?: string };
    const parsed = parseRepoLink(String(link ?? ""));
    if (!parsed) return c.json({ status: "invalid", error: "That doesn't look like a GitHub repository link." }, 400);

    const installUrl = `https://github.com/apps/${c.env.GITHUB_APP_SLUG}/installations/new`;
    const repo = await repoAccess(session.token, parsed.owner, parsed.repo);
    if (!repo) {
      return c.json({
        status: "needs-install",
        installUrl,
        message: "ShipBrace can't see this repository yet. If it's private, allow ShipBrace on it on GitHub, then paste the link again.",
      });
    }
    if (!repo.write) {
      return c.json(
        { status: "not-yours", error: "You can only review repositories you can change: your own, or your team's." },
        403,
      );
    }

    // Is the App installed on it? Asked as the App, not as the person.
    const asApp = await fetch(`https://api.github.com/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.name)}/installation`, {
      headers: {
        authorization: `Bearer ${appJwt(c.env.GITHUB_APP_ID, c.env.GITHUB_PRIVATE_KEY!)}`,
        accept: "application/vnd.github+json",
        "user-agent": "shipbrace",
      },
      signal: AbortSignal.timeout(GITHUB_TIMEOUT_MS),
    });
    if (asApp.status === 404) {
      // Only an organisation's owners can add its repositories; others can
      // only ask them, which GitHub's page offers.
      const someoneElses = repo.owner.toLowerCase() !== session.login.toLowerCase() && !repo.admin;
      return c.json({
        status: "needs-install",
        installUrl,
        message: someoneElses
          ? `Only the owners of ${repo.owner} can allow ShipBrace on this repository. GitHub lets you send them a request from the next page; once they allow it, paste the link again.`
          : "Allow ShipBrace on this repository on GitHub. When you come back, the review starts by itself.",
      });
    }
    if (!asApp.ok) return c.json({ status: "error", error: "GitHub did not answer. Please try again." }, 502);
    const { id: installationId } = (await asApp.json()) as { id: number };

    const recent = await c.env.DB.prepare(
      "SELECT count(*) AS n FROM review_requests WHERE github_id = ? AND requested_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 hour')",
    )
      .bind(session.githubId)
      .first<{ n: number }>();
    if ((recent?.n ?? 0) >= REVIEWS_PER_HOUR) {
      return c.json({ status: "limit", error: `You can start ${REVIEWS_PER_HOUR} reviews an hour. Please try again later.` }, 429);
    }

    const head = await fetch(
      `https://api.github.com/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.name)}/commits/${encodeURIComponent(repo.defaultBranch)}`,
      { headers: { authorization: `Bearer ${session.token}`, accept: "application/vnd.github+json", "user-agent": "shipbrace" }, signal: AbortSignal.timeout(GITHUB_TIMEOUT_MS) },
    );
    const sha = head.ok ? ((await head.json()) as { sha?: string }).sha : undefined;
    if (!sha || !/^[0-9a-f]{40}$/.test(sha)) return c.json({ status: "empty", error: "This repository has no commits to review yet." }, 409);

    // Pasting with the notices accepted also sets the installation up -- from
    // now on its pushes are reviewed too -- but only for someone who may manage
    // it. Anyone with write access gets the one review they asked for.
    const setUp = await mayManage(session, installationId);
    const [, inserted] = await c.env.DB.batch([
      c.env.DB.prepare("INSERT INTO review_requests (github_id) VALUES (?)").bind(session.githubId),
      ...(setUp
        ? [c.env.DB.prepare("INSERT INTO installations (installation_id, set_up_by) VALUES (?, ?) ON CONFLICT DO NOTHING").bind(installationId, session.githubId)]
        : []),
    ]);
    if (inserted?.meta.changes) {
      await record(c.env.DB, { actor: session.githubId, action: "installation-set-up", target: installationId, detail: { by: "pasted link" } });
    }
    await c.env.REVIEWS.send({ installationId, githubId: repo.githubId, ranBy: session.githubId, owner: repo.owner, repo: repo.name, sha });
    return c.json({ status: "queued", repository: { githubId: repo.githubId, owner: repo.owner, name: repo.name, sha } });
  }

  /** Repositories this person can see through the App, with their latest review. */
  app.get("/api/repos", async (c) => {
    const session = c.get("session");
    const installations = (await userInstallations(session.token)).slice(0, 10);
    const repos = (await Promise.all(installations.map(({ id }) => installationRepos(session.token, id).then((r) => r.map((x) => ({ ...x, installationId: id }))))))
      .flat()
      .filter((r) => r.read)
      .slice(0, 90);
    const installUrl = `https://github.com/apps/${c.env.GITHUB_APP_SLUG}/installations/new`;
    if (repos.length === 0) return c.json({ repositories: [], installUrl });

    // The latest review this person may open: any, where they are an admin;
    // otherwise the latest they started. The id lists go in as one JSON value
    // each: D1 takes at most 100 bound values per query, and 90 repositories
    // plus 90 admin ones would pass it.
    const admin = JSON.stringify(repos.filter((r) => r.admin).map((r) => r.githubId));
    const all = JSON.stringify(repos.map((r) => r.githubId));
    const { results } = await c.env.DB.prepare(
      `SELECT p.github_id, p.history_id, r.id AS review_id, r.created_at, r.conclusion, r.title
       FROM repositories p
       LEFT JOIN reviews r ON r.id = (
         SELECT id FROM reviews
         WHERE repository_id = p.id AND (p.github_id IN (SELECT value FROM json_each(?)) OR ran_by = ?)
         ORDER BY created_at DESC LIMIT 1)
       WHERE p.github_id IN (SELECT value FROM json_each(?))`,
    )
      .bind(admin, session.githubId, all)
      .all<{ github_id: number; history_id: string; review_id: string | null; created_at: string | null; conclusion: string | null; title: string | null }>();
    const kept = new Map(results.map((row) => [row.github_id, row]));
    const { results: settings } = await c.env.DB.prepare(
      "SELECT github_id FROM repo_settings WHERE review_pushes = 0 AND github_id IN (SELECT value FROM json_each(?))",
    )
      .bind(all)
      .all<{ github_id: number }>();
    const pushesOff = new Set(settings.map((row) => row.github_id));
    // Why the latest review stopped without a report, for the same people who
    // may open its reports. Newest first, so the first per repository wins.
    const { results: stopped } = await c.env.DB.prepare(
      `SELECT github_id, title, message, created_at FROM review_problems
       WHERE github_id IN (SELECT value FROM json_each(?))
         AND (github_id IN (SELECT value FROM json_each(?)) OR ran_by = ?)
         AND created_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 day')
       ORDER BY created_at DESC LIMIT 200`,
    )
      .bind(all, admin, session.githubId)
      .all<{ github_id: number; title: string; message: string; created_at: string }>();
    const problems = new Map<number, { title: string; message: string; createdAt: string }>();
    for (const row of stopped) {
      if (!problems.has(row.github_id)) problems.set(row.github_id, { title: row.title, message: row.message, createdAt: row.created_at });
    }

    return c.json({
      installUrl,
      repositories: repos.map((r) => {
        const row = kept.get(r.githubId);
        return {
          githubId: r.githubId,
          owner: r.owner,
          name: r.name,
          private: r.private,
          canReview: r.write,
          // Repository admins (which includes a personal repository's owner
          // and an organisation's owners) choose its settings and may clear its history.
          canManage: r.admin,
          reviewPushes: !pushesOff.has(r.githubId),
          installationId: r.installationId,
          historyId: row?.history_id ?? null,
          latest: row?.review_id ? { id: row.review_id, createdAt: row.created_at, conclusion: row.conclusion, title: row.title } : null,
          problem: problems.get(r.githubId) ?? null,
        };
      }),
    });
  });

  /**
   * Who may set up an installation or change its switches: the person whose
   * own account it is, or an admin of at least one repository it covers.
   * Seeing an installation is not enough -- GitHub lists an organisation's
   * installation to members with read-only access too, and these switches
   * decide what leaves the platform.
   */
  async function mayManage(session: { token: string; githubId: number }, id: number): Promise<boolean> {
    if (!Number.isSafeInteger(id)) return false;
    const installation = (await userInstallations(session.token)).find((i) => i.id === id);
    if (!installation) return false;
    // By GitHub's permanent account number, not the name: a name can be given
    // up and taken by someone else, a number cannot.
    if (installation.accountType === "User" && installation.accountId === session.githubId) return true;
    return (await installationRepos(session.token, id)).some((repo) => repo.admin);
  }

  /** GitHub's "Setup URL" leads to a page whose button posts here, after someone installs the App. */
  app.post("/api/installations/:id/setup", async (c) => {
    const session = c.get("session");
    if (session.noticeVersion !== NOTICE_VERSION) return c.json({ error: "Please read the notices first." }, 403);
    const id = Number(c.req.param("id"));
    // The address can be typed by anyone; GitHub says whether this person may run that installation.
    if (!(await mayManage(session, id))) {
      await refused(c.env.DB, session.githubId, "set up", id);
      return c.json({ error: "Only the account's owner or an admin of its repositories can set this up." }, 403);
    }
    const inserted = await c.env.DB.prepare("INSERT INTO installations (installation_id, set_up_by) VALUES (?, ?) ON CONFLICT DO NOTHING")
      .bind(id, session.githubId)
      .run();
    if (inserted.meta.changes) {
      await record(c.env.DB, { actor: session.githubId, action: "installation-set-up", target: id, detail: { by: "setup page" } });
    }
    return c.json({ ok: true });
  });

  // --- what leaves the platform: per-installation switches -------------------------

  /** The installations this person may manage that are set up, with their switches. */
  app.get("/api/installations", async (c) => {
    const session = c.get("session");
    const all = await userInstallations(session.token);
    const allowed = await Promise.all(all.map((i) => mayManage(session, i.id)));
    const visible = all.filter((_, n) => allowed[n]);
    const aiAvailable = aiAllowedFor(c.env, session.githubId);
    if (visible.length === 0) return c.json({ installations: [], aiAvailable });
    const { results } = await c.env.DB.prepare(
      `SELECT installation_id, package_lookup, ai_review FROM installations WHERE installation_id IN (${visible.map(() => "?").join(",")})`,
    )
      .bind(...visible.map((i) => i.id))
      .all<{ installation_id: number; package_lookup: number; ai_review: number }>();
    const limits = reviewLimits(c.env);
    const used = await Promise.all(results.map((row) => usedThisMonth(c.env.DB, row.installation_id)));
    return c.json({
      aiAvailable,
      installations: results.map((row, n) => ({
        id: row.installation_id,
        account: visible.find((i) => i.id === row.installation_id)?.account ?? "",
        packageLookup: row.package_lookup === 1,
        aiReview: row.ai_review === 1,
        reviews: { used: used[n], limit: limits.monthly, resetsOn: nextReset() },
      })),
    });
  });

  app.post("/api/installations/:id/settings", async (c) => {
    const id = Number(c.req.param("id"));
    if (!(await mayManage(c.get("session"), id))) {
      await refused(c.env.DB, c.get("session").githubId, "change switches", id);
      return c.json({ error: "Only the account's owner or an admin of its repositories can change this." }, 403);
    }
    const body = (await c.req.json().catch(() => ({}))) as { packageLookup?: unknown; aiReview?: unknown };
    // Switching something on sends more out, so it waits until the current notices and terms are
    // accepted. Switching off never waits: nobody has to agree in order to share less.
    if ((body.packageLookup === true || body.aiReview === true) && c.get("session").noticeVersion !== NOTICE_VERSION) {
      return c.json({ error: "Please read the notices first." }, 403);
    }
    if (body.aiReview === true && !aiAllowedFor(c.env, c.get("session").githubId)) {
      return c.json({ error: "The AI step isn't available yet." }, 403);
    }
    const updates: Array<[string, number]> = [];
    if (typeof body.packageLookup === "boolean") updates.push(["package_lookup", body.packageLookup ? 1 : 0]);
    if (typeof body.aiReview === "boolean") updates.push(["ai_review", body.aiReview ? 1 : 0]);
    if (updates.length === 0) return c.json({ error: "Nothing to change." }, 400);
    // One fixed statement: a switch left out of the request keeps its value.
    const value = (column: string) => updates.find(([col]) => col === column)?.[1] ?? null;
    const result = await c.env.DB.prepare(
      `UPDATE installations
       SET package_lookup = COALESCE(?, package_lookup), ai_review = COALESCE(?, ai_review)
       WHERE installation_id = ?`,
    )
      .bind(value("package_lookup"), value("ai_review"), id)
      .run();
    if (!result.meta.changes) return c.json({ error: "Set this installation up first by reviewing one of its repositories." }, 409);
    await record(c.env.DB, { actor: c.get("session").githubId, action: "switches-changed", target: id, detail: Object.fromEntries(updates) });
    return c.json({ ok: true });
  });

  // --- per repository: automatic reviews of pushes, and clearing history ------------

  /** The repository by GitHub id, when this person is one of its admins; otherwise null. */
  async function adminRepo(c: C): Promise<{ githubId: number } | null> {
    const id = Number(c.req.param("githubId"));
    if (!Number.isSafeInteger(id)) return null;
    const access = await repoAccessById(c.get("session").token, id);
    return access?.admin ? { githubId: id } : null;
  }

  app.post("/api/repos/:githubId/settings", async (c) => {
    const session = c.get("session");
    const repo = await adminRepo(c);
    if (!repo) {
      await record(c.env.DB, { actor: session.githubId, action: "refused", target: c.req.param("githubId"), detail: { attempt: "push reviews" } });
      return c.json({ error: "Only the repository's admins can change this." }, 403);
    }
    const body = (await c.req.json().catch(() => ({}))) as { reviewPushes?: unknown };
    if (typeof body.reviewPushes !== "boolean") return c.json({ error: "Nothing to change." }, 400);
    // As for the installation's switches: on waits for the current notices, off never does.
    if (body.reviewPushes && session.noticeVersion !== NOTICE_VERSION) return c.json({ error: "Please read the notices first." }, 403);
    const on = body.reviewPushes ? 1 : 0;
    await c.env.DB.prepare(
      `INSERT INTO repo_settings (github_id, review_pushes, changed_by) VALUES (?, ?, ?)
       ON CONFLICT (github_id) DO UPDATE SET review_pushes = excluded.review_pushes, changed_by = excluded.changed_by,
         changed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`,
    )
      .bind(repo.githubId, on, session.githubId)
      .run();
    await record(c.env.DB, { actor: session.githubId, action: "push-reviews-changed", target: repo.githubId, detail: { review_pushes: on } });
    return c.json({ ok: true });
  });

  /** Deletes every saved review of one repository. Its admins only. */
  app.post("/api/repos/:githubId/clear-history", async (c) => {
    const session = c.get("session");
    const repo = await adminRepo(c);
    if (!repo) {
      await record(c.env.DB, { actor: session.githubId, action: "refused", target: c.req.param("githubId"), detail: { attempt: "clear history" } });
      return c.json({ error: "Only the repository's admins can clear its history." }, 403);
    }
    const [result] = await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM reviews WHERE repository_id IN (SELECT id FROM repositories WHERE github_id = ?)").bind(repo.githubId),
      c.env.DB.prepare("DELETE FROM review_problems WHERE github_id = ?").bind(repo.githubId),
    ]);
    if (!result) throw new Error("history was not cleared");
    await record(c.env.DB, { actor: session.githubId, action: "history-cleared", target: repo.githubId, detail: { reviews: result.meta.changes ?? 0 } });
    return c.json({ ok: true, deleted: result.meta.changes ?? 0 });
  });

  /**
   * Clears the reviews this person started. In repositories they administer
   * the reports are deleted. Elsewhere the report belongs to that
   * repository's admins too -- a collaborator must not be able to erase the
   * record of their own failed push -- so it is only taken out of this
   * person's view: it stops being "theirs" and stays visible to the admins.
   */
  app.post("/api/history/clear-mine", async (c) => {
    const session = c.get("session");
    const { adminOf, inAdminRepos } = await adminRepos(session.token);
    const [deleted, hidden] = await c.env.DB.batch([
      // In their own repositories this includes reports kept before 2026-10-18,
      // when who started a review was not yet recorded: an admin owns those too.
      c.env.DB.prepare(`DELETE FROM reviews WHERE (ran_by = ? OR ran_by IS NULL) AND ${inAdminRepos}`)
        .bind(session.githubId, ...adminOf),
      c.env.DB.prepare("UPDATE reviews SET ran_by = NULL WHERE ran_by = ?").bind(session.githubId),
      // Why a review stopped, in fixed words: theirs, and in their own
      // repositories the unattributed ones too, like the reports above.
      c.env.DB.prepare(
        "DELETE FROM review_problems WHERE ran_by = ? OR (ran_by IS NULL AND github_id IN (SELECT value FROM json_each(?)))",
      ).bind(session.githubId, JSON.stringify(adminOf)),
    ]);
    const counts = { deleted: deleted?.meta.changes ?? 0, hidden: hidden?.meta.changes ?? 0 };
    await record(c.env.DB, { actor: session.githubId, action: "history-cleared", detail: { ...counts, scope: "own" } });
    return c.json({ ok: true, ...counts });
  });

  // --- kept reviews: only for who started them, and the repository's admins ----------

  app.get("/api/reviews/:id", async (c) => {
    const row = await c.env.DB.prepare("SELECT p.github_id, r.ran_by FROM reviews r JOIN repositories p ON p.id = r.repository_id WHERE r.id = ?")
      .bind(c.req.param("id"))
      .first<{ github_id: number; ran_by: number | null }>();
    if (!row) return c.json({ error: NO_REVIEW }, 404);
    const session = c.get("session");
    if (!mayOpen(session, await accessTo(session, row.github_id), row.ran_by)) return c.json({ error: NO_REVIEW }, 404);
    return c.json(await d1History(c.env.DB).review(c.req.param("id")));
  });

  /** Admins see every review of the repository; anyone else only the ones they started. */
  app.get("/api/history/:id", async (c) => {
    const row = await c.env.DB.prepare("SELECT github_id FROM repositories WHERE history_id = ?")
      .bind(c.req.param("id"))
      .first<{ github_id: number }>();
    if (!row) return c.json({ error: NO_HISTORY }, 404);
    const session = c.get("session");
    const access = await accessTo(session, row.github_id);
    if (!access.read) return c.json({ error: NO_HISTORY }, 404);
    return c.json(await d1History(c.env.DB).repository(c.req.param("id"), access.admin ? undefined : session.githubId));
  });

  return app;
}

/** What the webhook needs: is an installation set up, and deleting what an uninstall removes. */
export const installationIsSetUp = async (db: D1Database, id: number) =>
  Boolean(await db.prepare("SELECT 1 FROM installations WHERE installation_id = ?").bind(id).first());

/** An installation's switches. Unknown installations get nothing sent anywhere. */
export async function installationSwitches(db: D1Database, id: number): Promise<{ packageLookup: boolean; aiReview: boolean }> {
  const row = await db.prepare("SELECT package_lookup, ai_review FROM installations WHERE installation_id = ?").bind(id).first<{ package_lookup: number; ai_review: number }>();
  return { packageLookup: row?.package_lookup === 1, aiReview: row?.ai_review === 1 };
}

/**
 * A refused attempt on an installation: repeated tries at other people's
 * installation numbers are what this record exists to show. Only numbers
 * that are whole and safe are written; anything else is recorded as such.
 */
async function refused(db: D1Database, actor: number, attempt: "set up" | "change switches", id: number): Promise<void> {
  await record(db, { actor, action: "refused", target: Number.isSafeInteger(id) ? id : "not a number", detail: { attempt } });
}

/** Whether pushes to this repository are reviewed automatically (the default). */
export async function reviewsPushes(db: D1Database, repositoryId: number): Promise<boolean> {
  const row = await db.prepare("SELECT review_pushes FROM repo_settings WHERE github_id = ?").bind(repositoryId).first<{ review_pushes: number }>();
  return row?.review_pushes !== 0;
}

export async function forgetInstallation(db: D1Database, installationId: number, repositoryIds: number[] | "all"): Promise<void> {
  // Told by GitHub (the App was uninstalled, or repositories removed from it).
  // Per-repository choices go too, so a reinstall starts from the defaults.
  await (repositoryIds === "all"
    ? db.prepare("DELETE FROM repo_settings WHERE github_id IN (SELECT github_id FROM repositories WHERE installation_id = ?)").bind(installationId)
    : db.prepare(`DELETE FROM repo_settings WHERE github_id IN (${repositoryIds.slice(0, 500).map(() => "?").join(",") || "NULL"})`).bind(...repositoryIds.slice(0, 500))
  ).run();
  await record(db, {
    action: repositoryIds === "all" ? "installation-removed" : "repositories-removed",
    target: installationId,
    ...(repositoryIds === "all" ? {} : { detail: { count: repositoryIds.length, repositories: repositoryIds.slice(0, 50) } }),
  });
  if (repositoryIds === "all") {
    await db.batch([
      db.prepare("DELETE FROM reviews WHERE repository_id IN (SELECT id FROM repositories WHERE installation_id = ?)").bind(installationId),
      db.prepare("DELETE FROM review_problems WHERE installation_id = ?").bind(installationId),
      db.prepare("DELETE FROM repositories WHERE installation_id = ?").bind(installationId),
      db.prepare("DELETE FROM installations WHERE installation_id = ?").bind(installationId),
    ]);
    return;
  }
  for (const id of repositoryIds.slice(0, 500)) {
    await db.batch([
      db.prepare("DELETE FROM reviews WHERE repository_id IN (SELECT id FROM repositories WHERE github_id = ?)").bind(id),
      db.prepare("DELETE FROM review_problems WHERE github_id = ?").bind(id),
      db.prepare("DELETE FROM repositories WHERE github_id = ?").bind(id),
    ]);
  }
}
