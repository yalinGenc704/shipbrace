import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { networkOf, underLimit } from "./accounts.ts";
import type { Env } from "./env.ts";

/**
 * The waitlist: an email address left on the home page by someone who wants
 * to hear when ShipBrace opens (migrations/0010).
 *
 * It is the one thing a visitor can send without signing in, so it is kept
 * narrow on purpose:
 *  - only this site's own page can send it (same origin, as JSON), and the
  *    whole message may be 4 KB;
 *  - a network may try a few times a minute and a few more times a day, and
 *    the page stops offering the form once someone has joined; only so many new addresses
 *    are taken in a day from everyone together, so the table cannot be
 *    flooded;
 *  - the answer is the same whether the address was new or already listed,
 *    and the same work is done each time, so nobody can use it to find out
 *    who signed up; a day that is full says so to everyone alike, before the
 *    address is looked at;
  *  - with TURNSTILE_SECRET set, Cloudflare Turnstile must say a person sent it;
 *  - nothing but the address and the day (not the time) is stored,
 *    addresses are never written to the log, and no address ever leaves
 *    through the website.
 *
 * There is no confirmation email (Murat's decision, 2026-11-22: it would
 * need an email-sending service). So an address can be typed by someone
 * other than its owner; the privacy page says how to be removed.
 */

/**
 * Ten days short of a year. The nightly clean-up deletes an address the night after this many days,
 * so it is gone within 12 months, as the privacy page promises, even if the clean-up misses a week.
 */
export const KEEP_WAITLIST_DAYS = 355;
/** Tries per network per minute. A person needs one. */
export const WAITLIST_PER_MINUTE = 3;
/**
 * Tries per network per day. Kept in the counter's own storage (rate-counter.ts),
 * so it holds across the quiet spells after which Cloudflare puts a counter to
 * sleep. The daily cap on new addresses below holds whatever happens.
 */
export const WAITLIST_PER_NETWORK_DAY = 10;
/** New addresses taken per day (UTC), from everyone together. */
export const WAITLIST_PER_DAY = 200;
/** An address, a Turnstile token (at most 2,048 characters) and room to spare. */
const MAX_BYTES = 4096;
/** The longest address the mail standards allow. */
const MAX_EMAIL = 254;

// One "@", something on both sides, a dot in the second part, and none of the
// characters that end an address or start markup.
const SHAPE = /^[^\s@<>()[\]\\,;:"']+@[^\s@<>()[\]\\,;:"']+\.[\p{L}\p{N}-]{2,}$/u;
// Characters that cannot be seen or that steer text: control and format
// characters, line and paragraph separators, and every character Unicode says
// a reader may ignore.
const UNSEEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
// A first character that a spreadsheet would read as the start of a formula,
// for whoever later opens the list in one.
const FORMULA_START = /^[=+\-@|]/;

/** The live site. There, the waitlist takes nothing without the spam check. */
const LIVE_HOST = "shipbrace.com";
/** What a visitor is told while the spam check's secret is missing or refused. */
const CLOSED = "The waitlist isn't taking addresses right now. Try again later.";

/** Cloudflare's endpoint that says whether a Turnstile token is genuine. */
export const SITEVERIFY = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
/** Cloudflare's tokens are at most this long. */
const MAX_TOKEN = 2048;

/** The action the waitlist form names when it asks for a token (Landing.tsx). */
export const TURNSTILE_ACTION = "waitlist";

/**
 * Asks Cloudflare whether this browser passed the Turnstile spam check. Only
 * the secret and the token are sent: not the visitor's network address
 * (optional for Cloudflare, so left out), and never the email address. A token
 * works once and for five minutes, and must have been made on this site
 * (`hostname`) by the waitlist form (`action`). "unreachable" when Cloudflare
 * does not answer in time or fails itself; the waitlist then refuses, rather
 * than letting everything in.
 *
 * Cloudflare answers a refusal with its reasons in the body, and for a secret
 * it does not accept the answer is a 400 (measured 2026-12-05), so the body is
 * read whatever the status. "misconfigured" is that case (any reason that
 * ends in "-secret": `invalid-input-secret`, `missing-input-secret`): the
 * fault is the site's own setting, and no visitor can get past it by trying
 * again. Reasons
 * for anything but "passed" and "failed" go to the log, never the secret or
 * the token.
 */
export async function passedSpamCheck(
  secret: string,
  token: unknown,
  hostname: string,
  fetchImpl: typeof fetch = fetch,
): Promise<"passed" | "failed" | "unreachable" | "misconfigured"> {
  if (typeof token !== "string" || token === "" || token.length > MAX_TOKEN) return "failed";
  try {
    const answer = await fetchImpl(SITEVERIFY, {
      method: "POST",
      body: new URLSearchParams({ secret, response: token }),
      signal: AbortSignal.timeout(5_000),
    });
    if (answer.status >= 500) {
      console.error(`waitlist: Turnstile answered ${answer.status}`);
      return "unreachable";
    }
    const result = (await answer.json()) as { success?: unknown; hostname?: unknown; action?: unknown; "error-codes"?: unknown };
    const reasons = reasonsGiven(result["error-codes"]);
    if (reasons.some((reason) => reason.endsWith("-secret"))) {
      console.error(`waitlist: Turnstile does not accept TURNSTILE_SECRET (${answer.status}: ${reasons.join(", ")})`);
      return "misconfigured";
    }
    if (reasons.includes("internal-error")) {
      console.error(`waitlist: Turnstile failed itself (${answer.status}: ${reasons.join(", ")})`);
      return "unreachable";
    }
    if (!answer.ok) {
      // Not a refusal of the token that Cloudflare documents: say what it was, and let nothing in.
      console.error(`waitlist: Turnstile answered ${answer.status} (${reasons.join(", ") || "no reason given"})`);
      return "failed";
    }
        // Cloudflare names the host the check was served for. A widget set up for
    // the domain (shipbrace.com) also covers its subdomains, so either the
    // site's own host or a domain it sits under counts.
    const servedFor = typeof result.hostname === "string" ? result.hostname.toLowerCase() : "";
    const ours = servedFor !== "" && (hostname === servedFor || hostname.endsWith(`.${servedFor}`));
    return result.success === true && ours && result.action === TURNSTILE_ACTION ? "passed" : "failed";
  } catch (error) {
    // The kind of failure only ("TimeoutError", "SyntaxError"): a message could quote the answer.
    console.error(`waitlist: Turnstile did not answer (${error instanceof Error ? error.name : "unknown"})`);
    return "unreachable";
  }
}

/** Cloudflare's reasons for a refusal, kept only when they look like its own short codes: they go into the log. */
function reasonsGiven(codes: unknown): string[] {
  if (!Array.isArray(codes)) return [];
  return codes.filter((code): code is string => typeof code === "string" && /^[a-z-]{1,40}$/.test(code)).slice(0, 5);
}

/** The address as it will be stored (trimmed, lower case, one Unicode form), or null when it is not one. */
export function cleanEmail(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const email = input.normalize("NFC").trim().toLowerCase();
  if (email.length > MAX_EMAIL || UNSEEN.test(email) || FORMULA_START.test(email) || !SHAPE.test(email)) return null;
  const at = email.lastIndexOf("@");
  const [name, domain] = [email.slice(0, at), email.slice(at + 1)];
  if (name.length > 64 || domain.startsWith(".") || domain.startsWith("-") || domain.includes("..")) return null;
  return email;
}

/** True when today's share of new addresses is used up. Asked before the address is looked at. */
export async function fullToday(db: D1Database): Promise<boolean> {
  const today = await db.prepare("SELECT count(*) AS n FROM waitlist WHERE added_on = date('now')").first<{ n: number }>();
  return (today?.n ?? 0) >= WAITLIST_PER_DAY;
}

/** True when yesterday's share was used up: the nightly job tells the owner, who may be looking at junk. */
export async function fullYesterday(db: D1Database): Promise<boolean> {
  const day = await db.prepare("SELECT count(*) AS n FROM waitlist WHERE added_on = date('now', '-1 day')").first<{ n: number }>();
  return (day?.n ?? 0) >= WAITLIST_PER_DAY;
}

export const WAITLIST_FULL_ALERT = `SHIPBRACE-ALERT the waitlist took its daily limit of ${WAITLIST_PER_DAY} new addresses yesterday; later visitors were told it was full`;

/**
 * Adds the address unless it is already there or today's share of new
 * addresses is used up. The same two statements run every time, whatever the
 * outcome, and the caller gives the same answer every time: so neither the
 * answer nor its timing says whether an address is on the list. The cap and
 * the insert are one statement, so two requests at once cannot pass it.
 * True when today's share is used up (for the owner's log only).
 */
export async function joinWaitlist(db: D1Database, email: string): Promise<boolean> {
  const today = await db.prepare("SELECT count(*) AS n FROM waitlist WHERE added_on = date('now')").first<{ n: number }>();
  await db
    .prepare(
      `INSERT OR IGNORE INTO waitlist (email)
       SELECT ?1 WHERE (SELECT count(*) FROM waitlist WHERE added_on = date('now')) < ?2`,
    )
    .bind(email, WAITLIST_PER_DAY)
    .run();
  return (today?.n ?? 0) >= WAITLIST_PER_DAY;
}

export const forgetOldWaitlist = (db: D1Database) =>
  db.prepare("DELETE FROM waitlist WHERE added_on < date('now', ?)").bind(`-${KEEP_WAITLIST_DAYS} days`);

export function waitlistRoutes() {
  const app = new Hono<{ Bindings: Env }>();

  app.post("/api/waitlist", bodyLimit({ maxSize: MAX_BYTES, onError: (c) => c.json({ error: "That's too long to be an email address. Check it and try again." }, 413) }), async (c) => {
    c.header("Cache-Control", "no-store");
    // Only this site's own page may send an address: same origin, sent as JSON
    // (which another site cannot do without the browser asking first).
    const origin = c.req.header("origin");
    if (origin !== new URL(c.env.PUBLIC_URL).origin || !c.req.header("content-type")?.startsWith("application/json")) {
      return c.json({ error: "Refused." }, 403);
    }
    const network = networkOf(c.req.header("cf-connecting-ip"));
    if (!(await underLimit(c.env.RATE_COUNTER, `waitlist:${network}`, WAITLIST_PER_MINUTE))) {
      c.header("Retry-After", "60");
      return c.json({ error: "Too many tries. Wait a minute and try again." }, 429);
    }
    if (!(await underLimit(c.env.RATE_COUNTER, `waitlist-day:${network}`, WAITLIST_PER_NETWORK_DAY, 24 * 60 * 60_000))) {
      return c.json({ error: "Too many tries from this network today. Try again tomorrow." }, 429);
    }
        const body = (await c.req.json().catch(() => null)) as { email?: unknown; website?: unknown; check?: unknown } | null;
    // "website" is a box people never see. Something that fills it in is not a
    // person: it is told all went well, and nothing is stored.
    if (typeof body?.website === "string" && body.website !== "") return c.json({ ok: true });
    // A full day is said plainly, to everyone alike and before the address is looked at, so one
    // answer tells nothing about who is listed. (Someone who fills the day to one short of the
    // limit could test one address a day; that costs hundreds of spam checks and shows up in the
    // nightly alert.) It used to answer "ok" and store nothing, which told real people they had
    // joined when they had not.
    if (await fullToday(c.env.DB)) {
      console.error("waitlist: today's share of new addresses is used up");
      c.header("Retry-After", "3600");
      return c.json({ error: "The waitlist is full for today. Try again tomorrow." }, 503);
    }
    const email = cleanEmail(body?.email);
        if (!email) return c.json({ error: "That doesn't look like an email address. Check it for typos and try again." }, 400);
    // Cloudflare Turnstile: was this sent by a person? Checked after the
    // address, so a typo costs no check. Without the secret it is skipped.
        if (c.env.TURNSTILE_SECRET) {
      const check = await passedSpamCheck(c.env.TURNSTILE_SECRET, body?.check, new URL(c.env.PUBLIC_URL).hostname);
      if (check === "unreachable") return c.json({ error: "The spam check couldn't be reached. Try again in a moment." }, 503);
      // The site's own setting is wrong: trying again cannot help, so the answer does not suggest it.
      if (check === "misconfigured") return c.json({ error: CLOSED }, 503);
      // Anything but "passed" stores nothing, whatever answers are added later.
      if (check !== "passed") return c.json({ error: "The spam check didn't pass. Reload the page and try again." }, 400);
        } else if (new URL(c.env.PUBLIC_URL).hostname === LIVE_HOST) {
      // On the live site a missing secret is a mistake, not a choice: take no
      // addresses until it is set again, and say so in the log.
      console.error("waitlist: TURNSTILE_SECRET is not set on the live site; addresses refused");
      return c.json({ error: CLOSED }, 503);
    } else {
      console.error("waitlist: TURNSTILE_SECRET is not set; spam check skipped");
    }
    // One answer for a new address and one already listed. (A day that fills between the check
    // above and here still answers "ok": the insert itself holds the cap.)
    await joinWaitlist(c.env.DB, email);
    return c.json({ ok: true });
  });

  return app;
}
