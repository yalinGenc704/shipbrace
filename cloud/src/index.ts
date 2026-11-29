import { handleWebhook, reviewPush, type PushJob, type ReviewDeps } from "@shipbrace/server/github/webhook.ts";
import { Hono } from "hono";
import { secureHeaders } from "hono/secure-headers";
import { accountRoutes, forgetInstallation, installationIsSetUp, reviewsPushes } from "./accounts.ts";
import { emailAlert } from "./alerts.ts";
import { alertLine, forgetOldAudit, refusedLastDay } from "./audit.ts";
import { forgetOldDeliveries, queueOnce } from "./deliveries.ts";
import { forgetOldProblems, recordProblem } from "./problems.ts";
import type { Env } from "./env.ts";
import { d1History } from "./history-d1.ts";
import { forgetOldStarts } from "./limits.ts";
import { reviewInContainer } from "./review-container.ts";
import { forgetOldWaitlist, fullYesterday, WAITLIST_FULL_ALERT, waitlistRoutes } from "./waitlist.ts";
import { webhookBodyLimit } from "./webhook-limit.ts";
import { homePage, isHomePage } from "./home-page.ts";

export { ContainerProxy } from "@cloudflare/containers";
export { Reviewer } from "./reviewer.ts";
export { RateCounter } from "./rate-counter.ts";

/**
 * ShipBrace (still named ShipBrace in the code) on Cloudflare.
 *
 *   GitHub push ──▶ this Worker: check the signature, queue the push, answer
 *                    │
 *                    ▼
 *                  queue ──▶ fetch the code from GitHub, start a reviewer
 *                             container (no internet), post the check, keep
 *                             the result in D1
 *
 * The dashboard's files are served by Cloudflare directly (wrangler.jsonc,
 * `assets`); only /api/* reaches this code.
 */

const app = new Hono<{ Bindings: Env }>();

app.use(
  "*",
  secureHeaders({
    contentSecurityPolicy: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] },
  }),
);

// Search engines may read the site (app/public/robots.txt), and must, to draw
// the home page, which asks /api/me who is visiting. None of these answers is
// a page to list.
app.use("*", async (c, next) => {
  await next();
  c.header("X-Robots-Tag", "noindex");
  // And none is to be kept by a browser or anything in between: they say who is signed in.
  c.header("Cache-Control", "no-store");
});

// Nothing about the deployment: anyone can call this.
app.get("/api/health", (c) => c.json({ ok: true }));

app.post("/api/github/webhook", webhookBodyLimit, async (c) => {
  const secret = c.env.GITHUB_WEBHOOK_SECRET;
  if (!secret || !c.env.GITHUB_PRIVATE_KEY) return c.json({ error: "GitHub integration is not configured." }, 503);

  const jobs: PushJob[] = [];
  const result = await handleWebhook(
    {
      secret,
      schedule: (job) => void jobs.push(job),
      isSetUp: (id) => installationIsSetUp(c.env.DB, id),
      reviewsPushes: (id) => reviewsPushes(c.env.DB, id),
      forget: (id, repos) => forgetInstallation(c.env.DB, id, repos),
    },
    { signature: c.req.header("x-hub-signature-256"), event: c.req.header("x-github-event") },
    await c.req.text(),
  );
  // The same message delivered again (GitHub's retry, or Redeliver) is not a
  // second push: it is acknowledged, and not reviewed or counted again.
  // Queued before answering, so an accepted push is never lost.
  if (jobs.length > 0) {
    const queued = await queueOnce(c.env.DB, c.req.header("x-github-delivery"), async () => {
      for (const job of jobs) await c.env.REVIEWS.send(job);
    });
    if (!queued) return c.json({ accepted: false, reason: "This delivery was already received." }, 202);
  }
  return result.status === 204 ? c.body(null, 204) : c.json(result.body, result.status as 200);
});

// There is no folder to review on Cloudflare (that is the laptop's feature).
// Answered before sign-in, so the front page can tell and show the home page.
app.get("/api/review", (c) => c.json({ error: "Not found." }, 404));

// The waitlist on the home page: the one thing a visitor can send without
// signing in. Mounted before the account routes, which ask for a session.
app.route("/", waitlistRoutes());

// Sign-in, the notices, pasting a link, and kept reviews for people who may see them.
app.route("/", accountRoutes());

app.all("/api/*", (c) => c.json({ error: "Not found." }, 404));

function reviewDeps(env: Env, job: PushJob): ReviewDeps {
  return {
    credentials: { appId: env.GITHUB_APP_ID, privateKey: env.GITHUB_PRIVATE_KEY ?? "" },
    review: (snapshot) => reviewInContainer(env, snapshot, job.installationId, job.ranBy),
    history: d1History(env.DB),
    publicUrl: env.PUBLIC_URL.replace(/\/+$/, ""),
    log: (message, error) => console.error(message, error instanceof Error ? error.message : ""),
    recordProblem: (problem) => recordProblem(env.DB, problem),
  };
}

/** How long kept reviews are kept. Older ones are deleted every night. */
const KEEP_DAYS = 90;

export default {
  // The home page's headers are set in code (src/home-page.ts); everything else the Worker sees is /api or /auth.
  fetch: (request: Request, env: Env, ctx: ExecutionContext) =>
    isHomePage(request) ? homePage(request, env.ASSETS) : app.fetch(request, env, ctx),

  /**
   * Nightly: old reviews, finished sign-ins, spent rate-limit records,
   * year-old audit records, and repositories and people nothing refers to.
   */
  async scheduled(_event: ScheduledController, env: Env): Promise<void> {
    // First, so a failed clean-up never hides it: one line in the log when
    // more attempts were refused in the last day than happens by accident.
    try {
      const line = alertLine(await refusedLastDay(env.DB));
      if (line) {
        console.error(line);
        // And by email to the owner; a failure here is logged, never in the way of the clean-up.
        try {
          if ((await emailAlert(env.EMAIL, env.ALERT_EMAIL, line)) === "not set up") {
            console.error("alert not emailed: EMAIL or ALERT_EMAIL is not set");
          }
        } catch (error) {
          console.error("could not email the alert:", error instanceof Error ? error.message : "");
        }
      }
    } catch (error) {
      console.error("could not count refused attempts:", error instanceof Error ? error.message : "");
    }
    // The same for a waitlist that took its daily limit: a sign of junk sign-ups, and real people turned away.
    try {
      if (await fullYesterday(env.DB)) {
        console.error(WAITLIST_FULL_ALERT);
        try {
          await emailAlert(
            env.EMAIL,
            env.ALERT_EMAIL,
            WAITLIST_FULL_ALERT,
            "ShipBrace: the waitlist was full yesterday",
            "This is ShipBrace's nightly check. Look at yesterday's addresses before writing to the list: a full day can mean junk sign-ups.",
          );
        } catch (error) {
          console.error("could not email the alert:", error instanceof Error ? error.message : "");
        }
      }
    } catch (error) {
      console.error("could not count the waitlist:", error instanceof Error ? error.message : "");
    }
    await env.DB.batch([
      env.DB.prepare("DELETE FROM reviews WHERE created_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)").bind(`-${KEEP_DAYS} days`),
      env.DB.prepare("DELETE FROM sessions WHERE expires_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now')"),
      env.DB.prepare("DELETE FROM review_requests WHERE requested_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 day')"),
      forgetOldStarts(env.DB),
      forgetOldAudit(env.DB),
      forgetOldDeliveries(env.DB),
      forgetOldProblems(env.DB),
      forgetOldWaitlist(env.DB),
      // Repositories with no reviews left, and people with no session and no
      // installation to their name, once older than the reviews' own limit.
      env.DB.prepare(
        "DELETE FROM repositories WHERE id NOT IN (SELECT repository_id FROM reviews) AND created_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
      ).bind(`-${KEEP_DAYS} days`),
      // Switch rows for repositories ShipBrace no longer knows, once old.
      env.DB.prepare(
        "DELETE FROM repo_settings WHERE github_id NOT IN (SELECT github_id FROM repositories) AND changed_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
      ).bind(`-${KEEP_DAYS} days`),
      env.DB.prepare(
        "DELETE FROM users WHERE github_id NOT IN (SELECT github_id FROM sessions) AND github_id NOT IN (SELECT set_up_by FROM installations WHERE set_up_by IS NOT NULL) AND created_at < strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?)",
      ).bind(`-${KEEP_DAYS} days`),
    ]);
  },

  /**
   * One push at a time per message. Never retried: a failed review already
   * posts "could not be completed" on the check, and a retry would post a
   * second check for the same commit.
   */
  async queue(batch: MessageBatch<PushJob>, env: Env): Promise<void> {
    for (const message of batch.messages) {
      await reviewPush(reviewDeps(env, message.body), message.body);
      message.ack();
    }
  },
} satisfies ExportedHandler<Env, PushJob>;
