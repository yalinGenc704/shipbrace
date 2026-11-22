import type { PushJob } from "@shipbrace/server/github/webhook.ts";
import type { RateCounter } from "./rate-counter.ts";
import type { Reviewer } from "./reviewer.ts";

/** What the Worker is given by Cloudflare (wrangler.jsonc, plus secrets). */
export interface Env {
  DB: D1Database;
  REVIEWS: Queue<PushJob>;
  REVIEWER: DurableObjectNamespace<Reviewer>;
  ASSETS: Fetcher;

  PUBLIC_URL: string;
  AI_REVIEW: "on" | "off";
  /**
   * Whether the AI step may also read the app's own cleaning functions (the
   * outside step `judge`). Its own switch, so it can be turned off without
   * touching the rest of the AI step; it does nothing unless AI_REVIEW is on.
   */
  AI_CLEANER_CHECK?: "on" | "off";
  PACKAGE_LOOKUP: "on" | "off";
  GITHUB_APP_ID: string;
  /**
   * Who may sign in: GitHub account numbers, comma-separated, or the word
   * `everyone`. Missing or empty means nobody.
   */
  ALLOWED_GITHUB_IDS?: string;
  /** Most reviews started in any 24 hours, across everyone: a safety cap. */
  DAILY_REVIEW_LIMIT: string;
  /** Most reviews started per calendar month by one GitHub account (installation). */
  MONTHLY_REVIEW_LIMIT?: string;
  /** Most reviews started in any 24 hours by one GitHub account (installation). */
  ACCOUNT_DAILY_REVIEW_LIMIT?: string;
  /**
   * GitHub user ids (comma-separated) whose reviews may use the AI step --
   * the only part with a per-review cost. Empty means nobody.
   */
  AI_ALLOWED_GITHUB_IDS?: string;
  /** For "Sign in with GitHub", from the App's settings page. Not secret. */
  GITHUB_CLIENT_ID: string;
  /** The App's address on GitHub, for "allow ShipBrace on this repository". */
  GITHUB_APP_SLUG: string;

  /**
   * Exact per-minute limits (rate-counter.ts): one counter per signed-in
   * person, or per address before sign-in. Optional so tests and local runs
   * work without it.
   */
  RATE_COUNTER?: DurableObjectNamespace<RateCounter>;
  /** Cloudflare's email service, for the nightly alert (alerts.ts). Optional: tests and local runs. */
  EMAIL?: SendEmail;

  /** Secrets, set with `wrangler secret put`; never in the config file. */
  GITHUB_PRIVATE_KEY?: string;
  GITHUB_WEBHOOK_SECRET?: string;
  ANTHROPIC_API_KEY?: string;
  /** The App's sign-in secret, from its settings page. */
  GITHUB_CLIENT_SECRET?: string;
  /** 32 random bytes, base64: encrypts the GitHub tokens of signed-in people. */
  SESSION_KEY?: string;
    /** Where the nightly alert goes: an address verified in Cloudflare. A secret, since the repository is public. */
  ALERT_EMAIL?: string;
  /**
   * The waitlist's Turnstile secret key (Cloudflare dashboard, Turnstile). With
   * it set, the waitlist takes only requests whose spam check passed
   * (waitlist.ts); without it the check is skipped and the log says so.
   */
  TURNSTILE_SECRET?: string;
}
