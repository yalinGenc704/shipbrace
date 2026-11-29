import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env.ts";
import { allowHit } from "./rate-window.ts";

/**
 * One exact counter per key (a signed-in person, or an address before
 * sign-in). Cloudflare runs a single instance of each, so every server asks
 * the same counter -- unlike the built-in rate limiting binding, which counts
 * on each server separately and barely engaged when measured live.
 *
 * Per-minute counts live in memory: an idle counter that Cloudflare puts to
 * sleep starts again from zero, which only matters after a quiet spell, never
 * mid-flood. A limit over a long window (the waitlist's per-day one) would be
 * emptied by that sleep, so its allowed hits are also written to the counter's
 * own storage: times only, under a fixed name, nothing about who (there is one
 * counter per key, so the key itself, which holds a network address, never
 * needs to be stored). An alarm deletes them one window after the last allowed
 * hit, when every one of them has expired.
 */
export class RateCounter extends DurableObject<Env> {
  private readonly hits = new Map<string, number[]>();

  /** True when this hit is allowed under `limit` per `windowMs`. */
  async hit(bucket: string, limit: number, windowMs: number): Promise<boolean> {
    const kept = windowMs >= KEPT_FROM_MS;
    let times = this.hits.get(bucket);
    if (!times) {
      times = kept ? ((await this.ctx.storage.get<number[]>(KEPT_AS)) ?? []) : [];
      this.hits.set(bucket, times);
    }
    const allowed = allowHit(times, Date.now(), limit, windowMs);
    if (kept && allowed) {
      await this.ctx.storage.put(KEPT_AS, times);
      await this.ctx.storage.setAlarm(Date.now() + windowMs);
    }
    return allowed;
  }

  /** One window after the last allowed hit: nothing kept is still in any window. */
  override async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
    this.hits.clear();
  }
}

/** Windows at least this long are kept in storage; shorter ones are not worth a write per hit. */
const KEPT_FROM_MS = 60 * 60_000;
/** The one name kept hits are stored under. One counter serves one key, with at most one long window. */
const KEPT_AS = "hits";
