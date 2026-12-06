import assert from "node:assert/strict";
import { test } from "node:test";
import { cleanEmail, forgetOldWaitlist, fullToday, fullYesterday, joinWaitlist, KEEP_WAITLIST_DAYS, SITEVERIFY, waitlistRoutes, WAITLIST_PER_DAY } from "../src/waitlist.ts";
import { fakeD1 } from "./fake-d1.ts";

const SITE = "https://app.example";
const env = (db = fakeD1()) => ({ DB: db, PUBLIC_URL: SITE });
const count = async (db: D1Database) => (await db.prepare("SELECT count(*) AS n FROM waitlist").first<{ n: number }>())?.n;

function send(db: D1Database, body: unknown, headers: Record<string, string> = {}) {
  return waitlistRoutes().request(
    "/api/waitlist",
    { method: "POST", headers: { origin: SITE, "content-type": "application/json", ...headers }, body: typeof body === "string" ? body : JSON.stringify(body) },
    env(db),
  );
}

test("an address is tidied before it is kept, and things that are not addresses are refused", () => {
  assert.equal(cleanEmail("  Ada@Example.COM "), "ada@example.com");
  assert.equal(cleanEmail("first.last+tag@mail.example.co.uk"), "first.last+tag@mail.example.co.uk");
  assert.equal(cleanEmail("Jose\u0301@example.com"), "jos\u00e9@example.com", "one Unicode form, so look-alikes are one address");
  for (const bad of [
    undefined, null, 7, {}, "", "ada", "ada@", "@example.com", "ada@example", "ada@@example.com", "ada @example.com",
    "ada@exa mple.com", "ada@.example.com", "ada@example..com", "ada@-example.com", "<ada@example.com>",
    'ada"@example.com', "ada@example.com,eve@example.com", "ada@example.com\nbcc: eve@example.com", "ada\u200b@example.com",
    `${"a".repeat(65)}@example.com`, `${"a".repeat(250)}@example.com`, "ada@example.c",
    "=1+2@example.com", "+cmd@example.com", "-x@example.com", "|x@example.com", "@ada@example.com",
    "ada\u061c@example.com", "ada\u180e@example.com", "ada\u034f@example.com", "ada\ufe0f@example.com", "ada\u{e0041}@example.com", "ada\u3164@example.com",
  ]) {
    assert.equal(cleanEmail(bad), null, JSON.stringify(bad));
  }
});

test("joining stores the address once, and says the same thing the second time", async () => {
  const db = fakeD1();
  const first = await send(db, { email: "Ada@Example.com" });
  const again = await send(db, { email: "ada@example.com" });
  assert.equal(first.status, 200);
  assert.deepEqual(await first.json(), { ok: true });
  assert.deepEqual(await again.json(), await (await send(db, { email: "new@example.com" })).json(), "no telling who is listed");
  assert.equal(await count(db), 2);
  const row = await db.prepare("SELECT * FROM waitlist ORDER BY email").first<Record<string, string>>();
  assert.deepEqual(Object.keys(row ?? {}).sort(), ["added_on", "email"], "nothing else stored");
  assert.equal(row?.email, "ada@example.com", "kept in lower case");
  assert.match(row?.added_on ?? "", /^\d{4}-\d{2}-\d{2}$/, "the day only, never the time");
  assert.equal(first.headers.get("cache-control"), "no-store");
});

test("only this site's own page can add an address", async () => {
  const db = fakeD1();
  assert.equal((await send(db, { email: "a@example.com" }, { origin: "https://evil.example" })).status, 403);
  assert.equal((await send(db, "email=a@example.com", { "content-type": "application/x-www-form-urlencoded" })).status, 403);
  assert.equal((await send(db, "email=a@example.com", { "content-type": "text/plain" })).status, 403);
  const noOrigin = await waitlistRoutes().request(
    "/api/waitlist",
    { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "a@example.com" }) },
    env(db),
  );
  assert.equal(noOrigin.status, 403);
  assert.equal(await count(db), 0);
});

test("bad input is refused plainly and never stored", async () => {
  const db = fakeD1();
  assert.equal((await send(db, { email: "not an address" })).status, 400);
  assert.equal((await send(db, { email: ["a@example.com"] })).status, 400);
  assert.equal((await send(db, "{ not json")).status, 400);
  assert.equal((await send(db, { email: "a@example.com'); DROP TABLE waitlist; --" })).status, 400);
  assert.equal((await send(db, { email: `${"a".repeat(5000)}@example.com` })).status, 413, "over 4 KB");
  assert.equal(await count(db), 0);
  assert.equal((await send(db, { email: "o'neil@example.com" })).status, 400, "a quote mark is refused rather than risked");
});

test("something that fills in the hidden box is told all went well, and nothing is kept", async () => {
  const db = fakeD1();
  const answer = await send(db, { email: "bot@example.com", website: "https://spam.example" });
  assert.deepEqual(await answer.json(), { ok: true });
  assert.equal(await count(db), 0);
});

test("a full day says so to everyone alike, so nobody is told they joined when they did not, and nobody learns who is listed", async () => {
  const db = fakeD1();
  assert.equal(await fullToday(db), false);
  for (let i = 0; i < WAITLIST_PER_DAY; i++) assert.equal(await joinWaitlist(db, `p${i}@example.com`), false);
  assert.equal(await joinWaitlist(db, "late@example.com"), true, "the insert itself holds the cap");
  assert.equal(await fullToday(db), true);
  const listed = await send(db, { email: "p3@example.com" });
  const turnedAway = await send(db, { email: "later@example.com" });
  const notAnAddress = await send(db, { email: "nonsense" });
  assert.equal(turnedAway.status, 503);
  assert.equal(listed.status, turnedAway.status);
  assert.equal(notAnAddress.status, turnedAway.status, "said before the address is looked at");
  const said = await turnedAway.json();
  assert.deepEqual(await listed.json(), said);
  assert.deepEqual(said, { error: "The waitlist is full for today. Try again tomorrow." });
  assert.equal(await count(db), WAITLIST_PER_DAY, "nothing added past the cap");
  // The owner hears about it the next night.
  assert.equal(await fullYesterday(db), false);
  await db.prepare("UPDATE waitlist SET added_on = date('now', '-1 day')").run();
  assert.equal(await fullYesterday(db), true);
  await db.prepare("UPDATE waitlist SET added_on = date('now')").run();
  // The next day there is room again.
  await db.prepare("UPDATE waitlist SET added_on = date('now', '-1 day')").run();
  assert.equal(await joinWaitlist(db, "late@example.com"), false);
  assert.equal(await count(db), WAITLIST_PER_DAY + 1);
});

test("a network gets a few tries a minute, and a few more a day", async () => {
  const db = fakeD1();
  const windows = new Map<string, number[]>();
  const counter = {
    idFromName: (name: string) => name,
    get: () => ({
      hit: async (key: string, limit: number, windowMs: number) => {
        const times = windows.get(key) ?? [];
        windows.set(key, times);
        const now = Date.now() + clock;
        while (times.length > 0 && times[0]! <= now - windowMs) times.shift();
        if (times.length >= limit) return false;
        times.push(now);
        return true;
      },
    }),
  };
  let clock = 0;
  let n = 0;
  const post = () =>
    waitlistRoutes().request(
      "/api/waitlist",
      { method: "POST", headers: { origin: SITE, "content-type": "application/json", "cf-connecting-ip": "203.0.113.9" }, body: JSON.stringify({ email: `x${n++}@example.com` }) },
      { ...env(db), RATE_COUNTER: counter as never },
    );
  const minute = [];
  for (let i = 0; i < 5; i++) minute.push((await post()).status);
  assert.deepEqual(minute, [200, 200, 200, 429, 429], "three a minute");
  assert.ok(windows.has("waitlist:203.0.113.9"));

  const day = [];
  for (let m = 1; m <= 6; m++) {
    clock = m * 61_000;
    for (let i = 0; i < 3; i++) day.push((await post()).status);
  }
  assert.equal(day.filter((s) => s === 200).length, 7, "ten in a day, three of them already used");
  assert.equal(await count(db), 10);
  clock = 25 * 60 * 60_000;
  assert.equal((await post()).status, 200, "the next day is open again");
});

test("addresses are deleted within 12 months", async () => {
  // The privacy notice promises "within 12 months". The clean-up runs nightly and can miss a night,
  // so the limit has to leave a spare night before day 365.
  assert.ok(KEEP_WAITLIST_DAYS <= 362, "keeping addresses longer breaks the privacy notice's promise");

  const db = fakeD1();
  await joinWaitlist(db, "edge@example.com");
  await joinWaitlist(db, "new@example.com");
  // On the last day it may be kept, it is kept.
  await db.prepare(`UPDATE waitlist SET added_on = date('now', '-${KEEP_WAITLIST_DAYS} days') WHERE email = 'edge@example.com'`).run();
  await forgetOldWaitlist(db).run();
  assert.equal(await count(db), 2);
  // One day later it goes, and the newer one stays.
  await db.prepare(`UPDATE waitlist SET added_on = date('now', '-${KEEP_WAITLIST_DAYS + 1} days') WHERE email = 'edge@example.com'`).run();
  await forgetOldWaitlist(db).run();
  assert.equal(await count(db), 1);
});

// --- Cloudflare Turnstile ------------------------------------------------------

/** Answers Cloudflare's check the way it is told to, and records what was sent. */
function fakeTurnstile(
  answer: "pass" | "fail" | "down",
  made: { hostname?: string; action?: string; status?: number; reasons?: unknown; text?: string } = {},
) {
  const sent: URLSearchParams[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    assert.equal(String(url), SITEVERIFY);
    sent.push(new URLSearchParams(init?.body as URLSearchParams));
    if (answer === "down") throw new Error("timed out");
    const body = { success: answer === "pass", hostname: made.hostname ?? "app.example", action: made.action ?? "waitlist", "error-codes": made.reasons ?? [] };
    return new Response(made.text ?? JSON.stringify(body), { status: made.status ?? 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return { sent, restore: () => void (globalThis.fetch = real) };
}

/** Runs `work` with the error log caught, and gives back what was written. */
async function logged(work: () => Promise<void>): Promise<string> {
  const real = console.error;
  const lines: string[] = [];
  console.error = (...parts: unknown[]) => void lines.push(parts.join(" "));
  try {
    await work();
  } finally {
    console.error = real;
  }
  return lines.join("\n");
}

function sendChecked(db: D1Database, body: unknown) {
  return waitlistRoutes().request(
    "/api/waitlist",
    { method: "POST", headers: { origin: SITE, "content-type": "application/json" }, body: JSON.stringify(body) },
    { ...env(db), TURNSTILE_SECRET: "secret-for-tests" },
  );
}

test("with Turnstile on, an address is kept only when the spam check passed", async () => {
  const db = fakeD1();
  const cloudflare = fakeTurnstile("pass");
  try {
    const answer = await sendChecked(db, { email: "ada@example.com", check: "token-1" });
    assert.equal(answer.status, 200);
    assert.equal(await count(db), 1);
    // Only the secret and the token go to Cloudflare: no network address, no email address.
    assert.deepEqual([...cloudflare.sent[0]!.keys()].sort(), ["response", "secret"]);
    assert.equal(cloudflare.sent[0]!.get("response"), "token-1");
    assert.equal(cloudflare.sent[0]!.get("secret"), "secret-for-tests");
  } finally {
    cloudflare.restore();
  }
});

test("with Turnstile on, a failed, missing or odd token is refused and nothing is kept", async () => {
  const db = fakeD1();
  const cloudflare = fakeTurnstile("fail");
  try {
    assert.equal((await sendChecked(db, { email: "ada@example.com", check: "bad" })).status, 400);
    const asked = cloudflare.sent.length;
    for (const check of [undefined, "", 7, ["t"], "x".repeat(2100)]) {
      assert.equal((await sendChecked(db, { email: "ada@example.com", check })).status, 400);
    }
    assert.equal(cloudflare.sent.length, asked, "Cloudflare is not asked about tokens that cannot be genuine");
    assert.equal(await count(db), 0);
  } finally {
    cloudflare.restore();
  }
});

test("a token served for the domain the site sits under counts, since a widget for a domain covers its subdomains", async () => {
  const db = fakeD1();
  const live = "https://app.shipbrace.com";
  const cloudflare = fakeTurnstile("pass", { hostname: "shipbrace.com" });
  try {
    const answer = await waitlistRoutes().request(
      "/api/waitlist",
      { method: "POST", headers: { origin: live, "content-type": "application/json" }, body: JSON.stringify({ email: "ada@example.com", check: "t" }) },
      { DB: db, PUBLIC_URL: live, TURNSTILE_SECRET: "s" },
    );
    assert.equal(answer.status, 200);
    assert.equal(await count(db), 1);
  } finally {
    cloudflare.restore();
  }
});

test("when Turnstile cannot be reached, the waitlist refuses rather than letting everything in", async () => {
  const db = fakeD1();
  const cloudflare = fakeTurnstile("down");
  try {
    assert.equal((await sendChecked(db, { email: "ada@example.com", check: "token" })).status, 503);
    assert.equal(await count(db), 0);
  } finally {
    cloudflare.restore();
  }
});

test("a secret Cloudflare does not accept closes the waitlist and says so in the log, not 'try again in a moment'", async () => {
  for (const reasons of [["invalid-input-secret"], ["missing-input-secret"], ["invalid-parsed-secret"]]) {
    const db = fakeD1();
    // Cloudflare answers a refused secret with a 400 and its reasons in the body.
    const cloudflare = fakeTurnstile("fail", { status: 400, reasons });
    try {
      let answer: Response | undefined;
      const log = await logged(async () => {
        answer = await sendChecked(db, { email: "ada@example.com", check: "token-1" });
      });
      assert.equal(answer!.status, 503);
      assert.match(((await answer!.json()) as { error: string }).error, /isn't taking addresses/);
      assert.match(log, /does not accept TURNSTILE_SECRET \(400: /);
      assert.ok(!log.includes("secret-for-tests") && !log.includes("token-1"), "neither the secret nor the token is logged");
      assert.equal(await count(db), 0);
    } finally {
      cloudflare.restore();
    }
  }
});

test("a refused token is 'didn't pass' whatever status Cloudflare answers with", async () => {
  for (const status of [200, 400]) {
    const db = fakeD1();
    const cloudflare = fakeTurnstile("fail", { status, reasons: ["invalid-input-response"] });
    try {
      const answer = await sendChecked(db, { email: "ada@example.com", check: "token" });
      assert.equal(answer.status, 400, String(status));
      assert.match(((await answer.json()) as { error: string }).error, /didn't pass/);
      assert.equal(await count(db), 0);
    } finally {
      cloudflare.restore();
    }
  }
});

test("an answer that says 'success' but is not a 200 keeps nothing", async () => {
  for (const status of [400, 403, 404]) {
    const db = fakeD1();
    const cloudflare = fakeTurnstile("pass", { status });
    try {
      let answer: Response | undefined;
      await logged(async () => {
        answer = await sendChecked(db, { email: "ada@example.com", check: "token" });
      });
      assert.equal(answer!.status, 400, String(status));
      assert.equal(await count(db), 0);
    } finally {
      cloudflare.restore();
    }
  }
});

test("Cloudflare failing itself, or answering something unreadable, is 'couldn't be reached' and nothing is kept", async () => {
  const cases = [{ status: 500 }, { status: 503, text: "<html>down</html>" }, { reasons: ["internal-error"] }, { text: "not json" }];
  for (const made of cases) {
    const db = fakeD1();
    const cloudflare = fakeTurnstile("pass", made);
    try {
      let answer: Response | undefined;
      const log = await logged(async () => {
        answer = await sendChecked(db, { email: "ada@example.com", check: "token" });
      });
      assert.equal(answer!.status, 503, JSON.stringify(made));
      assert.match(((await answer!.json()) as { error: string }).error, /couldn't be reached/);
      assert.match(log, /waitlist: Turnstile/);
      assert.ok(!log.includes("down</html>") && !log.includes("not json"), "the answer's own text is not logged");
      assert.equal(await count(db), 0);
    } finally {
      cloudflare.restore();
    }
  }
});

test("reasons that do not look like Cloudflare's short codes are kept out of the log", async () => {
  const db = fakeD1();
  const cloudflare = fakeTurnstile("fail", { status: 400, reasons: ["invalid-input-secret", "line\nbreak", "<b>", 7, "x".repeat(60)] });
  try {
    const log = await logged(async () => {
      await sendChecked(db, { email: "ada@example.com", check: "token" });
    });
    assert.match(log, /\(400: invalid-input-secret\)$/);
  } finally {
    cloudflare.restore();
  }
});

test("a token made on another site, or by another form, is refused", async () => {
    for (const made of [{ hostname: "elsewhere.example" }, { hostname: "pp.example" }, { hostname: "" }, { action: "login" }]) {
    const db = fakeD1();
    const cloudflare = fakeTurnstile("pass", made);
    try {
      assert.equal((await sendChecked(db, { email: "ada@example.com", check: "token" })).status, 400, JSON.stringify(made));
      assert.equal(await count(db), 0);
    } finally {
      cloudflare.restore();
    }
  }
});

test("on the live site, a missing secret closes the waitlist instead of skipping the check", async () => {
  const db = fakeD1();
  const live = "https://shipbrace.com";
  const answer = await waitlistRoutes().request(
    "/api/waitlist",
    { method: "POST", headers: { origin: live, "content-type": "application/json" }, body: JSON.stringify({ email: "ada@example.com" }) },
    { DB: db, PUBLIC_URL: live },
  );
  assert.equal(answer.status, 503);
  assert.equal(await count(db), 0);
});

test("a typo is answered without spending a spam check", async () => {
  const db = fakeD1();
  const cloudflare = fakeTurnstile("pass");
  try {
    assert.equal((await sendChecked(db, { email: "not an address", check: "token" })).status, 400);
    assert.equal(cloudflare.sent.length, 0);
  } finally {
    cloudflare.restore();
  }
});
