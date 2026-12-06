import { useEffect, useRef, useState, type FormEvent } from "react";
import { joinWaitlist, signInUrl } from "../lib/account.ts";
import { usePage } from "../lib/page.ts";
import { currentTheme } from "../lib/theme.ts";
import { loadTurnstile, TURNSTILE_SITE_KEY } from "../lib/turnstile.ts";
import { Brand } from "./brand.tsx";
import { SkipLink } from "./ui.tsx";

/**
 * The home page: what anyone sees before signing in.
 *
 * It says what ShipBrace does, who it is for and that it is not open yet, and
 * gives invited people their way in. The finding beside the headline is the
 * wording of a real report on the sample app (`npm run fixture`), so the page
 * shows the product instead of describing it; keep it word for word.
 *
 * Nothing here promises that an app will be secure: the limits section says
 * the opposite on purpose (see `ui.tsx`, "Nothing says secure").
 */
export function Landing({ inviteOnly = false }: { inviteOnly?: boolean }) {
  const [joined, setJoined] = useState(alreadyJoined);
  const top = useRef<HTMLHeadingElement>(null);
  usePage(null);

  /** After joining: back to the top of the page, where the status line now says so. */
  function onJoined() {
    rememberJoined();
    setJoined(true);
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    window.scrollTo({ top: 0, behavior: calm ? "auto" : "smooth" });
    // Screen readers and keyboards start again at the headline too.
    top.current?.focus({ preventScroll: true });
  }

  return (
    <div className="home">
      <SkipLink />
      <div className="home-wrap">
        <header className="home-top">
          <Brand href="/" />
          <a className="signin" href={signInUrl("/")}>
            Sign in
          </a>
        </header>

        <main id="main" tabIndex={-1}>
          <section className="home-hero">
            <div>
              <h1 ref={top} tabIndex={-1}>
                Ship your app securely
              </h1>
              <p className="home-sub">A safety check for apps built with AI.</p>
              <p className="home-what">
                ShipBrace is for vibecoders and non-technical developers who don't read the code themselves.
              </p>
              <p className="home-what">
                It reads your app's code on GitHub and lists the security problems it can prove, each explained in
                everyday words. A review can't promise there are none left.
              </p>
              <p className="home-what">
                Keep building with whichever AI coding tool you use. ShipBrace works beside it and checks what you push
                to GitHub.
              </p>

              {inviteOnly ? (
                <div className="home-refused" role="status">
                  <p>
                    <strong>Your GitHub account isn't on the invite list.</strong>
                  </p>
                  <p>ShipBrace is in private testing with a few invited people. To hear when it opens, join the waitlist below.</p>
                </div>
              ) : joined ? (
                <p className="home-status home-joined" role="status">
                  <strong>You're on the waitlist.</strong> ShipBrace will email you once, when it opens.
                </p>
              ) : (
                <p className="home-status">
                  <strong>Coming soon.</strong> ShipBrace is in private testing with a few invited people.
                </p>
              )}

              <div className="home-invite">
                <span>Have an invite?</span>
                <a className="home-btn" href={signInUrl("/")}>
                  <GitHubMark />
                  Sign in with GitHub
                </a>
              </div>
              <p className="home-fine">
                Before your first review you'll be asked to agree to the <a href="/terms">terms of service</a>. The{" "}
                <a href="/privacy">privacy notice</a> says what ShipBrace keeps. ShipBrace never sees or stores a
                password.
              </p>

              {!joined && <Waitlist onJoined={onJoined} />}
            </div>

            <figure className="home-sample">
              <article className="home-finding" aria-label="A sample finding">
                <header>
                  <span className="grade">High risk</span>
                  <span className="item">Visitor input is never run as a command or as code</span>
                </header>
                <dl>
                  <div>
                    <dt>What's happening</dt>
                    <dd>
                      Something the visitor sends from their browser on the action <code>/api/admin/purge</code> is used
                      directly in a command run on the computer that hosts your site, and nothing checks it first.
                    </dd>
                  </div>
                  <div>
                    <dt>Why this matters</dt>
                    <dd>
                      Someone could run their own commands on the machine hosting your site, which usually means full
                      control of it.
                    </dd>
                  </div>
                  <div>
                    <dt>What to do</dt>
                    <dd>
                      Never build a computer command out of a visitor's text. Better still, use a ready-made package
                      that does the job without running a command at all.
                    </dd>
                  </div>
                </dl>
              </article>
              <figcaption>
                One finding from a real ShipBrace report, on a sample app with flaws put in on purpose.
              </figcaption>
            </figure>
          </section>
        </main>
      </div>

      <section className="home-hull" aria-labelledby="how">
        <svg className="home-loadline" viewBox="0 0 200 200" fill="none" stroke="currentColor" strokeWidth="13" aria-hidden>
          <circle cx="100" cy="100" r="58" />
          <path d="M6 100h188" />
        </svg>
        <div className="home-wrap">
          <h2 id="how">How a review works</h2>
          <ol className="home-steps">
            <Step number={1} title="Connect a repository">
              Sign in with GitHub and choose which repositories ShipBrace may read. You can change the list at any time.
            </Step>
            <Step number={2} title="ShipBrace reads the code">
              It reads your code without running it, inside a sealed container with no internet access.
            </Step>
            <Step number={3} title="You get a report">
              The report lists the problems it could prove under "Needs fixing", in plain language. Anything it couldn't check goes under "Needs your check", for you to look at.
            </Step>
            <Step number={4} title="Every push is checked again">
              After that, ShipBrace reviews each change you push and shows the result on the commit in GitHub.
            </Step>
          </ol>
        </div>
      </section>

      <div className="home-wrap">
        <section className="home-limits" aria-labelledby="limits">
          <h2 id="limits">The limits of a review</h2>
          <div className="home-prose">
            <p>
              A ShipBrace review doesn't mean your app is secure. It looks for the security mistakes it knows how to find. Some things can't be checked from code at all, such as whether anyone would notice an attack on your site.
            </p>
            <p>
              When a report calls something a problem, ShipBrace has traced it through your code. Code that only looks
              risky goes in a separate list, "worth a look".
            </p>
            <p>
              The checks are fixed rules. An AI can suggest places to look, and the rules decide whether a suggestion is
              a real problem.
            </p>
          </div>
        </section>
        <section className="home-limits" aria-labelledby="who-sees">
          <h2 id="who-sees">Who can see your reports</h2>
          <div className="home-prose">
            <p>
              Only the person who started a review and the repository's admins, and only while GitHub still lets them see the
              repository. ShipBrace deletes each report after 90 days.
            </p>
          </div>
        </section>
      </div>

      <footer className="home-foot">
        <div className="home-wrap">
          <p>ShipBrace</p>
          <nav aria-label="More">
            <a href="/terms">Terms of service</a>
            <a href="/privacy">Privacy notice</a>
            <a href="https://github.com/yalinGenc704/shipbrace">Source code on GitHub</a>
          </nav>
        </div>
      </footer>
    </div>
  );
}

/** Where this browser remembers that someone here joined: a yes, never the address. */
const JOINED_KEY = "shipbrace-waitlist-joined";

function alreadyJoined(): boolean {
  try {
    return window.localStorage.getItem(JOINED_KEY) === "yes";
  } catch {
    return false;
  }
}

function rememberJoined(): void {
  try {
    window.localStorage.setItem(JOINED_KEY, "yes");
  } catch {
    // Private windows may refuse; the page still hides the form until it is reloaded.
  }
}

/**
 * The waitlist: one email address, kept only to say when ShipBrace opens (the
 * privacy notice says the rest; the server side is cloud/src/waitlist.ts).
 * What is promised under the field is what the server does, so change both
 * together.
 *
 * Once someone has joined, the form goes away, in this visit and in later
 * ones from the same browser, so it cannot simply be filled in again and
 * again. That only stops a person; the server's limits stop scripts.
 */
function Waitlist({ onJoined }: { onJoined: () => void }) {
  const [email, setEmail] = useState("");
  // A box people never see or reach. Whatever fills it in is not a person.
  const [website, setWebsite] = useState("");
  // "checking": Join was pressed before the spam check finished. The address is sent when it does.
  const [state, setState] = useState<"ready" | "checking" | "sending" | "listed">("ready");
  const [error, setError] = useState("");
  // The spam check: Cloudflare's widget lives in this box, and hands over a one-time token.
  const box = useRef<HTMLDivElement>(null);
  const widget = useRef<string | null>(null);
  const [token, setToken] = useState("");
  // "asking": Cloudflare shows its tick box and waits for the visitor.
  const [check, setCheck] = useState<"idle" | "running" | "asking" | "failed" | "blocked">("idle");
  // The address was edited during the wait, which ended it: the form says so until the next press.
  const [edited, setEdited] = useState(false);

  const started = useRef(false);
  const gone = useRef(false);
  // True from the moment an address starts on its way until the answer is back: one press, one request.
  const busy = useRef(false);

  // The check starts when someone fills in the field (typing, pasting, autofill), not when the page
  // opens: visitors who never use the form are not sent to Cloudflare.
  function startCheck() {
    if (started.current) return;
    started.current = true;
    setCheck("running");
    loadTurnstile()
      .then((turnstile) => {
        if (gone.current || !box.current) return;
        widget.current = turnstile.render(box.current, {
          sitekey: TURNSTILE_SITE_KEY,
          action: "waitlist",
          // Shown only when Cloudflare needs the visitor to do something.
          appearance: "interaction-only",
          theme: currentTheme(),
          size: "flexible",
          callback: (value) => {
            setToken(value);
            setCheck("running");
          },
          "before-interactive-callback": () => setCheck("asking"),
          "after-interactive-callback": () => setCheck((now) => (now === "asking" ? "running" : now)),
          // Cloudflare then fetches a fresh token by itself.
          "expired-callback": () => setToken(""),
          "error-callback": () => {
            setToken("");
            setCheck("failed");
          },
          "unsupported-callback": () => {
            setToken("");
            setCheck("failed");
          },
        });
      })
      .catch(() => {
        started.current = false;
        if (!gone.current) setCheck("blocked");
      });
  }

  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
      if (widget.current) window.turnstile?.remove(widget.current);
    };
  }, []);

  async function send(value: string) {
    if (busy.current) return;
    busy.current = true;
    setState("sending");
    setError("");
    const result = await joinWaitlist(email.trim(), website, value);
    busy.current = false;
    if (gone.current) return;
    if (result.ok) {
      setState("listed");
      onJoined();
      return;
    }
    // A token works once: get a fresh one before the next try.
    setToken("");
    if (widget.current) window.turnstile?.reset(widget.current);
    setState("ready");
    setError(result.error ?? "Your address wasn't sent. Check your connection and try again.");
  }

  function join(event: FormEvent) {
    event.preventDefault();
    if (state !== "ready" || busy.current || !email.trim()) return;
    setError("");
    setEdited(false);
    // Pressing Join again after a check that failed runs the check again.
    if (check === "failed" && widget.current) {
      window.turnstile?.reset(widget.current);
      setCheck("running");
    }
    startCheck();
    if (token) void send(token);
    else setState("checking");
  }

  // Join was pressed first: the address goes as soon as the check hands over its token, and the
  // wait ends with a reason when the check cannot finish.
  useEffect(() => {
    if (state !== "checking") return;
    if (token) {
      void send(token);
      return;
    }
    if (check === "blocked" || check === "failed") {
      setState("ready");
      setError(check === "blocked" ? CHECK_BLOCKED : CHECK_FAILED);
      return;
    }
    // While Cloudflare waits for the visitor's tick there is no hurry.
    if (check === "asking") return;
    const slow = window.setTimeout(() => {
      setState("ready");
      setError(CHECK_SLOW);
    }, CHECK_WAIT_MS);
    return () => window.clearTimeout(slow);
    // `send` is left out on purpose. The address cannot change during the wait: editing it ends the wait.
  }, [state, token, check]);

  const waiting = state === "checking";
  const status =
    check === "asking" && !token
      ? waiting
        ? "Cloudflare is asking you to confirm you're a person. Tick its box below and your address is sent."
        : "Cloudflare is asking you to confirm you're a person. Tick its box below, then join."
      : waiting
        ? "Checking that a person is using the form…"
        : edited && state === "ready"
          ? "You changed the address, so it wasn't sent. Press Join again to send it."
          : "";

  return (
    <form className="home-waitlist" onSubmit={join}>
      <label htmlFor="waitlist-email">Not invited yet? Join the waitlist</label>
      <div className="home-waitlist-row">
        <input
          id="waitlist-email"
          type="email"
          inputMode="email"
          autoComplete="email"
          autoCapitalize="off"
          spellCheck={false}
          required
          maxLength={254}
          placeholder="you@example.com"
          value={email}
          onChange={(event) => {
            setEmail(event.target.value);
            // Editing the address during the wait ends it: what is sent is what was there at the press.
            if (state === "checking" && !busy.current) {
              setState("ready");
              setEdited(true);
            }
            startCheck();
          }}
          className="sb-input"
        />
        {/* During the wait the button stays reachable by keyboard, beside the tick box; a press does nothing. */}
        <button type="submit" disabled={state === "sending"} aria-disabled={state === "checking" || undefined} className="sb-quiet">
          Join the waitlist
        </button>
      </div>
      {/* Always in the page, never hidden, so a screen reader announces the words when they arrive. */}
      <p className="home-check" role="status">
        {status}
      </p>
      <div ref={box} className="home-turnstile" />
      <div className="sr-only" aria-hidden>
        <label htmlFor="waitlist-leave-empty">Leave this box empty</label>
        <input id="waitlist-leave-empty" type="text" name="leave-empty" tabIndex={-1} autoComplete="off" value={website} onChange={(event) => setWebsite(event.target.value)} />
      </div>
      {error && (
        <p className="sb-error" role="alert">
          {error}
        </p>
      )}
      <p className="home-fine">
        ShipBrace will email you once, when it opens, and delete your address within 12 months. When you start
        filling in the field, Cloudflare checks that a person is using the form. The <a href="/privacy">privacy notice</a> says the rest.
      </p>
    </form>
  );
}

/** How long Join waits for the spam check before saying so. Most checks take a second or two. */
const CHECK_WAIT_MS = 20_000;
const CHECK_BLOCKED =
  "The spam check couldn't load. If a content blocker is on, allow challenges.cloudflare.com for this page and reload.";
const CHECK_FAILED = "The spam check didn't finish. Try again, or reload the page.";
const CHECK_SLOW = "The spam check is taking longer than usual. Try again, or reload the page.";

/** One step of a review. The number is drawn like a draught mark on a hull. */
function Step({ number, title, children }: { number: number; title: string; children: string }) {
  return (
    <li>
      <span className="mark" aria-hidden>
        {number}
      </span>
      <div>
        <h3>{title}</h3>
        <p>{children}</p>
      </div>
    </li>
  );
}

/** GitHub's mark, on the one button that sends people to GitHub to sign in. */
function GitHubMark() {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden>
      <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.1.79-.25.79-.56 0-.27-.01-1.17-.02-2.12-3.2.7-3.87-1.36-3.87-1.36-.52-1.33-1.28-1.68-1.28-1.68-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.18 1.18a11 11 0 0 1 5.79 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.79-.01 3.17 0 .31.21.67.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z" />
    </svg>
  );
}
