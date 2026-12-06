# Where work stopped

Moved from CLAUDE.md "Roadmap -> Next steps" on 2026-11-12. Read at the
start of a session; update it in the same change as the work it
describes.

**State:** last deployed commit `3559137` (2026-11-15: the cleanup, PR
#8), live version `866b3dd7`, six live checks passed; `master` is at
`2ea1379` (the sign-in steps work, PR #9), not deployed yet. Before them
the same day: `3b64bf6` / `b008b46d` (the keystone checker fixes, PR #7), `49c3b04` / `889dfd2d` (the nightly
refused-attempts alert is also emailed), `062d229` / `24b26b6a` (someone else's review answers like
a missing one), `80452ce` / `47728c6e` (the dashboard says why a review
stopped; migration 0009 applied) and `b12fc6e` / `bb2c10ac` (a review
refuses with a plain message when GitHub's hourly allowance is short).
Since 2026-11-14 `master` takes changes only through a pull request whose
"test" check passed (GitHub ruleset "Protect master", no bypass); deploy
from `master` after merging. A database restore was practised on a
throwaway copy on 2026-11-15: every table matched. 478 tests.

1. **The AI cleaner step: live since 2026-11-11, not yet seen running**
   (Murat's decisions, 2026-11-10: Haiku 5.5 for his reviews only, neutral
   mark when softened, ping sample changed). What it is and how it is
   wired: CLAUDE.md "The one rule" and "Cleaner step built for going live" in
   `.claude/rules/checker.md`. Still to see:
   - the first review of an app with a home-made cleaner is the step's
     first true end-to-end run on Cloudflare: read the Worker log line
     "cleaner check (...)" for the real token counts, and check the report
     (a labelled finding or a "worth a look" note, the footer sentence, and
     a neutral check when softened);
   - `AI_CLEANER_CHECK` set to "off" in `cloud/wrangler.jsonc` and a deploy
     turns just this step off.
   Not followed, on purpose (each leaves the rules' answer in place):
   CommonJS `require`, values passed through a second name, re-tracing
   across files. Opening the step to anyone else waits for the opening-up
   decisions (privacy policy, the provider's data agreement).
2. **Smaller checker improvements: done 2026-11-10, live since
   2026-11-11** (`protectionShown` in CLAUDE.md's conventions; the
   password-hashes item, session set-up and redirect-only pages in
   `.claude/rules/checker.md`).
   **Offered, not started:**
   - bringing the unused Docker setup in `deploy/` in line with Cloudflare
     (limits, records, who may use the AI step) before anyone uses it;
   - a map of the checker per OWASP category (detects / misses / effort);
   - scoring NodeGoat and Juice Shop against their documented holes, like
     DVNA;
   - testing whether the reports' suggested fixes really fix things
     (Murat's idea, 2026-10-25): apply each to the practice apps and the
     benchmark, re-run, check the problem is gone and nothing broke. Its
     own project of several days, to be planned first;
   - a `.claude/claude-security-guidance.md` note telling the
     security-guidance plugin that `packages/guardrails/bench/` and test
     samples are deliberately vulnerable.
3. **Keystone false alarms: merged 2026-11-15 as PR #7 (`3b64bf6`), live
   as version `b008b46d`.** A live review
   of keystonejs/keystone gave 56 "need fixing": 44 false alarms, 8 true
   in sample code, 4 real. Four checker fixes (version ranges a lockfile
   records; an age limit where passes are checked; every-website CORS
   inside a choice; passport's sign-in start), each in
   `.claude/rules/checker.md`. Rules alone on keystone: 56 -> 12 need
   fixing, 9 -> 11 need checking. Benchmark and DVNA unchanged; NodeGoat's
   version item now passes (it saves a lockfile); Juice Shop's two version
   cards are one. Set aside: grouping identical findings and labelling
   sample folders (Murat's decision).
4. **Sign-in steps before pages (setup item 10): merged 2026-11-15 as PR
   #9 (`2ea1379`), not deployed yet.** Steps in `app.use(...)`
   are read for what they do, in order and across files (Fable planned,
   Opus built, Fable reviewed against the plan and closed seven more
   false passes). Practice apps, rules alone: Juice Shop 52 -> 106 need
   fixing (54 pages lost a cover they never had; about 9 of them check
   sign-in inside their own code), NodeGoat 6 -> 7, DVNA and keystone
   unchanged. Next, offered: reading sign-in checks inside named handlers
   in other files, which removes those false alarms; and fewer "needs your
   check" cards, by reading a step's exempt addresses (`/login`,
   `OPTIONS`) and following path aliases and re-exporting index files. Details in
   `.claude/rules/checker.md`.
5. **The reviewer is frozen for research (Murat's decision,
   2026-11-15).** After item 10 and one last small fix (the open-pages
   item no longer passes when no pages were read; `routes:pages-read` in
   `.claude/rules/checker.md`), the checker is not changed while the
   experiments run: a tag names the frozen commit, and a bug found on the
   way is logged rather than fixed, or fixed and every experiment run
   again. The checker items under 2 and 4 above stay offered for later.
6. **Opening up** (needs Murat's product decisions): see CLAUDE.md, "Before anyone
   else uses it".

7. **The website's new look (2026-11-22, Murat's choices; built, not merged
   or deployed).** Only `app/` changed: the reviewer, the server and the
   Cloudflare code are as tagged `paper-v1`. A home page for people who are
   not signed in (`Landing.tsx`: what ShipBrace does, who it is for, "coming
   soon", sign-in for invited people, one real finding from the sample
   report, the limits of a review); the load line as the logo and tab icon
   (`brand.tsx`, `public/favicon.svg`); two typefaces served from the site
   itself (`src/fonts`, SIL Open Font License); the signed-in pages and the
   report restyled (`styles.css`, classes starting `sb-`). Behaviour that
   changed with it: deleting asks in the page instead of in a browser pop-up
   (`Confirm` in `ui.tsx`), clearing a history is animated, the report's
   ring chart is a labelled bar (chart.js is no longer imported; the two
   packages are still listed in `app/package.json`), and the reviewer's
   "exact fix" text is no longer shown on screen or in the Excel file (the
   reviewer still writes it). Search engines may now list the home page and
   nothing else (`public/_headers` takes `X-Robots-Tag` off the path `/`
   only; `robots.txt` allows crawling so that header can be seen). Still to
   check on the live site after a deploy: `curl -I` on `/` (no
   `X-Robots-Tag`) and on `/reviews/x` (still `noindex`).
   **The waitlist and the privacy notice, same day (Murat's choices):** an
   email field on the home page (`POST /api/waitlist`, `cloud/src/waitlist.ts`,
   migration 0010: the address and the day only, same answer whether new or
   listed, own origin and JSON only, 4 KB, 3 tries a minute and 10 a day per
   network, 200 new addresses a day in all, a hidden box that catches simple
   bots, Cloudflare Turnstile when `TURNSTILE_SECRET` is set (site key in
   `app/src/lib/turnstile.ts`; the home page's security policy also allows
   `challenges.cloudflare.com`), the day only, deleted after a year); after
   joining, the page goes back to the top and hides the form in that browser;
   and a public `/privacy` page. The site's own text was revised with the
   humanizer and ux-copy skills the same day (Murat approved the list in
   `website-copy-review-2026-11-22.md`, parent folder). Before the first deploy:
   apply migration 0010, set the `TURNSTILE_SECRET` secret, and set up the
   `privacy@shipbrace.com` forward in Email Routing. `NOTICE_VERSION` is now `2026-11-22.1` (the notice links
   the privacy page), so everyone is asked to accept it once more.
   **Added 2026-11-28 (Murat's choices):** History, Clear history, the
   GitHub link and the two account actions are outlined buttons (red text
   on the ones that start a deletion; the red fill stays on the button that
   really deletes); "Clear the reviews I started" shows the rows that lost
   their latest result the same way "Clear history" does; a "Dark mode"
   switch on the repositories page (`src/lib/theme.ts`, `public/theme.js`:
   the site follows the device until the switch is used, and the choice is
   kept in that browser only); a second text pass over the privacy notice
   and four waitlist messages (`website-copy-review-2026-11-28.md`, parent
   folder); and three touch-screen fixes found by going through every page
   at phone width. **For screen readers and keyboards, same day:** each
   page names itself in the browser tab and, after a page change, takes
   focus where reading should start (`src/lib/page.ts`: the heading, or the
   main area when a warning sits above the heading), every page once loaded
   marks its main area and starts with a "Skip to content" link (`Main`, `SkipLink` in
   `ui.tsx`), a code excerpt that scrolls sideways can be reached and
   scrolled by keyboard (`CodeBox`), and the two-option controls are plain
   toggle buttons. Checked by keyboard and script, not yet with a screen
   reader. The research behind it is in `website-legal-research-2026-11-28.md`
   (parent folder).
   **Terms of service, same day (Murat's choices):** a public `/terms` page
   (`Terms.tsx`), published as a dated draft before a lawyer's review.
   People agree with a recorded click in the notice before a first review
   (the home page says so under "Sign in with GitHub"; "I agree, continue";
   `NOTICE_VERSION` is now `2026-11-28.1`, so both invited people accept
   once more). Age rule: 13 or older, a parent or guardian agrees for anyone
   under 18; paid plans, if any, only for buyers aged 18 or over. The
   no-warranty and liability sections are boxed and in bold because Texas
   courts enforce them only when they stand out.
   **The site moved to shipbrace.com (2026-11-29, Murat's choice):** the main
   Worker serves the bare domain and `PUBLIC_URL` is `https://shipbrace.com`;
   `cloud/redirect/` now serves app.shipbrace.com and www. and forwards every
   page to the same path on shipbrace.com, passing GitHub's push
   messages through (a permanent redirect, 301, since the evening of 2026-11-29). The GitHub App's
   callback, setup, webhook and homepage addresses are changed to the new host
   as part of the move (`domain-move-plan-2026-11-29.md`, parent folder, has
   the order). Everyone signs in once more.
   **After the full audit of 2026-11-29 (nothing above low; the report is
   kept outside this public repository):** the notices describe the AI step
   as the two requests it is (`NOTICE_VERSION` `2026-11-29.1`, so everyone
   accepts once more); the waitlist's per-day limit per network survives the
   counter going to sleep (`rate-counter.ts` keeps long windows in its own
   storage), a full day answers "full for today" to everyone alike and
   before the address is looked at, and the nightly job tells the owner;
   a signed-in request for `/` gets the strict policy; a sign-in cookie that
   opens nothing is taken back; every `/api` and `/auth` answer says
   `no-store`; `Permissions-Policy` and `Cross-Origin-Resource-Policy` on
   every page and file; the forwarding Worker sends its own HSTS header;
   `/.well-known/security.txt`; a return address with a dot in it survives
   sign-in; `chart.js` and `react-chartjs-2` are gone. **For search engines:**
   PNG icons and an Apple touch icon beside the SVG, `/sitemap.xml` (named in
   `robots.txt`), the site's name as structured data, and a preview picture
   for shared links (`/preview.png`); icons and the picture carry no
   "noindex". **The waitlist form waits for its spam check (2026-12-05):**
   pressing Join before Cloudflare's check has finished used to answer
   "still running, try again", and a visitor Cloudflare asked to tick its
   box was told nothing. Now the form says it is checking and sends the
   address once the check passes, says in its own words when Cloudflare
   wants the box ticked, and gives up with a reason after 20 seconds or a
   failed check (`Waitlist` in `app/src/components/Landing.tsx`). The
   server used to call every answer from Cloudflare that was not a 200
   "couldn't be reached"; Cloudflare answers a secret it does not accept
   with a 400, so a wrong `TURNSTILE_SECRET` looked like an outage. Now
   that case closes the waitlist ("isn't taking addresses right now") and
   the log names Cloudflare's reason (`passedSpamCheck` in
   `cloud/src/waitlist.ts`; `npx wrangler tail` shows it). Before opening to everyone: a block list, so "ShipBrace can
   close an account" in the terms still holds without the invite list.
   **Offered, not started:** a real percentage while a review runs (needs
   the review to report its progress from `cloud/` and `server/`). **Planned,
   not built:** a "Send feedback" button on the repositories page (signed-in
   people only, one message a day, kept in D1 for 12 months).

Done: review history (2026-10-09), the sealed reviewer (2026-10-09), hosting
on Cloudflare (2026-10-10), sign-in with GitHub, paste-a-link, notices and
per-installation switches (2026-10-10), the name ShipBrace, a public
repository with CI and a README screenshot, a dead-code cleanup, and the
Claude Code setup (2026-10-18; `docs/claude-code-tools.md`).

**The smarter checker (agreed 2026-10-18, widened and built 2026-10-20),**
CLAUDE.md roadmap item 6. Steps 1-5 are done, tried on the practice apps (see
`.claude/rules/checker.md`) and deployed (2026-10-21).
Every new check gets benchmark cases (a real problem and a safe look-alike),
adds no false alarm beyond the known list in `test/bench.test.ts`, is tried on the practice apps, and fills a checklist
item only once it can actually run ("no false pass"). In order:

1. **Groundwork (done 2026-10-20).** `conventions-reviewer` added; legacy
   regex inventory and matcher removed.
2. **The agreed gaps.** Done 2026-10-20: stored attacks; matching each
   sanitizer to the kinds of operation it protects; not flagging routes that
   only return constants; sign-in checks written inside a handler;
   transactions written `` tx`...` ``; SQL-looking text in documentation
   templates; XXE.
3. **New proven checks** (done 2026-10-20) (input traced to the problem, so they are risks):
   mass assignment (a request body saved whole, e.g. `User.create(req.body)`,
   so a visitor can set `role` or `owner_id`); unsafe decoding of input
   (extend the existing `unserialize` detection to unsafe YAML loading and
   similar, and give `integrity/untrusted-deserialization` its detector);
   webhooks acted on without checking their signature.
4. **New project checks** (done 2026-10-20; read from files, no tracing): secret keys in code
   that runs in the browser (`NEXT_PUBLIC_`/`VITE_` names holding secrets, a
   Supabase service-role key in client code); Supabase tables without row
   level security and public storage buckets, from SQL migrations; session
   cookies missing `HttpOnly`/`Secure`/`SameSite`; debug mode left on in
   production settings; a Dockerfile that runs as root; uploads with no size
   limit; packages nothing imports, names one typo away from a popular
   package (fixed list in the code, no network), and packages with install
   scripts (from the lockfile).
5. **Leads only ("worth a look", never risks; done 2026-10-20):** AI features where visitor
   input reaches a model prompt and the model's answer reaches a database,
   command or tool (prompt injection); routes that send whole tables back
   without a limit.

Not in this plan (each needs a product decision first): checking a user's
live site (exposed files, headers, speed, search-engine basics; the
reviewer's internet is off on purpose), secrets in git history (reviews get
a snapshot without history), and branch protection (needs a wider GitHub
App permission).
