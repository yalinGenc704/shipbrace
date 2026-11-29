import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { AlertTriangle, CircleCheck, CircleHelp, ExternalLink } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  acceptNotice,
  clearMyHistory,
  clearRepoHistory,
  loadInstallations,
  loadMe,
  loadRepos,
  pasteLink,
  rememberLink,
  saveSettings,
  setPushReviews,
  setUpInstallation,
  signInUrl,
  deleteAccount,
  signOut,
  takeRememberedLink,
  type ConnectedRepo,
  type PasteResult,
} from "../lib/account.ts";
import { formatWhen } from "../lib/history.ts";
import { usePage } from "../lib/page.ts";
import { currentTheme, setTheme } from "../lib/theme.ts";
import { Brand } from "./brand.tsx";
import { Landing } from "./Landing.tsx";
import { Confirm, Loading, Main, SkipLink } from "./ui.tsx";

/**
 * The hosted front page: sign in with GitHub, accept the notices once, then
 * paste a repository link. Each step only appears when the one before it is
 * done, so nobody can reach "review" without having read what it involves.
 */
export function Home() {
  const me = useQuery({ queryKey: ["me"], queryFn: loadMe });

  if (me.isPending) return <Loading>Loading…</Loading>;
  if (me.error || !me.data) {
    return (
      <Shell title="ShipBrace could not be reached">
        <p className="sb-error" role="alert">
          ShipBrace could not be reached. Please try again in a moment.
        </p>
      </Shell>
    );
  }
  if (!me.data.signedIn) return <Landing inviteOnly={new URLSearchParams(window.location.search).has("invite-only")} />;
  if (!me.data.noticeAccepted) return <Notice version={me.data.noticeVersion} login={me.data.login} />;
  return <Paste login={me.data.login} />;
}

function Shell({ children, login, title }: { children: ReactNode; login?: string; title: string }) {
  usePage(title);
  return (
    <div className="sb-shell">
      <SkipLink />
      <header className="sb-top">
        <Brand href="/" />
        {login && (
          <button type="button" onClick={() => void signOut()} className="sb-textbtn">
            Sign out {login}
          </button>
        )}
      </header>
      <Main>{children}</Main>
    </div>
  );
}

/** A small turning ring inside a button while it works. */
function Busy() {
  return <span className="sb-spin sb-spin-small" aria-hidden />;
}

/** How long one step of an animation lasts: nothing for people who turned animations off. */
function pause(ms: number): Promise<void> {
  const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  return new Promise((resolve) => setTimeout(resolve, calm ? 0 : ms));
}

/**
 * What happens to someone's code, said before anything happens to it, and the
 * recorded agreement to the terms of service (Terms.tsx). Keep in step with
 * docs/legal/third-party-services.md, and change NOTICE_VERSION in
 * cloud/src/accounts.ts whenever this or the terms change in a way people must
 * agree to again, so everyone is asked again.
 */
function Notice({ version, login }: { version: string; login: string }) {
  const client = useQueryClient();
  // The two outside steps are described in words that are true whatever anyone's switches say, so
  // the text never depends on a request to GitHub that might fail or answer only in part.
  const lookupText =
    "The names and versions of the public packages your app uses are sent to OSV.dev, a free database of known flaws run by Google. Your code, your file names and private package names are never sent. Each GitHub account or organisation that installed ShipBrace has its own switch for this under Settings. It is on unless whoever manages that account switches it off.";
  const aiText =
    "Offered only to some people while ShipBrace is in testing. Each GitHub account or organisation that installed ShipBrace has its own switch for it under Settings, and it is off until whoever manages that account switches it on. When it is on, ShipBrace sends Anthropic, the AI provider, two requests per review, with recognised secrets removed. The first holds your app's code files (up to about 60,000 characters), their names, a list of its pages and the risky lines the rules found, and the AI suggests places to check. The second holds cleaning functions your app wrote itself and the line each is used on (up to about 130,000 characters), and the AI says whether they work. The report marks anything it says because of that as the AI's reading. The AI can be wrong.";
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function accept() {
    setBusy(true);
    const result = await acceptNotice(version);
    setBusy(false);
    if (result.ok) void client.invalidateQueries({ queryKey: ["me"] });
    else setError(result.error ?? "Your answer wasn't saved. Reload the page and try again.");
  }

  const point = (title: string, text: ReactNode) => (
    <li>
      <h2>{title}</h2>
      <p className="sb-soft">{text}</p>
    </li>
  );

  return (
    <Shell title="Before your first review" login={login}>
      <h1 className="sb-h1">Before your first review</h1>
      <p className="sb-lede">
        What ShipBrace does with your code, in full. Nothing below happens to a review you start until you continue.
        Reviews of pushes to repositories that are already set up carry on until they are switched off or ShipBrace is
        uninstalled on GitHub.
      </p>
      <ul className="sb-points">
        {point("What ShipBrace reads", "The code in the repositories you connect, fetched from GitHub. ShipBrace reads it without running it, in a sealed container with no internet access.")}
        {point("What leaves ShipBrace", lookupText)}
        {point("The AI step", aiText)}
        {point(
          "What's kept, and for how long",
          "Each review is kept for 90 days, with short excerpts of the code it is about and secrets removed. A repository's reviews are deleted sooner if you remove ShipBrace from it or uninstall ShipBrace on GitHub.",
        )}
        {point("Who can see it", "Only the person who started a review and the repository's admins, while GitHub still lets them see the repository. ShipBrace checks this with GitHub when a review is opened, using an answer at most five minutes old.")}
        {point("What a review is not", "A review reports what it was able to check. It is not a guarantee that your app is secure.")}
      </ul>
      <p className="sb-small sb-soft mt-7">
        The <a href="/privacy">privacy notice</a> covers the same points and says who else handles this information.
      </p>
      <p className="mt-4 max-w-[38rem]">
        By continuing you agree to the <a href="/terms" className="underline">terms of service</a>. If you are under
        18, a parent or guardian must agree to them too.
      </p>
      <button type="button" onClick={() => void accept()} disabled={busy} className="sb-btn mt-4">
        {busy && <Busy />}I agree, continue
      </button>
      {error && (
        <p className="sb-error mt-3" role="alert">
          {error}
        </p>
      )}
      {/* Someone who doesn't agree must not have to agree in order to leave. */}
      <div className="sb-foot">
        <p className="sb-small sb-soft">
          Don't agree? You can sign out, or delete your account without agreeing. To stop reviews of your
          repositories too, uninstall ShipBrace on GitHub.
        </p>
        <DeleteAccount login={login} />
      </div>
    </Shell>
  );
}

function Paste({ login }: { login: string }) {
  const navigate = useNavigate();
  const [link, setLink] = useState(() => takeRememberedLink());
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PasteResult | null>(null);
  const [waitingFor, setWaitingFor] = useState<{ githubId: number; since: number } | null>(null);
  /** A queued review that ended without a report, or took too long to wait for. */
  const [stopped, setStopped] = useState<{ title: string; message: string } | null>(null);
  const repos = useQuery({ queryKey: ["repos"], queryFn: loadRepos, refetchInterval: waitingFor ? 4_000 : false });
  const autoSubmitted = useRef(false);
  const client = useQueryClient();
  /** Rows whose shown result went when "Clear the reviews I started" ran, and where their animation is. */
  const [swept, setSwept] = useState<{ ids: Set<number>; stage: Exclude<Clearing, "no"> } | null>(null);

  /**
   * After "Clear the reviews I started": shows it in the list, the same way
   * clearing one repository's history does. The new list is loaded first and
   * held back, so the rows that lost their latest result can be struck through
   * and folded before the page shows what is true now.
   *
   * `before` is the list as it was just before the clearing, loaded then: the
   * list on the page can be hours old, and a result that went in the meantime
   * for another reason (the 90-day clean-up, another admin) must not be shown
   * as cleared by this click.
   */
  async function sweep(cleared: number, before: Repos | null) {
    const fresh = await loadRepos().catch(() => null);
    if (!fresh || !before) {
      void client.invalidateQueries({ queryKey: ["repos"] });
      return;
    }
    // While a started review is awaited the list is polled and a new result opens its report. Putting
    // an older list on the page then could open a report this clearing just removed: show what is true
    // now and skip the animation.
    if (waitingFor) {
      client.setQueryData(["repos"], fresh);
      return;
    }
    // The rows now show what was true just before the clearing, so what is struck through is what went.
    client.setQueryData(["repos"], before);
    // A cleared report can only leave a row with no latest result or an older one. A newer one
    // means a new review arrived meanwhile, which is not something this clearing did.
    const now = new Map(fresh.repositories.map((r) => [r.githubId, r.latest]));
    const went = (r: ConnectedRepo) => {
      if (!r.latest) return false;
      // A repository missing from the new list says nothing about its reports (GitHub may have
      // refused one request): only a repository that is still listed can be shown as cleared.
      if (!now.has(r.githubId)) return false;
      const latest = now.get(r.githubId);
      return !latest || Date.parse(latest.createdAt) < Date.parse(r.latest.createdAt);
    };
    const ids = new Set(before.repositories.filter(went).map((r) => r.githubId));
    if (cleared === 0 || ids.size === 0) {
      client.setQueryData(["repos"], fresh);
      return;
    }
    // The button is under the list: bring the first changed row into view, so the change is seen.
    const firstChanged = before.repositories.find((r) => ids.has(r.githubId));
    const calm = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    document.getElementById(`repo-${firstChanged?.githubId}`)?.scrollIntoView({ block: "nearest", behavior: calm ? "auto" : "smooth" });
    setSwept({ ids, stage: "struck" });
    await pause(350);
    setSwept({ ids, stage: "folded" });
    await pause(220);
    client.setQueryData(["repos"], fresh);
    setSwept({ ids, stage: "said" });
    await pause(2600);
    setSwept(null);
  }

  // Once the queued review is saved, open it.
  const list = repos.data?.repositories ?? [];
  const [mode, setMode] = useState<"pick" | "paste">("pick");
  const picking = mode === "pick" && list.some((r) => r.canReview);

  useEffect(() => {
    if (!waitingFor) return;
    const repo = list.find((r) => r.githubId === waitingFor.githubId);
    // Times are the server's, compared with this browser's clock: allow a little drift.
    const since = waitingFor.since - 5_000;
    if (repo?.latest && Date.parse(repo.latest.createdAt) >= since) {
      setWaitingFor(null);
      void navigate({ to: "/reviews/$id", params: { id: repo.latest.id } });
      return;
    }
    // Refused or failed: no report will come, so say why (the check says the same).
    if (repo?.problem && Date.parse(repo.problem.createdAt) >= since) {
      setWaitingFor(null);
      setStopped({ title: repo.problem.title, message: repo.problem.message });
      return;
    }
    if (Date.now() - waitingFor.since > WAIT_LIMIT_MS) {
      setWaitingFor(null);
      setStopped({
        title: "This is taking longer than usual",
        message: "The review may still finish. Its result appears on the commit in GitHub, and here once you reload this page.",
      });
    }
  }, [repos.data, waitingFor, navigate]);

  async function submit(event?: FormEvent, chosen?: string) {
    event?.preventDefault();
    const target = chosen ?? link;
    if (!target.trim() || busy) return;
    setBusy(true);
    setResult(null);
    setStopped(null);
    const outcome = await pasteLink(target);
    setBusy(false);
    setResult(outcome);
    if (outcome.status === "queued") setWaitingFor({ githubId: outcome.repository.githubId, since: Date.now() });
    if (outcome.status === "needs-install") rememberLink(target);
  }

  // Coming back from GitHub with a link pasted before: try it again once.
  useEffect(() => {
    if (link && !autoSubmitted.current) {
      autoSubmitted.current = true;
      void submit();
    }
  }, []);

  return (
    <Shell login={login} title="Your repositories">
      <h1 className="sb-h1">Review a repository</h1>
      {!repos.isPending && list.length === 0 && repos.data?.installUrl && (
        <div className="sb-box mt-5 p-4">
          <p className="font-bold">First, choose which repositories ShipBrace can review.</p>
          <p className="sb-soft mt-1">
            GitHub asks you to pick all of your repositories or only some. You can change this at any time.
          </p>
          <a href={repos.data.installUrl} className="sb-btn mt-4">
            Choose repositories on GitHub <ExternalLink className="size-4" aria-hidden />
          </a>
        </div>
      )}
      {list.length > 0 && (
        <div className="sb-seg mt-5" role="group" aria-label="How to choose a repository">
          {(["pick", "paste"] as const).map((m) => (
            <button key={m} type="button" aria-pressed={(m === "pick") === picking} onClick={() => setMode(m)}>
              {m === "pick" ? "Your repositories" : "Paste a link"}
            </button>
          ))}
        </div>
      )}
      {picking ? (
        <ul className="sb-box sb-list sb-pick mt-3">
          {list.filter((r) => r.canReview).map((repo) => (
            <li key={repo.githubId}>
              <span>
                {repo.owner}/{repo.name}
              </span>
              <button type="button" disabled={busy} onClick={() => void submit(undefined, `${repo.owner}/${repo.name}`)} className="sb-btn">
                Review now
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <form onSubmit={(e) => void submit(e)} className="sb-paste mt-4">
          <label htmlFor="link" className="sb-soft col-span-full">
            GitHub repository link
          </label>
          <input
            id="link"
            type="url"
            inputMode="url"
            value={link}
            onChange={(e) => setLink(e.target.value)}
            placeholder="https://github.com/you/your-app"
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            className="sb-input"
          />
          <button type="submit" disabled={busy || !link.trim()} className="sb-btn">
            {busy && <Busy />}Review
          </button>
        </form>
      )}
      <Outcome result={result} waiting={Boolean(waitingFor)} stopped={stopped} />

      <Settings />

      <section>
        <h2 className="sb-h2">Appearance</h2>
        <div className="sb-box sb-settings">
          <Appearance />
        </div>
      </section>

      <h2 className="sb-h2">Connected repositories</h2>
      {repos.isPending ? (
        <p className="sb-soft mt-3">Loading…</p>
      ) : list.length === 0 ? (
        <p className="sb-soft mt-3">No repositories connected yet. Choose some on GitHub, or paste a link above.</p>
      ) : (
        <ul className="sb-box sb-list mt-4">
          {list.map((repo) => (
            <RepoRow key={repo.githubId} repo={repo} swept={swept?.ids.has(repo.githubId) ? swept.stage : "no"} />
          ))}
        </ul>
      )}
      {repos.data?.installUrl && list.length > 0 && (
        <a href={repos.data.installUrl} className="sb-quiet mt-3">
          Add or change repositories on GitHub <ExternalLink className="size-4" aria-hidden />
        </a>
      )}
      <div className="sb-foot">
        <ClearMine onCleared={sweep} />
        <DeleteAccount login={login} />
      </div>
    </Shell>
  );
}

/**
 * Deleting the account. Nothing happens on the first click: it opens a short
 * explanation of what goes and what stays, and the button that really
 * deletes works only once the person has typed their own GitHub name.
 */
function DeleteAccount({ login }: { login: string }) {
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function remove(event: FormEvent) {
    event.preventDefault();
    if (busy || typed.trim() !== login) return;
    setBusy(true);
    setError("");
    const result = await deleteAccount(typed.trim());
    if (result.ok) {
      window.location.href = "/";
      return;
    }
    setBusy(false);
    setError(result.error ?? "That didn't work. Please try again.");
  }

  if (!open) {
    return (
      <button type="button" onClick={() => setOpen(true)} className="sb-quiet sb-quiet-risky">
        Delete my account
      </button>
    );
  }
  return (
    <form onSubmit={(event) => void remove(event)} className="sb-box sb-form w-full">
      <h2 className="font-bold">Delete my account</h2>
      <p className="sb-soft">
        This signs you out everywhere and deletes your sign-ins and the reports you started in repositories you administer. Reports you started in other people's repositories stay in the history their admins see, without your name. ShipBrace's access to your GitHub account ends too.
      </p>
      <p className="sb-soft">
        ShipBrace stays installed on your repositories. To stop reviews and delete their reports, uninstall it on GitHub. While it stays installed, reviews of your later pushes are still recorded as yours. A record of account
        actions (such as this one) is kept for up to a year for security.
      </p>
      <label htmlFor="delete-confirm">
        Type your GitHub name, <code>{login}</code>, to confirm
      </label>
      <input
        id="delete-confirm"
        type="text"
        value={typed}
        onChange={(event) => setTyped(event.target.value)}
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
        disabled={busy}
        className="sb-input"
      />
      <div className="sb-form-actions">
        <button type="submit" disabled={busy || typed.trim() !== login} className="sb-btn sb-btn-danger">
          {busy && <Busy />}Delete my account
        </button>
        <button type="button" onClick={() => { setOpen(false); setTyped(""); setError(""); }} disabled={busy} className="sb-quiet">
          Keep my account
        </button>
      </div>
      {error && (
        <p className="sb-error" role="alert">
          {error}
        </p>
      )}
    </form>
  );
}

/** Deletes the saved reviews this person started, after asking. `onCleared` shows the change in the list above, given how many reports went and the list just before. */
function ClearMine({ onCleared }: { onCleared: (cleared: number, before: Repos | null) => Promise<void> }) {
  const client = useQueryClient();
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);

  async function clear() {
    setBusy(true);
    // The list as it is right now, to compare with afterwards (see `sweep`). Without it nothing is animated.
    const before = await loadRepos().catch(() => null);
    // A request that never arrives answers like a refusal, so the question never stays stuck.
    const result = await clearMyHistory().catch(() => ({ ok: false as const, deleted: 0, hidden: 0, error: undefined }));
    setBusy(false);
    setAsking(false);
    setNote(
      result.ok
        ? { ok: true, text: `Deleted ${reports(result.deleted ?? 0)} and removed ${result.hidden ?? 0} from your view.` }
        : { ok: false, text: result.error ?? "That didn't work. Please try again." },
    );
    if (result.ok) void onCleared((result.deleted ?? 0) + (result.hidden ?? 0), before);
    else void client.invalidateQueries({ queryKey: ["repos"] });
  }

  return (
    <>
      <button type="button" onClick={() => { setAsking(true); setNote(null); }} disabled={busy} className="sb-quiet sb-quiet-risky">
        Clear the reviews I started
      </button>
      {asking && (
        <Confirm yes="Clear my reports" no="Keep them" busy={busy} onYes={() => void clear()} onNo={() => setAsking(false)}>
          Clear the reports you started? In repositories you administer, they are deleted for good, together with reports linked to no one, such as older ones and ones other people cleared from their view. In other people's repositories, they disappear from your view but stay in the history their admins see.
        </Confirm>
      )}
      {note &&
        (note.ok ? (
          <p className="sb-said" role="status">
            <CircleCheck className="size-4" aria-hidden />
            {note.text}
          </p>
        ) : (
          <p className="sb-error" role="alert">
            {note.text}
          </p>
        ))}
    </>
  );
}

/** "1 report", "4 reports". */
const reports = (n: number) => `${n} ${n === 1 ? "report" : "reports"}`;

/** How long the page waits for a queued review's report before saying so. */
const WAIT_LIMIT_MS = 10 * 60_000;

function Outcome({ result, waiting, stopped }: { result: PasteResult | null; waiting: boolean; stopped: { title: string; message: string } | null }) {
  if (!result) return null;
  if (result.status === "queued" && stopped) {
    return (
      <div className="sb-note" role="status">
        <p className="font-bold">
          {result.repository.owner}/{result.repository.name}: {stopped.title}
        </p>
        <p className="sb-soft mt-1">{stopped.message}</p>
      </div>
    );
  }
  if (result.status === "queued") {
    // The ring turns but shows no number: this page learns only that a review started and that it ended.
    return (
      <div className="sb-box sb-working" role="status">
        {waiting && <span className="sb-spin" aria-hidden />}
        <div>
          <p className="font-bold">
            Reviewing {result.repository.owner}/{result.repository.name}
          </p>
          <p className="sb-small sb-soft">This usually takes under a minute. The report opens by itself.</p>
        </div>
      </div>
    );
  }
  if (result.status === "needs-install") {
    return (
      <div className="sb-note">
        <p>{result.message}</p>
        <a href={result.installUrl} className="mt-2 inline-flex items-center gap-1.5 font-bold underline">
          Allow ShipBrace on GitHub <ExternalLink className="size-4" aria-hidden />
        </a>
      </div>
    );
  }
  return (
    <p className="sb-error mt-3" role="alert">
      {result.error}
    </p>
  );
}

/** What `/api/repos` answers: the list the page shows. */
type Repos = Awaited<ReturnType<typeof loadRepos>>;

/** Where a clearing animation is: a line through the old result, the fold, then a short confirmation. */
type Clearing = "no" | "struck" | "folded" | "said";

function RepoRow({ repo, swept }: { repo: ConnectedRepo; swept: Clearing }) {
  const client = useQueryClient();
  const [error, setError] = useState("");
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  /** This row's own "Clear history". `swept` is the same animation, started by "Clear the reviews I started". */
  const [own, setOwn] = useState<Clearing>("no");
  const clearing = own !== "no" ? own : swept;
  const Icon = !repo.latest ? CircleHelp : repo.latest.conclusion === "failure" ? AlertTriangle : repo.latest.conclusion === "neutral" ? CircleHelp : CircleCheck;
  const tone = !repo.latest ? "text-ink-soft" : repo.latest.conclusion === "failure" ? "text-danger" : repo.latest.conclusion === "neutral" ? "text-warn-ink" : "text-ok";
  const latest =
    repo.problem && (!repo.latest || Date.parse(repo.problem.createdAt) > Date.parse(repo.latest.createdAt))
      ? `The last review stopped. ${repo.problem.title} · ${formatWhen(repo.problem.createdAt)}`
      : repo.latest ? `${repo.latest.title} · ${formatWhen(repo.latest.createdAt)}` : "Not reviewed yet";

  async function flipPushes(on: boolean) {
    setError("");
    const result = await setPushReviews(repo.githubId, on);
    if (!result.ok) setError(result.error ?? "That change wasn't saved. Try again in a moment.");
    void client.invalidateQueries({ queryKey: ["repos"] });
  }
  async function clear() {
    setBusy(true);
    setError("");
    // A request that never arrives answers like a refusal: the page says so and reloads what is true.
    const result = await clearRepoHistory(repo.githubId).catch(() => ({ ok: false as const, error: undefined }));
    setBusy(false);
    setAsking(false);
    if (!result.ok) {
      setError(result.error ?? "That didn't work. Please try again.");
      void client.invalidateQueries({ queryKey: ["repos"] });
      return;
    }
    // The reports are gone. Show it: strike the old result through, fold it away, then say so.
    setOwn("struck");
    await pause(200);
    setOwn("folded");
    await pause(220);
    await client.invalidateQueries({ queryKey: ["repos"] });
    setOwn("said");
    await pause(2600);
    setOwn("no");
  }

  return (
    <li className="sb-repo" id={`repo-${repo.githubId}`}>
      <div className="sb-repo-main">
        <Icon className={`sb-repo-mark ${clearing === "no" ? tone : "text-ink-soft"}`} aria-hidden />
        <span className="min-w-0">
          <span className="sb-repo-name block">
            {repo.owner}/{repo.name}
          </span>
          {clearing === "said" ? (
            <span className="sb-said" role="status">
              <CircleCheck className="size-4" aria-hidden />
              {own === "said" ? "History cleared" : repo.canManage ? "Reports cleared" : "Removed from your view"}
            </span>
          ) : (
            <span className={`sb-fold ${clearing === "folded" ? "sb-fold-away" : ""}`}>
              <span className="sb-small sb-soft">
                <span className={`sb-strike ${clearing === "no" ? "" : "sb-struck"}`}>{latest}</span>
              </span>
            </span>
          )}
        </span>
        {repo.historyId && (
          <span className="sb-repo-actions">
            <Link to="/history/$id" params={{ id: repo.historyId }} className="sb-quiet">
              History
            </Link>
            {repo.canManage && (
              <button type="button" onClick={() => setAsking(true)} disabled={clearing !== "no"} className="sb-quiet sb-quiet-risky">
                Clear history
              </button>
            )}
          </span>
        )}
      </div>
      {asking && (
        <div className="sb-repo-indent">
          <Confirm yes="Delete reports" no="Keep reports" busy={busy} onYes={() => void clear()} onNo={() => setAsking(false)}>
            Delete all saved reports for {repo.owner}/{repo.name}? This can't be undone. A review running right now may
            still be saved afterwards.
          </Confirm>
        </div>
      )}
      {repo.canManage && (
        <div className="sb-repo-indent">
          <Switch
            label="Review every push"
            detail="When on, ShipBrace reviews each push to this repository and shows the result on GitHub. When off, it ignores pushes, and they don't use your monthly reviews."
            on={repo.reviewPushes !== false}
            onChange={(on) => void flipPushes(on)}
          />
        </div>
      )}
      {error && (
        <p className="sb-error sb-small sb-repo-indent" role="alert">
          {error}
        </p>
      )}
    </li>
  );
}

/**
 * What leaves the platform, per GitHub account or organisation ShipBrace is
 * installed on. A switch only changes reviews started after it is flipped.
 */
function Settings() {
  const client = useQueryClient();
  const data = useQuery({ queryKey: ["installations"], queryFn: loadInstallations });
  const [error, setError] = useState("");
  if (!data.data || data.data.installations.length === 0) return null;
  const installations = data.data.installations;

  async function flip(id: number, change: { packageLookup?: boolean; aiReview?: boolean }) {
    setError("");
    const result = await saveSettings(id, change);
    if (!result.ok) setError(result.error ?? "That change wasn't saved. Try again in a moment.");
    void client.invalidateQueries({ queryKey: ["installations"] });
  }

  return (
    <section>
      <h2 className="sb-h2">Settings</h2>
      <ul className="mt-4 grid gap-3">
        {installations.map((inst) => (
          <li key={inst.id} className="sb-box sb-settings mt-0!">
            <div>
              <p className="font-bold">{inst.account}</p>
              {inst.reviews && (
                <>
                  <p className="sb-soft">
                    {inst.reviews.used} of {inst.reviews.limit} reviews used this month.{" "}
                    {inst.reviews.used >= inst.reviews.limit ? "Reviews are paused until" : "Resets on"}{" "}
                    {new Date(inst.reviews.resetsOn).toLocaleDateString(undefined, { day: "numeric", month: "long", timeZone: "UTC" })}.
                  </p>
                  <div className="sb-meter" aria-hidden>
                    <i style={{ width: `${Math.min(100, (inst.reviews.used / Math.max(1, inst.reviews.limit)) * 100)}%` }} />
                  </div>
                </>
              )}
            </div>
            <Switch
              label="Check packages for known flaws"
              detail="Sends the names and versions of your public packages to OSV.dev, never your code."
              on={inst.packageLookup}
              onChange={(on) => void flip(inst.id, { packageLookup: on })}
            />
            <Switch
              label="AI-assisted review"
              detail={data.data?.aiAvailable ? "Sends Anthropic two requests per review, with recognised secrets removed: your app's code files (up to about 60,000 characters), their names, a list of its pages and the risky lines the rules found, then your app's own cleaning functions and the line each is used on (up to about 130,000 characters). The AI suggests places to check and says whether those functions work. The report marks anything it says because of that as the AI's reading, and the AI can be wrong." : "Not available yet. Nothing is sent to an AI."}
              on={inst.aiReview}
              disabled={!data.data?.aiAvailable}
              onChange={(on) => void flip(inst.id, { aiReview: on })}
            />
          </li>
        ))}
      </ul>
      {error && (
        <p className="sb-error mt-2" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

/** The look of the site in this browser. It starts from the device's setting (lib/theme.ts). */
function Appearance() {
  const [dark, setDark] = useState(() => currentTheme() === "dark");
  return (
    <Switch
      label="Dark mode"
      detail="Starts from your device's setting."
      on={dark}
      onChange={(on) => {
        setTheme(on ? "dark" : "light");
        setDark(on);
      }}
    />
  );
}

function Switch({ label, detail, on, disabled, onChange }: { label: string; detail: string; on: boolean; disabled?: boolean; onChange: (on: boolean) => void }) {
  return (
    <label className="sb-switch">
      <span>
        <b>{label}</b>
        <small>{detail}</small>
      </span>
      <input type="checkbox" role="switch" checked={on} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
    </label>
  );
}

/** Where GitHub sends people after they allow ShipBrace on a repository. */
export function SetupPage() {
  const me = useQuery({ queryKey: ["me"], queryFn: loadMe });
  const [state, setState] = useState<"ready" | "working" | "done" | "failed">("ready");
  const id = Number(new URLSearchParams(window.location.search).get("installation_id"));

  useEffect(() => {
    if (me.data && !me.data.signedIn) window.location.href = signInUrl(window.location.pathname + window.location.search);
  }, [me.data]);

  if (!me.data || !me.data.signedIn) return <Loading>Finishing setup…</Loading>;
  if (!me.data.noticeAccepted) return <Notice version={me.data.noticeVersion} login={me.data.login} />;
  if (state === "working") return <Loading>Finishing setup…</Loading>;
  // Nothing is set up until the person asks: a link alone must not change anything.
  if (state === "ready") {
    return (
      <Shell title="Finish setup">
        <h1 className="sb-h1">Finish setting up ShipBrace</h1>
        <p className="sb-lede">ShipBrace will review every change pushed to the repositories you chose on GitHub.</p>
        <button
          type="button"
          className="sb-btn mt-6"
          disabled={!Number.isSafeInteger(id)}
          onClick={() => {
            setState("working");
            void setUpInstallation(id).then((r) => setState(r.ok ? "done" : "failed"));
          }}
        >
          Finish setup
        </button>
      </Shell>
    );
  }
  return (
    <Shell title={state === "done" ? "ShipBrace is set up" : "Setup didn't finish"}>
      <h1 className="sb-h1">{state === "done" ? "ShipBrace is set up" : "Setup didn't finish"}</h1>
      <p className="sb-lede">
        {state === "done"
          ? "ShipBrace will now review every change pushed to the repositories you chose. To review one right now, pick it on the next page."
          : "Only the account's owner, or an admin of its repositories, can finish setup. Ask one of them, or install ShipBrace again from your own account."}
      </p>
      <Link to="/" className="sb-btn mt-6">
        {state === "done" ? "Go to your repositories" : "Back to your repositories"}
      </Link>
    </Shell>
  );
}
