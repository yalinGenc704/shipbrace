import type { ReviewResult } from "@shipbrace/guardrails";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { Mode } from "../lib/review.ts";
import { loadReview } from "../lib/review.ts";
import { useReviewed } from "../lib/reviewed.ts";
import { Home } from "./Home.tsx";
import { checklistKey, liveRisks, ModuleCard } from "./ModuleCard.tsx";
import { Page, usePage } from "../lib/page.ts";
import { Chevron, Loading, Main, SkipLink, StatusPill } from "./ui.tsx";
import { Summary } from "./Summary.tsx";

export function ReviewPage() {
  const { data: review, isPending, error } = useQuery({
    queryKey: ["review"],
    queryFn: loadReview,
  });

  if (isPending) return <Loading>Reviewing your application…</Loading>;

  if (review === null) return <Home />;

  if (error || !review) {
    return (
      <Page title="The review could not be loaded">
        <Main>
          <p className="sb-error p-8" role="alert">
            The review could not be loaded. Nothing has been checked, so do not treat this as a pass.
          </p>
        </Main>
      </Page>
    );
  }

  return <ReviewView review={review} />;
}

/**
 * One review, wherever it came from: computed just now, or kept from a push.
 * `top` is the logo and the links back; `context` starts the page itself and
 * says which review this is. `title` names it in the browser tab.
 */
export function ReviewView({ review, top, context, title = "Security review" }: { review: ReviewResult; top?: ReactNode; context?: ReactNode; title?: string }) {
  usePage(title);
  const [mode, setMode] = useState<Mode>("essentials");
  const reviewed = useReviewed();

  const items = review.modules.flatMap((m) => m.items);
  const outstanding = items.filter((i) => i.status === "needs-your-review" && !reviewed.isReviewed(i.id)).length;
  const checklist = items.filter((i) => i.status === "checklist");
  const checklistTicked = checklist.filter((i) => reviewed.isReviewed(checklistKey(i))).length;
  // Risks the reader marked as intended no longer count as needing a fix.
  const live = review.modules.flatMap((m) => liveRisks(m, reviewed));

  // Modules with something to fix or check start open; the rest start closed.
  const [open, setOpen] = useState<Set<string>>(
    () =>
      new Set(
        review.modules
          .filter((m) => m.items.some((i) => i.risks.length > 0 || i.unproven.length > 0))
          .map((m) => m.id),
      ),
  );
  const allClosed = open.size === 0;
  const toggle = (id: string): void =>
    setOpen((previous) => {
      const next = new Set(previous);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  return (
    <div className="sb-shell sb-shell-wide">
      <SkipLink />
      {top}
      <Main>
      {context}
      <Summary
        review={review}
        mode={mode}
        onModeChange={setMode}
        outstandingReviews={outstanding}
        checklist={{ ticked: checklistTicked, total: checklist.length }}
        live={live}
        allClosed={allClosed}
        onToggleAll={() => setOpen(allClosed ? new Set(review.modules.map((m) => m.id)) : new Set())}
      />

      {/* One list with rules between the modules, so the findings inside are the only boxes. */}
      <ol className="sb-modules">
        {review.modules.map((module) => (
          <li key={module.id}>
            <ModuleCard
              module={module}
              mode={mode}
              reviewed={reviewed}
              open={open.has(module.id)}
              onToggle={() => toggle(module.id)}
            />
          </li>
        ))}
      </ol>

      <DoesNotApply review={review} />

      <Unverified items={review.unverified} />

      <p className="sb-closing">
        Looked at {review.stats.doors} page{review.stats.doors === 1 ? "" : "s"} and action
        {review.stats.doors === 1 ? "" : "s"}, and {review.stats.sinks} place{review.stats.sinks === 1 ? "" : "s"} where
        your code does something risky (database, files, commands and so on), in{" "}
        {Math.round(review.stats.durationMs)}ms. This review reports what it was able to check. It is not a
        guarantee that the application is secure.
      </p>
      <ModelNote model={review.stats.model} made={review.stats.proposalsMade} confirmed={review.stats.proposalsConfirmed} />
      <CleanerNote cleaners={review.stats.cleaners} />
      </Main>
    </div>
  );
}

/**
 * What the AI's reading of the app's own cleaning functions did, in a
 * sentence or two. It can add a finding and can move one to "worth a look",
 * so the reader is told how many of each; and told plainly when it did not
 * run, rather than left to assume it looked.
 */
function CleanerNote({ cleaners }: { cleaners?: ReviewResult["stats"]["cleaners"] }) {
  if (!cleaners) return null;
  // The numbers come from the review's own record; anything that is not a
  // plain count is shown as none rather than trusted.
  const count = (value: unknown) => (typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0);
  const asked = count(cleaners.asked);
  const broken = count(cleaners.broken);
  const working = count(cleaners.working);
  const functions = `${asked} cleaning function${asked === 1 ? "" : "s"} your app wrote itself`;
  const texts: Record<string, string> = {
    used:
      `An AI model read ${functions}. ` +
      (broken > 0
        ? `It found a gap in ${broken === 1 ? "one" : broken}, and the automated rules confirmed ${broken === 1 ? "it" : "them"}. ${broken === 1 ? "That finding is" : "Those findings are"} under "Needs fixing", marked as the AI's reading. `
        : "") +
      (working > 0
        ? `It thought ${working === 1 ? "one works" : `${working} work`}. That is an opinion, not proof, so ${working === 1 ? "the finding stays" : "those findings stay"} under "Worth a look" and ${working === 1 ? "is" : "are"} never marked as passed.`
        : broken > 0
        ? ""
        : "Its reading changed nothing in this report."),
    refused: `The AI model declined to read ${functions}, so they were judged by the automated rules alone.`,
    failed: `The AI model could not be reached to read ${functions}, so they were judged by the automated rules alone.`,
  };
  const text = Object.hasOwn(texts, String(cleaners.status)) ? texts[String(cleaners.status)] : undefined;
  if (!text) return null;
  return <p className="sb-closing">{text.trim()}</p>;
}

/**
 * What the AI step contributed, in one sentence. A refusal or an outage is
 * stated plainly: the review still ran, on rules alone, and the reader should
 * know that rather than assume the AI looked.
 */
function ModelNote({
  model,
  made,
  confirmed,
}: {
  model?: { status: "not-used" | "used" | "refused" | "failed" };
  made: number;
  confirmed: number;
}) {
  if (!model || model.status === "not-used") return null;
  const text = {
    used: `An AI model suggested ${made} place${made === 1 ? "" : "s"} to check, and the automated rules confirmed ${confirmed}. Only confirmed findings count as risks.`,
    refused: "The AI model declined to look at this code, so this review used the automated rules alone.",
    failed: "The AI model could not be reached, so this review used the automated rules alone.",
  }[model.status];
  return <p className="sb-closing">{text}</p>;
}

/**
 * Model proposals the oracle could not reproduce from the code.
 *
 * Shown, because discarding a lead silently is its own failure -- but visually
 * separated, unstyled by grade, and excluded from every count. Nothing here has
 * been verified, and the section says so in its own words rather than relying
 * on the user to infer it from placement.
 */
function Unverified({ items }: { items: { door: string; rationale: string; whyNotShown: string }[] }) {
  if (items.length === 0) return null;

  return (
    <section className="sb-leads mt-8">
      <h2 className="sb-aside-title">Suggested but not confirmed</h2>
      <p className="sb-soft">
        An AI model suggested these while looking over your code, but the automated checks could not
        confirm them. They are not counted as risks and may be wrong.
      </p>

      <ul>
        {items.map((item, index) => (
          <li key={`${item.door}-${index}`}>
            <p className="sb-where">{item.door}</p>
            <p>{item.rationale}</p>
            <p className="sb-soft">{item.whyNotShown}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}

/**
 * Items about something this app does not have (no Supabase, no passwords),
 * gathered in one place at the end. They are not passes -- nothing was
 * checked -- and not the reader's to decide, so they stay out of the modules
 * and out of every count. Each says why, so a wrong guess is easy to spot.
 */
function DoesNotApply({ review }: { review: ReviewResult }) {
  const items = review.modules.flatMap((module) =>
    module.items.filter((item) => item.status === "does-not-apply").map((item) => ({ module, item }))
  );
  const [open, setOpen] = useState(false);
  if (items.length === 0) return null;

  return (
    <section className="sb-aside sb-box">
      <h2>
        <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open} className="sb-aside-head">
          <Chevron open={open} />
          <span className="min-w-0">
            <span className="sb-aside-title">Doesn't apply to this app ({items.length})</span>
            <span className="sb-soft block">
              These checks are about things this app doesn't seem to have, so there was nothing to check. If
              one of them is wrong, check that item yourself.
            </span>
          </span>
        </button>
      </h2>
      {open && (
        <ul>
          {items.map(({ module, item }) => (
            <li key={item.id}>
              <div className="sb-row-head">
                <span className="sb-row-title">
                  <span className="sb-owasp">{module.owasp}</span>
                  {item.title}
                </span>
                <StatusPill status="does-not-apply" />
              </div>
              {item.notApplicable && <p className="sb-soft">{item.notApplicable}</p>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
