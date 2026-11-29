import { useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { AlertTriangle, ChevronLeft, CircleCheck, CircleHelp } from "lucide-react";
import type { ReactNode } from "react";
import { formatWhen, loadHistory, loadStoredReview, NotFound, type Conclusion } from "../lib/history.ts";
import { Page, usePage } from "../lib/page.ts";
import { Brand } from "./brand.tsx";
import { ReviewView } from "./ReviewPage.tsx";
import { Loading, Main, SkipLink } from "./ui.tsx";

/**
 * A review kept from a push, at the address the GitHub check links to.
 *
 * It always says which commit it describes and when, so an old review is never
 * read as the state of the code today.
 */
export function StoredReviewPage({ id }: { id: string }) {
  const { data, isPending, error } = useQuery({
    queryKey: ["stored-review", id],
    queryFn: () => loadStoredReview(id),
    retry: (count, e) => !(e instanceof NotFound) && count < 1,
  });

  if (isPending) return <Loading>Loading the review…</Loading>;
  if (error || !data) {
    return (
      <Problem title="This review can't be opened">
        {error instanceof NotFound
          ? "There is no review here that you can open. Check that the link was copied in full and that you signed in with the right GitHub account. Only the person who started a review and the repository's admins can open it."
          : "The review could not be loaded, so nothing here has been checked. Reload the page to try again, and don't treat this as a pass."}
      </Problem>
    );
  }

  const { owner, name, historyId } = data.repository;
  const { overLimit, tooLarge, treeTruncated } = data.skipped;

  return (
    <ReviewView
      review={data.result}
      title={`Security review of ${owner}/${name}`}
      top={
        <div className="grid gap-3">
          <header className="sb-top mb-3!">
            <Brand href="/" />
          </header>
          <nav className="sb-crumbs" aria-label="Back">
            <DashboardLink />
            <Link to="/history/$id" params={{ id: historyId }}>
              All reviews of {owner}/{name}
            </Link>
          </nav>
        </div>
      }
      context={
        <div className="mt-3 grid gap-3">
          <p className="sb-small sb-soft">
            {owner}/{name} at commit <code className="text-ink">{data.commitSha.slice(0, 7)}</code>, reviewed{" "}
            {formatWhen(data.createdAt)}. Later changes are not included.
          </p>
          {(overLimit > 0 || tooLarge > 0 || treeTruncated) && (
            <p className="sb-warned">
              <strong>Not everything was read.</strong> This repository is larger than one review covers, so some
              files were left out. Problems in them would not appear here.
            </p>
          )}
        </div>
      }
    />
  );
}

/** Every kept review of one repository, newest first. */
export function HistoryPage({ id }: { id: string }) {
  const { data, isPending, error } = useQuery({
    queryKey: ["history", id],
    queryFn: () => loadHistory(id),
    retry: (count, e) => !(e instanceof NotFound) && count < 1,
  });

  if (isPending) return <Loading>Loading the review history…</Loading>;
  if (error || !data) {
    return (
      <Problem title="This history can't be opened">
        {error instanceof NotFound
          ? "There is no review history here that you can open. Check that the link was copied in full and that you signed in with a GitHub account that can see the repository."
          : "The review history could not be loaded. Reload the page to try again."}
      </Problem>
    );
  }

  return (
    <Page title={`Reviews of ${data.owner}/${data.name}`}>
    <div className="sb-shell">
      <SkipLink />
      <header className="sb-top">
        <Brand href="/" />
      </header>
      <nav className="sb-crumbs mb-4" aria-label="Back">
        <DashboardLink />
      </nav>
      <Main>
      <h1 className="sb-h1">
        {data.owner}/{data.name}
      </h1>
      <p className="sb-lede">
        Each review below describes the code at one commit, newest first.
      </p>

      {data.reviews.length === 0 ? (
        <p className="sb-soft mt-6">No reviews are kept for this repository yet. Push a change, or start a review from your repositories.</p>
      ) : (
        <ol className="sb-box sb-list sb-reviews mt-6">
          {data.reviews.map((review) => (
            <li key={review.id}>
              <Link to="/reviews/$id" params={{ id: review.id }}>
                <ConclusionIcon conclusion={review.conclusion} />
                <span className="min-w-0">
                  <b>{review.title}</b>
                  <small>
                    {CONCLUSION[review.conclusion].label}. Commit <code>{review.commitSha.slice(0, 7)}</code>,{" "}
                    {formatWhen(review.createdAt)}
                  </small>
                </span>
              </Link>
            </li>
          ))}
        </ol>
      )}
      </Main>
    </div>
    </Page>
  );
}

/**
 * The same three marks as the GitHub check, in the same words' spirit: none
 * says "secure". The words are shown beside the mark, so the colour is never
 * the only signal.
 */
const CONCLUSION = {
  failure: { icon: AlertTriangle, label: "High-risk problems", className: "text-danger" },
  neutral: { icon: CircleHelp, label: "Problems or open questions, none high-risk", className: "text-warn-ink" },
  success: { icon: CircleCheck, label: "No proven problems", className: "text-ok" },
} as const;

function ConclusionIcon({ conclusion }: { conclusion: Conclusion }) {
  const { icon: Icon, className } = CONCLUSION[conclusion];
  return <Icon className={className} aria-hidden />;
}

function Problem({ title, children }: { title: string; children: ReactNode }) {
  usePage(title);
  return (
    <div className="sb-shell">
      <SkipLink />
      <header className="sb-top">
        <Brand href="/" />
      </header>
      <Main>
        <p role="alert" className="text-danger">
          {children}
        </p>
        <nav className="sb-crumbs mt-4" aria-label="Back">
          <DashboardLink />
        </nav>
      </Main>
    </div>
  );
}

/** Back to the front page, where the repositories and settings are. */
function DashboardLink() {
  return (
    <Link to="/">
      <ChevronLeft className="size-4" aria-hidden />
      Your repositories
    </Link>
  );
}
