import type { ReviewResult, Risk } from "@shipbrace/guardrails";
import { Download } from "lucide-react";
import type { Mode } from "../lib/review.ts";
import { MODE_LABEL } from "../lib/review.ts";

export function Summary({
  review,
  mode,
  onModeChange,
  outstandingReviews,
  checklist,
  live,
  allClosed,
  onToggleAll,
}: {
  review: ReviewResult;
  mode: Mode;
  onModeChange: (mode: Mode) => void;
  outstandingReviews: number;
  /** General good-practice questions, and how many the reader has ticked. */
  checklist: { ticked: number; total: number };
  /** Risks still to fix: everything except those the reader marked as intended. */
  live: Risk[];
  /** Whether every module is closed, and the button that opens or closes them all. */
  allClosed: boolean;
  onToggleAll: () => void;
}) {
  const count = (grade: Risk["grade"]) => live.filter((r) => r.grade === grade).length;
  const [high, medium, low] = [count("high"), count("medium"), count("low")];
  const total = high + medium + low;

  return (
    <header className="sb-summary">
      <h1 className="sb-h1">Security review</h1>
      <p className="sb-headline">{headline(total, high, outstandingReviews, checklist.total - checklist.ticked)}</p>

      <dl className="sb-stats">
        {/* Red is kept for high-risk problems, so a count with none of those is not red. */}
        <Stat label="Need fixing" value={total} {...(high > 0 ? { tone: "sb-stat-fix" } : total === 0 ? { tone: "sb-stat-ok" } : {})} />
        <Stat label="Need your check" value={outstandingReviews} tone="sb-stat-yours" />
        {checklist.total > 0 && <Stat label="Your checklist" value={`${checklist.ticked} of ${checklist.total}`} />}
        <Stat label="Modules clear" value={`${review.summary.clear}/10`} tone="sb-stat-ok" />
      </dl>

      {/* Problems by seriousness. The words under the bar say the same as its colours. */}
      {total > 0 && (
        <div className="sb-split">
          <div className="sb-bar" role="img" aria-label={`${high} high risk, ${medium} medium risk, ${low} low risk`}>
            {high > 0 && <i className="sb-bar-high" style={{ flexGrow: high }} />}
            {medium > 0 && <i className="sb-bar-medium" style={{ flexGrow: medium }} />}
            {low > 0 && <i className="sb-bar-low" style={{ flexGrow: low }} />}
          </div>
          <p className="sb-legend">
            <span>
              <i className="sb-bar-high" />
              {high} high risk
            </span>
            <span>
              <i className="sb-bar-medium" />
              {medium} medium risk
            </span>
            <span>
              <i className="sb-bar-low" />
              {low} low risk
            </span>
          </p>
        </div>
      )}

      {checklist.total > 0 && (
        <p className="sb-explain">
          <b>Your checklist</b> holds good-practice questions every app should think through, such as who would notice
          an alert. They are not problems found in your code, and no automated check can answer them. Tick each one off
          once you've considered it.
        </p>
      )}

      <div className="sb-controls">
        {/*
          The essentials/detailed switch. Both views render the same risks -- the
          detailed one only adds locations and traced paths, so switching can
          never surface a problem the simpler view was hiding.
        */}
        <div role="radiogroup" aria-label="How much detail to show" className="sb-seg">
          {(["essentials", "detailed"] as const).map((value) => (
            <button key={value} type="button" role="radio" aria-checked={mode === value} onClick={() => onModeChange(value)}>
              {MODE_LABEL[value]}
            </button>
          ))}
        </div>

        {/*
          The spreadsheet library is loaded only when someone asks for the file,
          so the page itself stays as quick to open as before.
        */}
        <button
          type="button"
          onClick={() => void import("../lib/export.ts").then(({ downloadReview }) => downloadReview(review))}
          className="sb-quiet"
        >
          <Download className="size-4" aria-hidden />
          Download as Excel
        </button>

        <button type="button" onClick={onToggleAll} className="sb-quiet sb-push">
          {allClosed ? "Expand all" : "Collapse all"}
        </button>
      </div>
    </header>
  );
}

/**
 * Deliberately never says "you are secure". The review can only report what it
 * checked, and 22 of the 31 items are still the user's to judge -- a headline
 * implying otherwise would be the most harmful sentence on the page.
 */
function headline(total: number, high: number, outstanding: number, checklistLeft: number): string {
  if (total === 0 && outstanding === 0 && checklistLeft === 0) {
    return "Every automated check passed and you have worked through the whole checklist.";
  }
  if (total === 0 && outstanding === 0) {
    return `No problems were found, and nothing in your code needs your check. ${checklistLeft} good-practice question${
      checklistLeft === 1 ? " is" : "s are"
    } left on your checklist.`;
  }
  if (total === 0) {
    return `No problems were found by the automated checks. ${outstanding} item${
      outstanding === 1 ? "" : "s"
    } in your code still need${outstanding === 1 ? "s" : ""} your judgement. They cannot be checked automatically.`;
  }
  return `${total} problem${total === 1 ? "" : "s"} found${
    high > 0 ? `, ${high} of them serious` : ""
  }. Work through the modules below, starting at the top.`;
}

function Stat({ label, value, tone }: { label: string; value: number | string; tone?: string }) {
  return (
    <div className={tone}>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}
