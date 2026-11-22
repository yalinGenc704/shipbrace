import type { Risk } from "@shipbrace/guardrails";
import type { Mode } from "../lib/review.ts";
import { Field, GradeBadge } from "./ui.tsx";

/**
 * One confirmed risk, in the three parts a reader needs to act:
 * what is happening, why it matters, and what to do about it.
 *
 * The labels are questions a person would actually ask, not security
 * terminology. Someone who has never heard of SQL injection should be able to
 * read this and understand both the stakes and the next step.
 *
 * The code-level "exact fix" the reviewer also writes (`fixDetail`) is not
 * shown (Murat's decision, 2026-11-22: those texts are not tested as fixes).
 * It stays in the report's data, and is left out of the Excel file as well.
 */
export function RiskCard({
  risk,
  mode,
  itemTitle,
  intended,
  onIntendedChange,
}: {
  risk: Risk;
  mode: Mode;
  /** The checklist item this risk belongs to, shown above it. */
  itemTitle?: string;
  intended?: boolean;
  onIntendedChange?: () => void;
}) {
  if (intended) {
    return (
      <div className="sb-intended">
        <span>
          <strong className="text-ink">You marked this as intended.</strong> {risk.what}
        </span>
        <button type="button" onClick={onIntendedChange} className="sb-quiet">
          Undo
        </button>
      </div>
    );
  }

  return (
    <article className="sb-finding">
      <div className="sb-finding-head">
        <GradeBadge grade={risk.grade} />
        {itemTitle && <span className="sb-finding-item">{itemTitle}</span>}
      </div>

      <dl className="sb-fields">
        <Field label="What's happening">{risk.what}</Field>
        <Field label="Why this matters">{risk.impact}</Field>
        <Field label="What to do">{risk.fix}</Field>
      </dl>

      {risk.mayBeIntended && onIntendedChange && (
        <button type="button" onClick={onIntendedChange} className="sb-quiet mt-4">
          This is intended
        </button>
      )}

      {mode === "detailed" && <Evidence risk={risk} />}
    </article>
  );
}

const FOUND_BY: Record<Risk["confirmedBy"], string> = {
  oracle: "tracing the value through the code",
  rule: "a pattern check",
  "route-check": "checking each page for a sign-in step",
  "cleaner-check": "tracing the value, then an AI reading your own cleaning function",
};

/**
 * Only shown in detailed mode. The excerpt is redacted upstream, so a line that
 * contained a key is safe to render here -- that redaction happens before the
 * risk object exists, not at display time, so there is no path by which the
 * real value reaches this component.
 */
function Evidence({ risk }: { risk: Risk }) {
  return (
    <div className="sb-detail">
      {risk.location && (
        <p className="sb-where">
          {risk.location.path}:{risk.location.line}
        </p>
      )}
      {risk.location?.excerpt && (
        <pre className="sb-pre">
          <code>{risk.location.excerpt}</code>
        </pre>
      )}

      {risk.evidence && (
        <div>
          <p className="sb-small font-bold">How the value travels</p>
          <p className="sb-path mt-1">
            {risk.evidence.split("→").map((step, index, all) => (
              <span key={`${step}-${index}`} className="contents">
                <span>{step.trim()}</span>
                {index < all.length - 1 && <i aria-hidden>›</i>}
              </span>
            ))}
          </p>
        </div>
      )}

      <p className="sb-small sb-soft">Found by {FOUND_BY[risk.confirmedBy]}.</p>
    </div>
  );
}
