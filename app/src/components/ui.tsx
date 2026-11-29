import type { Grade, ItemStatus } from "@shipbrace/guardrails";
import { AlertTriangle, ChevronRight, CircleCheck, CircleHelp, CircleSlash, ListChecks } from "lucide-react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { focusMain, useTitle } from "../lib/page.ts";

/**
 * Status vocabulary, in the words a non-technical reader needs.
 *
 * Note the deliberate asymmetry: a failed check says what to do ("Needs
 * fixing"), an unchecked item says whose job it is ("Needs your check"), a
 * general good-practice question says it belongs to every app ("Checklist"), a
 * passed check names the thing that checked it, and an item about something
 * the app does not have says so ("Doesn't apply") without looking like a pass. Nothing says "secure" -- no scanner
 * can promise that, and a badge that implies it would be the most damaging
 * thing on the page.
 *
 * Every tag carries an icon and words: the colour is never the only signal.
 */
const STATUS: Record<ItemStatus, { label: string; className: string; icon: ReactNode }> = {
  "action-needed": { label: "Needs fixing", className: "sb-tag-fix", icon: <AlertTriangle aria-hidden /> },
  "needs-your-review": { label: "Needs your check", className: "sb-tag-yours", icon: <CircleHelp aria-hidden /> },
  checklist: { label: "Checklist", className: "sb-tag-plain", icon: <ListChecks aria-hidden /> },
  pass: { label: "Checked", className: "sb-tag-pass", icon: <CircleCheck aria-hidden /> },
  "does-not-apply": { label: "Doesn't apply", className: "sb-tag-plain", icon: <CircleSlash aria-hidden /> },
};

export function StatusPill({ status }: { status: ItemStatus }) {
  const { label, className, icon } = STATUS[status];

  return (
    <span className={`sb-tag ${className}`}>
      {icon}
      {label}
    </span>
  );
}

const GRADE: Record<Grade, { label: string; className: string }> = {
  high: { label: "High risk", className: "sb-grade-high" },
  medium: { label: "Medium risk", className: "sb-grade-medium" },
  low: { label: "Low risk", className: "sb-grade-low" },
};

export function GradeBadge({ grade }: { grade: Grade }) {
  const { label, className } = GRADE[grade];

  return <span className={`sb-grade ${className}`}>{label}</span>;
}

/**
 * The first thing the Tab key reaches on every page: a way past the logo and
 * the links at the top, straight to the page itself. Hidden until it has focus.
 */
export function SkipLink() {
  return (
    <a
      href="#main"
      className="sb-skip"
      onClick={(event) => {
        event.preventDefault();
        focusMain();
      }}
    >
      Skip to content
    </a>
  );
}

/** The page itself, as opposed to the logo and links above it. Screen readers can jump straight here. */
export function Main({ children }: { children: ReactNode }) {
  return (
    <main id="main" tabIndex={-1}>
      {children}
    </main>
  );
}

/**
 * A code excerpt. A long line scrolls sideways inside the box, and a box that
 * scrolls must be reachable by keyboard to be scrolled with the arrow keys,
 * so it becomes a stop for the Tab key only while it does scroll.
 */
export function CodeBox({ children }: { children: string }) {
  const box = useRef<HTMLPreElement>(null);
  const [scrolls, setScrolls] = useState(false);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const check = () => setScrolls(el.scrollWidth > el.clientWidth);
    check();
    const watcher = new ResizeObserver(check);
    watcher.observe(el);
    return () => watcher.disconnect();
  }, [children]);
  return (
    <pre ref={box} className="sb-pre" {...(scrolls ? { tabIndex: 0, role: "group", "aria-label": "Code, scrolls sideways" } : {})}>
      <code>{children}</code>
    </pre>
  );
}

/** A one-line "working on it" message, used while a page loads. */
export function Loading({ children }: { children: ReactNode }) {
  useTitle("Loading");
  return (
    <p className="flex items-center gap-3 p-8 text-ink-soft" role="status">
      <span className="sb-spin sb-spin-small" aria-hidden />
      {children}
    </p>
  );
}

/** One labelled paragraph of a risk explanation. */
export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

/** A tick box with its label. The whole line can be pressed. */
export function Checkbox({ checked, onChange, label }: { checked: boolean; onChange: () => void; label: string }) {
  return (
    <label className="sb-tick">
      <input type="checkbox" checked={checked} onChange={onChange} />
      <span>{label}</span>
    </label>
  );
}

/** The arrow beside something that opens and closes; it turns when open. */
export function Chevron({ open }: { open: boolean }) {
  return <ChevronRight className={`sb-chev ${open ? "sb-chev-open" : ""}`} aria-hidden />;
}

/**
 * A question asked in the page before something is deleted, in place of the
 * browser's pop-up: it says what will go, and the two buttons are named for
 * what they do. The keyboard lands on the button that keeps things, so a held
 * or repeated Enter cannot delete anything, and the question itself is what a
 * screen reader announces for the pair.
 */
export function Confirm({
  children,
  yes,
  no,
  busy = false,
  onYes,
  onNo,
}: {
  children: ReactNode;
  yes: string;
  no: string;
  busy?: boolean;
  onYes: () => void;
  onNo: () => void;
}) {
  const question = useId();
  return (
    <div className="sb-confirm" role="group" aria-labelledby={question}>
      <p id={question}>{children}</p>
      <div>
        <button type="button" className="sb-btn sb-btn-danger" disabled={busy} onClick={onYes}>
          {yes}
        </button>
        <button type="button" className="sb-quiet" disabled={busy} onClick={onNo} autoFocus>
          {no}
        </button>
      </div>
    </div>
  );
}
