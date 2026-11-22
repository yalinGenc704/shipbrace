import type { ActionItem, Grade, ReviewModule, Risk, Unproven } from "@shipbrace/guardrails";
import type { ReactNode } from "react";
import type { Mode } from "../lib/review.ts";
import type { ReviewedState } from "../lib/reviewed.ts";
import { RiskCard } from "./RiskCard.tsx";
import { Checkbox, Chevron, StatusPill } from "./ui.tsx";

const GRADE_ORDER: Record<Grade, number> = { high: 0, medium: 1, low: 2 };

/** Every risk in a module with its checklist item, most serious first. */
export function risksOf(module: ReviewModule): Array<{ risk: Risk; item: ActionItem }> {
  return module.items
    .flatMap((item) => item.risks.map((risk) => ({ risk, item })))
    .sort((a, b) => GRADE_ORDER[a.risk.grade] - GRADE_ORDER[b.risk.grade]);
}

/**
 * The key an "intended" mark is saved under. A risk's id is only its file and
 * line, which another commit or repository can reuse for a different page, so
 * the mark also holds the finding's own words: a changed finding is unmarked.
 */
export const intendedKey = (risk: Risk): string => `${risk.id}#${risk.what}`;

/**
 * The key a checklist tick is saved under: apart from "I've checked this", so
 * thinking a general question through never ticks off the same item where
 * another review found something in the code.
 */
export const checklistKey = (item: ActionItem): string => `checklist:${item.id}`;

export const isIntended = (risk: Risk, reviewed: ReviewedState): boolean =>
  risk.mayBeIntended === true && reviewed.isReviewed(intendedKey(risk));

/** Risks the reader has not marked as intended: what still needs fixing. */
export function liveRisks(module: ReviewModule, reviewed: ReviewedState): Risk[] {
  return module.items.flatMap((item) => item.risks).filter((risk) => !isIntended(risk, reviewed));
}

/**
 * One of the ten modules, as a collapsible section of the checklist.
 *
 * Inside, four parts in the order a reader acts on them: problems to fix,
 * most serious first across the whole module; items about this code that need
 * the reader's own check; the general checklist questions; and what passed. Items about something the app does not have are not
 * here at all -- they are listed once, at the end of the page.
 *
 * The OWASP code is shown because it lets a user (or someone they hire) look
 * the category up in a standard this product does not control.
 */
export function ModuleCard({
  module,
  mode,
  reviewed,
  open,
  onToggle,
}: {
  module: ReviewModule;
  mode: Mode;
  reviewed: ReviewedState;
  open: boolean;
  onToggle: () => void;
}) {
  const risks = risksOf(module);
  const toFix = liveRisks(module, reviewed).length;
  const yours = module.items.filter((item) => item.status === "needs-your-review");
  const outstanding = yours.filter((item) => !reviewed.isReviewed(item.id)).length;
  const checklist = module.items.filter((item) => item.status === "checklist");
  const checklistLeft = checklist.filter((item) => !reviewed.isReviewed(checklistKey(item))).length;
  const passed = module.items.filter((item) => item.status === "pass");
  const notices = [...new Set(module.items.flatMap((item) => (item.notice ? [item.notice] : [])))];
  const panelId = `module-${module.id}`;

  const counts =
    [toFix > 0 && `${toFix} to fix`, outstanding > 0 && `${outstanding} to check`, checklistLeft > 0 && `${checklistLeft} on your checklist`]
      .filter(Boolean)
      .join(", ") || "nothing outstanding";

  return (
    <section>
      <h2>
        <button type="button" onClick={onToggle} aria-expanded={open} aria-controls={panelId} className="sb-module-head">
          <Chevron open={open} />

          <span className="min-w-0">
            <span className="sb-module-title">
              <span className="sb-owasp">{module.owasp}</span>
              {module.title}
            </span>
            <span className="sb-module-summary">{module.summary}</span>
          </span>

          <span className="sb-module-state">
            {toFix > 0 && <StatusPill status="action-needed" />}
            {toFix === 0 && outstanding > 0 && <StatusPill status="needs-your-review" />}
            {toFix === 0 && outstanding === 0 && checklistLeft > 0 && <StatusPill status="checklist" />}
            {toFix === 0 && outstanding === 0 && checklistLeft === 0 && <StatusPill status="pass" />}
            <span className="sb-counts">{counts}</span>
          </span>
        </button>
      </h2>

      {open && (
        <div id={panelId} className="sb-module-body">
          {risks.length > 0 && (
            <Part title="Needs fixing" note="Most serious first.">
              <ul className="sb-findings">
                {risks.map(({ risk, item }, index) => (
                  <li key={`${risk.id}-${index}`}>
                    <RiskCard
                      risk={risk}
                      mode={mode}
                      itemTitle={item.title}
                      intended={isIntended(risk, reviewed)}
                      {...(risk.mayBeIntended ? { onIntendedChange: () => reviewed.toggle(intendedKey(risk)) } : {})}
                    />
                  </li>
                ))}
              </ul>
            </Part>
          )}

          {yours.length > 0 && (
            <Part title="Needs your check" note="Automated checks can't settle these. Look, then tick each one off.">
              <ul className="sb-rows">
                {yours.map((item) => (
                  <li key={item.id}>
                    <YourCheck item={item} mode={mode} reviewed={reviewed} />
                  </li>
                ))}
              </ul>
            </Part>
          )}

          {checklist.length > 0 && (
            <Part title="Your checklist" note="Good practice for every app, not something found in your code. Tick each off once you've thought it through.">
              <ul className="sb-rows sb-rows-quiet">
                {checklist.map((item) => (
                  <li key={item.id}>
                    <ChecklistQuestion item={item} reviewed={reviewed} />
                  </li>
                ))}
              </ul>
            </Part>
          )}

          {passed.length > 0 && (
            <Part title="Checked">
              <ul className="sb-passed">
                {passed.map((item) => (
                  <li key={item.id}>
                    <div className="sb-row-head">
                      <span className="sb-row-title">{item.title}</span>
                      <StatusPill status="pass" />
                    </div>
                    {/*
                      What was checked is what makes "Checked" mean something:
                      a pass is only ever as wide as the check behind it.
                    */}
                    {item.covers && (
                      <div className="mt-1">
                        <p className="sb-small font-bold">What was checked</p>
                        <p className="sb-small sb-soft">{item.covers}.</p>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            </Part>
          )}

          {notices.map((notice) => (
            <p key={notice} className="sb-small sb-soft">
              {notice}
            </p>
          ))}
        </div>
      )}
    </section>
  );
}

function Part({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <div className="sb-part">
      <h3>{title}</h3>
      {note && <p className="sb-part-note">{note}</p>}
      <div className="sb-part-body">{children}</div>
    </div>
  );
}

/**
 * A general question. Quieter than "Needs your check" on purpose: nothing was
 * found in the code, so it carries no badge that could read as a warning
 * until it is ticked.
 */
function ChecklistQuestion({ item, reviewed }: { item: ActionItem; reviewed: ReviewedState }) {
  const ticked = reviewed.isReviewed(checklistKey(item));

  return (
    <div className="sb-row">
      <div className="sb-row-head">
        <h4>{item.title}</h4>
        {ticked && <StatusPill status="pass" />}
      </div>
      {!ticked && (item.notApplicable ?? item.question) && <p className="sb-soft">{item.notApplicable ?? item.question}</p>}
      <Checkbox
        checked={ticked}
        onChange={() => reviewed.toggle(checklistKey(item))}
        label={ticked ? "You've thought this through" : "I've thought this through"}
      />
    </div>
  );
}

/** An item the reader owns: why it came back to them, any leads, and the tick box. */
function YourCheck({ item, mode, reviewed }: { item: ActionItem; mode: Mode; reviewed: ReviewedState }) {
  const ticked = reviewed.isReviewed(item.id);

  return (
    <div className="sb-row">
      <div className="sb-row-head">
        <h4>{item.title}</h4>
        <StatusPill status={ticked ? "pass" : "needs-your-review"} />
      </div>

      {!ticked && item.notApplicable && (
        <p className="sb-soft">
          <b>Could not check automatically.</b> {item.notApplicable}
        </p>
      )}
      {!ticked && !item.notApplicable && item.question && <p className="sb-soft">{item.question}</p>}

      {/* Above the checkbox, because ticking it means "I looked at these". */}
      {item.unproven.length > 0 && <Leads leads={item.unproven} mode={mode} />}

      <Checkbox
        checked={ticked}
        onChange={() => reviewed.toggle(item.id)}
        label={ticked ? "You marked this as checked" : "I've checked this"}
      />
    </div>
  );
}

/**
 * Lines that are written in a risky way, where nothing proved a visitor's
 * input reaches them.
 *
 * Deliberately not a risk card: no grade, no "needs fixing", a dashed outline,
 * and a sentence saying in plain words that this is unproven. Everything styled
 * as a risk has been traced; keeping that true is what lets a user trust the
 * red badges without second-guessing each one.
 */
function Leads({ leads, mode }: { leads: Unproven[]; mode: Mode }) {
  return (
    <div className="sb-leads">
      <p className="font-bold">Worth a look, not proven</p>
      <p className="sb-soft">
        These lines are written in a way that can be risky, but the automated check could not show that anything a
        visitor sends reaches them. They are not counted as problems. If you're unsure, the fix is usually small and safe to make anyway.
      </p>

      <ul>
        {leads.map((lead) => (
          <li key={lead.id}>
            <p>{lead.what}</p>
                        <dl className="sb-fields mt-1">
              <div>
                <dt>If a visitor's input does reach it</dt>
                <dd className="sb-soft">{lead.why}</dd>
              </div>
              <div>
                <dt>What to check</dt>
                <dd className="sb-soft">{lead.check}</dd>
              </div>
            </dl>
            {mode === "detailed" && lead.location?.excerpt && (
              <div className="mt-1 grid gap-2">
                <p className="sb-where">
                  {lead.location.path}:{lead.location.line}
                </p>
                <pre className="sb-pre">
                  <code>{lead.location.excerpt}</code>
                </pre>
              </div>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
