// The one small file, by path: the package's front door (`@shipbrace/guardrails`) would pull the whole
// checker, parser included, into the Worker, and the package offers no narrower way in to this function.
import { redact } from "../../packages/guardrails/src/util.ts";
import { parseQuestions } from "@shipbrace/guardrails/cleaner-judge";
import { ProposerRefusedError } from "@shipbrace/guardrails/proposer";

/**
 * The steps a review may take outside its container: the AI's suggestions,
 * the AI's reading of the app's own cleaning functions, and the package lookup.
 */
export type OutsideStep = "propose" | "lookup" | "judge";

const STEPS: ReadonlySet<string> = new Set<OutsideStep>(["propose", "lookup", "judge"]);
export const isOutsideStep = (step: string): step is OutsideStep => STEPS.has(step);

/**
 * Whether a review may use an outside step now: only one it was allowed
 * before it started, and only once. No list recorded means nothing allowed.
 */
export function mayAsk(allowed: readonly string[] | undefined, alreadyAsked: boolean, step: string): boolean {
  return !alreadyAsked && (allowed ?? []).includes(step);
}

/** How much of one risky line or page address is cleaned and sent on; the rest is dropped. The reviewer cuts lines at 200 itself, but not addresses. */
const MAX_LINE = 400;

/**
 * The suggestion step's ask, with recognised secrets hidden in the two kinds
 * of text the reviewer's side does not clean: the risky lines the rules found
 * (`sinks[].expression`) and the page addresses as written in the code
 * (`doors[].path`). A query, command or address with a key written into it
 * would otherwise go to the AI provider as it stood, against what the notices
 * say. The code excerpts are cleaned on the reviewer's side and are left
 * alone here: cleaning text twice can remove more than the secret.
 *
 * Each piece is cut to `MAX_LINE` first: a page address arrives as it was
 * written and can be as long as a file, and the cleaning patterns are slow on
 * very long runs of text. A secret that the cut splits is not recognised
 * (the same holds for the reviewer's own cut at 200), so "recognised" is the
 * word the notices use. Fields of an unexpected shape are passed on as they
 * are; a malformed ask fails when the request is built, and the step answers
 * "failed".
 */
export function hideSecretsInLines(input: unknown): unknown {
  if (!input || typeof input !== "object") return input;
  const cleaned = (list: unknown, field: string): unknown =>
    Array.isArray(list)
      ? list.map((item: unknown) => {
          const text = item && typeof item === "object" ? (item as Record<string, unknown>)[field] : undefined;
          return typeof text === "string" ? { ...(item as object), [field]: redact(text.slice(0, MAX_LINE)) } : item;
        })
      : list;
  const ask = input as { sinks?: unknown; doors?: unknown };
  return {
    ...input,
    ...("sinks" in ask ? { sinks: cleaned(ask.sinks, "expression") } : {}),
    ...("doors" in ask ? { doors: cleaned(ask.doors, "path") } : {}),
  };
}

/** What the Worker sends back to the reviewer for one outside step. */
export interface StepAnswer {
  status: number;
  body: { value?: unknown; error?: "refused" | "failed" };
}

/** The part of a cleaner judge this needs; the real one talks to the model. */
interface Judge {
  judge(questions: NonNullable<ReturnType<typeof parseQuestions>>): Promise<Map<string, { protects: boolean; reason: string }>>;
}

/**
 * The `judge` step: the reviewer's questions about an app's own cleaning
 * functions, answered by a model.
 *
 * The questions come from the container that reads the repository, so they
 * are checked before anything is sent anywhere: the right shape, at most 30,
 * each capped in size (`parseQuestions`). Anything else is refused and no
 * model is called. A Map does not survive JSON, so the verdicts go back as
 * entries.
 */
export async function answerJudge(input: unknown, judge: Judge): Promise<StepAnswer> {
  const questions = parseQuestions(input);
  if (!questions) return { status: 400, body: { error: "failed" } };
  try {
    const verdicts = await judge.judge(questions);
    return { status: 200, body: { value: [...verdicts.entries()] } };
  } catch (error) {
    return { status: 502, body: { error: error instanceof ProposerRefusedError ? "refused" : "failed" } };
  }
}

/**
 * The body of a reviewer's request as text, or null when it is larger than
 * `maxBytes`. The bytes actually received are counted: the size the sender
 * claims is only used to refuse early, never trusted to let a body through.
 */
export async function readCapped(request: Request, maxBytes: number): Promise<string | null> {
  const claimed = request.headers.get("content-length");
  if (claimed !== null && !(/^\d{1,15}$/.test(claimed) && Number(claimed) <= maxBytes)) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    all.set(chunk, at);
    at += chunk.byteLength;
  }
  return new TextDecoder().decode(all);
}
