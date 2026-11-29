import type { ReactNode } from "react";
import { usePage } from "../lib/page.ts";
import { Brand } from "./brand.tsx";
import { PRIVACY_EMAIL } from "./Privacy.tsx";
import { Main, SkipLink } from "./ui.tsx";

/**
 * The terms of service, for anyone. People agree to them with a recorded click
 * in the notice before a first review (Home.tsx; the line under "Sign in with
 * GitHub" in Landing.tsx only says so), whose version is
 * NOTICE_VERSION in cloud/src/accounts.ts. Change that version whenever these
 * terms change in a way people must agree to again, and change the date below
 * whenever the text changes.
 *
 * Murat's decisions, 2026-11-28: publish now as a dated draft and have a lawyer
 * review before opening to everyone; free use from 13, with a parent's or
 * guardian's agreement under 18; paid plans only for buyers aged 18 or over;
 * removal requests to the privacy address. The research behind the clauses is
 * in website-legal-research-2026-11-28.md (parent folder).
 *
 * Every promise here must stay true of the code, like the privacy notice.
 * The two sections in `sb-conspicuous` are set apart on purpose: Texas courts
 * enforce a disclaimer or a limit on liability only when it stands out.
 */
export function TermsPage() {
  const mail = <a href={`mailto:${PRIVACY_EMAIL}`}>{PRIVACY_EMAIL}</a>;
  usePage("Terms of service");

  return (
    <div className="sb-shell">
      <SkipLink />
      <header className="sb-top">
        <Brand href="/" />
      </header>
      <Main>
        <h1 className="sb-h1">Terms of service</h1>
        <p className="sb-lede">
          Last updated 29 November 2026. ShipBrace is in private testing, and these terms will be reviewed again before
          it opens to everyone. The <a href="/privacy">privacy notice</a> says what ShipBrace keeps and who else
          handles it.
        </p>

        <Part title="Agreeing to these terms">
          <p>
            You agree to these terms by choosing "I agree" before your first review. The sign-in page reminds you of
            this. If you don't agree, don't continue. You can stop at any time, including before you agree: delete
            your account, and uninstall ShipBrace on GitHub to stop reviews of your repositories.
          </p>
        </Part>

        <Part title="Who may use ShipBrace">
          <p>
            You must be 13 or older. If you are under 18, a parent or guardian must agree to these terms for you. If
            ShipBrace learns that a user is under 13, it closes the account and deletes it, with the reports that user
            started in repositories they administer. In other people's repositories, their name is removed from the
            reports they started, which are deleted after 90 days like every report.
          </p>
          <p>
            ShipBrace is free while it is in testing. If it later offers paid plans, only someone 18 or older can buy
            one. A parent or guardian can buy a plan for a younger user.
          </p>
          <p>
            You may not use ShipBrace if United States sanctions forbid it, for example because of where you live.
          </p>
        </Part>

        <Part title="What a review is">
          <p>
            ShipBrace reads your app's code and reports the security problems it was able to prove, along with things
            for you to check. A review reports what it was able to check. It does not mean your app is secure, and it
            can miss problems. Deciding what to change in your app, and whether to publish it, is up to you.
          </p>
        </Part>

        <Part title="Your repositories">
          <p>
            Connect only repositories you own or are allowed to connect. Being able to install ShipBrace on GitHub is
            not the same as having the owner's permission: if you work on someone else's code, ask them first.
          </p>
          <p>
            If you own a repository someone else connected without your permission, write to {mail}. ShipBrace will
            stop reviewing pushes to it, delete its reports, and tell you how to remove that person's access on
            GitHub.
          </p>
        </Part>

        <Part title="Your code">
          <p>
            Your code stays yours. You allow ShipBrace to read it, keep short excerpts in your reports, and send it, or
            parts of it, to the services named in the privacy notice, only to make your reports. ShipBrace doesn't use it for anything
            else.
          </p>
        </Part>

        <Part title="The AI step">
          <p>
            AI-assisted review is off unless whoever manages the GitHub account or organisation that installed
            ShipBrace has switched it on. When it is on, parts of your
            code are sent to Anthropic, the company that provides the AI model. The AI can be wrong. The report marks
            anything it says because of the AI's reading.
          </p>
        </Part>

        <Part title="Fair use">
          <p>
            Don't try to open reports that aren't yours, get around the limits on reviews, overload the service, or
            break into ShipBrace or the services it uses. To report a security problem in ShipBrace itself, use the
            private report form on its{" "}
            <a href="https://github.com/yalinGenc704/shipbrace/security/advisories/new">GitHub page</a>.
          </p>
          <p>
            ShipBrace can pause or close an account that breaks these terms, or to protect the service and its users.
          </p>
        </Part>

        <Part title="No warranty" conspicuous>
          <p>
            ShipBrace is provided as it is and as available. ShipBrace makes no promise that it will find every
            problem, that its reports are complete or free of mistakes, or that the service will always work. As far
            as the law allows, ShipBrace gives no warranty of any kind, stated or implied, including any warranty that
            it is fit for a particular purpose.
          </p>
        </Part>

        <Part title="Limit on ShipBrace's liability" conspicuous>
          <p>
            As far as the law allows, ShipBrace is not liable for any indirect loss, lost profits, lost data, or harm
            from a security problem a review did not find. In any case, ShipBrace's total liability to you is limited
            to the greater of what you paid ShipBrace in the 12 months before the claim, or 100 US dollars.
          </p>
          <p>
            These limits apply even if the loss comes from ShipBrace's own negligence. They do not limit anything the
            law does not allow to be limited.
          </p>
        </Part>

        <Part title="If someone else makes a claim">
          <p>
            If you connect a repository you weren't allowed to connect, or break these terms, and someone makes a
            claim against ShipBrace because of it, you agree to cover ShipBrace's reasonable costs of that claim.
          </p>
        </Part>

        <Part title="Ending">
          <p>
            You can delete your account at any time from the page you see after signing in. ShipBrace can stop
            offering the service, and will try to tell users first. The parts of these terms about warranty,
            liability and claims still apply after an account ends.
          </p>
        </Part>

        <Part title="Changes to these terms">
          <p>
            If these terms change, the date at the top changes with it. For a change you need to agree to, ShipBrace
            asks you again before you can start another review, set up a repository or switch anything on. Reviews of
            pushes to repositories that are already set up carry on until you switch them off or uninstall ShipBrace
            on GitHub.
          </p>
        </Part>

        <Part title="Law and courts">
          <p>
            Texas law applies to these terms, and any dispute about them goes to the state or federal courts in Texas,
            unless the law where you live says otherwise.
          </p>
        </Part>

        <Part title="Contact">
          <p>Write to {mail} with any question about these terms.</p>
        </Part>
      </Main>
    </div>
  );
}

function Part({ title, children, conspicuous = false }: { title: string; children: ReactNode; conspicuous?: boolean }) {
  return (
    <section className={conspicuous ? "sb-conspicuous" : undefined}>
      <h2 className="sb-h2">{title}</h2>
      <div className="sb-prose">{children}</div>
    </section>
  );
}
