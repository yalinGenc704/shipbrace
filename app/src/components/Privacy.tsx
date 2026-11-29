import type { ReactNode } from "react";
import { usePage } from "../lib/page.ts";
import { Brand } from "./brand.tsx";
import { Main, SkipLink } from "./ui.tsx";

/** Where people write about their data. A forward set up in Cloudflare Email Routing. */
export const PRIVACY_EMAIL = "privacy@shipbrace.com";

/**
 * The privacy notice, for anyone: what ShipBrace keeps, why, for how long, and
 * who else handles it.
 *
 * Every sentence here states something the code does, so it must change in the
 * same change as that code: the waitlist (cloud/src/waitlist.ts), sign-in
 * (cloud/src/session.ts), kept reports and the audit record (cloud/src), the
 * two outside services (docs/legal/third-party-services.md) and the notice in
 * Home.tsx. Change the date below whenever the text changes.
 *
 * Written by the developer and not yet reviewed by a lawyer (Murat's decision,
 * 2026-11-22: an honest dated notice now, legal review before opening up).
 */
export function PrivacyPage() {
  const mail = <a href={`mailto:${PRIVACY_EMAIL}`}>{PRIVACY_EMAIL}</a>;
  usePage("Privacy notice");

  return (
    <div className="sb-shell">
      <SkipLink />
      <header className="sb-top">
        <Brand href="/" />
      </header>
      <Main>
        <h1 className="sb-h1">Privacy notice</h1>
        <p className="sb-lede">
          Last updated 29 November 2026. ShipBrace is in private testing, and this notice will be reviewed again before
          it opens to everyone.
        </p>

        <Part title="Who runs ShipBrace">
          <p>
            ShipBrace runs this site and decides how the information below is used. For any question about your data, or
            to have it removed, write to {mail}. Mail to that address is forwarded to the owner's Gmail inbox.
          </p>
        </Part>

        <Part title="If you join the waitlist">
          <p>
            ShipBrace keeps the email address you type and the date you typed it, without the time. It asks for nothing
            else and stores nothing else with it.
          </p>
          <p>
            The form uses Cloudflare Turnstile to keep out programs that fill in forms. Turnstile starts when you start
            filling in the email field. It looks at your network address and details of your browser to tell a person from a
            program, and Cloudflare handles those under its Turnstile privacy terms. It doesn't check visitors who leave
            the form alone. ShipBrace learns only whether the check passed and doesn't send Cloudflare your email
            address.
          </p>
          <p>
            ShipBrace uses the address only to tell you when it opens. It doesn't sell it, share it or use it for other
            mail. Your browser remembers that someone using it has joined, so the page doesn't offer the form
            again. That note stays in your browser, holds no address, and is never sent to ShipBrace.
          </p>
          <p>
            ShipBrace deletes your email address within 12 months, or sooner if you write to the privacy address above.
            The database's own backups keep it for up to 30 days more. ShipBrace doesn't send a confirmation email, so
            if someone typed your address by mistake, you can have it removed the same way.
          </p>
        </Part>

        <Part title="If you sign in with GitHub">
          <p>Signing in happens on GitHub. ShipBrace never sees or stores your password.</p>
          <p>
            ShipBrace keeps your GitHub account number and username, a sign-in that lasts a week, and the access GitHub
            gives ShipBrace for your account, which is stored encrypted. Signing out deletes the sign-in.
          </p>
          <p>
            One cookie keeps you signed in, and a second one exists for up to ten minutes while you sign in. There are
            no advertising or tracking cookies.
          </p>
          <p>
            Ticks you make in a report, such as "I've checked this", are saved in your own browser and are not sent to
            ShipBrace. The same goes for the light or dark look, if you change it with the switch.
          </p>
        </Part>

        <Part title="Your code and your reports">
          <p>
            ShipBrace fetches the code in the repositories you connect from GitHub. It reads the code without running it,
            in a sealed container with no internet access.
          </p>
          <p>
            Each report is kept for 90 days, including short excerpts of the code it is about, with recognised secrets
            removed. In repositories you administer, reports are deleted sooner if you clear them, remove ShipBrace from
            the repository, or uninstall it on GitHub. In other people's repositories, clearing your reports removes
            your name from them, and the repository's admins can still open them until the 90 days are up.
          </p>
          <p>
            A report opens only for the person who started it and for the repository's admins, and only while GitHub
            still lets them see the repository.
          </p>
        </Part>

        <Part title="What leaves ShipBrace">
          <p>
            To check for known flaws, ShipBrace sends the names and versions of the public packages your app uses to
            OSV.dev, a free database run by Google. Your code, your file names and the names of private packages are not
            sent. Each GitHub account or organisation that installed ShipBrace has its own switch for this under
            Settings, and whoever manages that account can switch it off.
          </p>
          <p>
            AI-assisted review is off unless whoever manages the GitHub account or organisation that installed
            ShipBrace has switched it on. When it is on, ShipBrace sends Anthropic, the company that provides the AI
            model, two requests per review, with recognised secrets removed. The first holds your app's code files (up
            to about 60,000 characters), their names, a list of its pages and the risky lines the rules found. The
            second holds cleaning functions your app wrote itself and the line each is used on (up to about 130,000
            characters).
          </p>
        </Part>

        <Part title="Who else handles this information">
          <p>
            Cloudflare hosts the site and its database, and runs the spam check on the waitlist form. It keeps its logs
            of requests to ShipBrace's server for 7 days, and its record of requests it blocks or checks for security,
            which includes network addresses, for 31 days. Your waitlist address is sent in the body of the request,
            never in the web address, so it is not part of those logs. GitHub handles sign-in and holds your code.
            Google receives package names through OSV.dev, and mail sent to the privacy address through Gmail. Anthropic
            receives code only when AI-assisted review is on. ShipBrace does not sell information to anyone.
          </p>
        </Part>

        <Part title="Records kept for security">
          <p>
            ShipBrace keeps a record of account actions, such as signing in or deleting reports, for up to a year. It
            also uses your network address to limit repeated requests. It remembers the address for that for about a
            minute, or for up to a day after the waitlist form is used.
          </p>
        </Part>

        <Part title="Children">
          <p>
            ShipBrace is for people 13 or older, and anyone under 18 needs a parent's or guardian's agreement. If
            ShipBrace learns that a user is under 13, it closes the account and deletes it, with the reports that user
            started in repositories they administer. In other people's repositories, their name is removed from the
            reports they started, which are deleted after 90 days like every report.
          </p>
        </Part>

        <Part title="Your choices">
          <p>
            You can clear your reports and delete your account from the page you see after signing in, with the limits
            described above for other people's repositories. To see, correct or delete anything else ShipBrace holds
            about you, including a waitlist address, write to {mail}.
          </p>
        </Part>

        <Part title="Changes to this notice">
          <p>If this notice changes, the date at the top changes with it.</p>
        </Part>
      </Main>
    </div>
  );
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h2 className="sb-h2">{title}</h2>
      <div className="sb-prose">{children}</div>
    </section>
  );
}
