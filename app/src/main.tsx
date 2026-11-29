import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { Brand } from "./components/brand.tsx";
import { SetupPage } from "./components/Home.tsx";
import { HistoryPage, StoredReviewPage } from "./components/HistoryPages.tsx";
import { PrivacyPage } from "./components/Privacy.tsx";
import { TermsPage } from "./components/Terms.tsx";
import { ReviewPage } from "./components/ReviewPage.tsx";
import { Main, SkipLink } from "./components/ui.tsx";
import { usePage } from "./lib/page.ts";
import "./styles.css";

/**
 * An address that leads nowhere says so in plain words, with a way back,
 * instead of showing the front page as if it were what was asked for.
 */
function NotFound() {
  usePage("Page not found");
  return (
    <div className="sb-shell">
      <SkipLink />
      <header className="sb-top">
        <Brand href="/" />
      </header>
      <Main>
        <h1 className="sb-h1">This page doesn't exist</h1>
        <p className="sb-lede">The address may be mistyped, or the report it pointed to may have been deleted.</p>
        <a href="/" className="sb-btn mt-6">
          Go to the front page
        </a>
      </Main>
    </div>
  );
}

const rootRoute = createRootRoute({ component: () => <Outlet />, notFoundComponent: NotFound });

const reviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/",
  component: ReviewPage,
});

// Kept reviews from GitHub pushes, at the addresses the check links to.
const storedReviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/reviews/$id",
  component: function StoredReview() {
    return <StoredReviewPage id={storedReviewRoute.useParams().id} />;
  },
});

const historyRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/history/$id",
  component: function History() {
    return <HistoryPage id={historyRoute.useParams().id} />;
  },
});

// GitHub's "Setup URL": where people land after allowing ShipBrace on a repository.
const setupRoute = createRoute({ getParentRoute: () => rootRoute, path: "/setup", component: SetupPage });

// The privacy notice: public, and linked from the home page and the notice before a first review.
const privacyRoute = createRoute({ getParentRoute: () => rootRoute, path: "/privacy", component: PrivacyPage });

// The terms of service: public, agreed to with the click in the notice before a first review.
const termsRoute = createRoute({ getParentRoute: () => rootRoute, path: "/terms", component: TermsPage });

const router = createRouter({
  routeTree: rootRoute.addChildren([reviewRoute, storedReviewRoute, historyRoute, setupRoute, privacyRoute, termsRoute]),
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}

// A failed review must never look like a passed one, so it is not retried into
// a silent empty state -- the page shows an explicit error instead.
const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false } },
});

const root = document.getElementById("root");
if (!root) throw new Error("Missing #root element");

createRoot(root).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
);
