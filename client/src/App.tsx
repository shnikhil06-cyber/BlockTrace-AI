import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Route, Switch } from "wouter";
import Cases from "@/pages/Cases";
import CaseWorkspace from "@/pages/CaseWorkspace";
import Landing from "@/pages/Landing";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
});

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <Switch>
        <Route path="/" component={Landing} />
        <Route path="/cases" component={Cases} />
        <Route path="/cases/:id">{() => <CaseWorkspace />}</Route>
        <Route path="/demo">{() => <CaseWorkspace isDemo />}</Route>
        <Route>
          <div className="flex min-h-[100dvh] flex-col items-center justify-center px-4 text-center">
            <h1 className="font-display text-2xl font-bold">Page not found</h1>
            <a href="/" className="mt-3 text-sm font-semibold text-[hsl(var(--accent))] hover:underline">
              Return to BlockTrace AI
            </a>
          </div>
        </Route>
      </Switch>
    </QueryClientProvider>
  );
}
