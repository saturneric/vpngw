import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { MantineProvider } from "@mantine/core";
import { ModalsProvider } from "@mantine/modals";
import { Notifications } from "@mantine/notifications";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

// Mantine styles first, then our handful of overrides.
import "@mantine/core/styles.css";
import "@mantine/notifications/styles.css";
import "./styles.css";

import App from "./App";
import { UnauthorizedError } from "./lib/api";
import { theme } from "./theme";

// One shared query client. Sensible everyday defaults: keep showing the last good
// data while refetching, retry transient failures once, don't hammer on window focus.
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Never retry a 401: the login screen is already up, and a retry would only 401 again.
      retry: (count, error) => !(error instanceof UnauthorizedError) && count < 1,
      refetchOnWindowFocus: false,
      staleTime: 2000,
    },
  },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <MantineProvider theme={theme} defaultColorScheme="auto">
      <QueryClientProvider client={queryClient}>
        <ModalsProvider>
          <Notifications position="top-right" />
          <App />
        </ModalsProvider>
      </QueryClientProvider>
    </MantineProvider>
  </StrictMode>,
);
