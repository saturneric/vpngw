import { createTheme } from "@mantine/core";

/// A restrained theme: one accent colour, slightly rounded corners, system font.
/// Everything else is Mantine's well-tested defaults — that's the point.
export const theme = createTheme({
  primaryColor: "blue",
  defaultRadius: "md",
  fontFamily:
    "system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif",
  headings: { fontWeight: "650" },
});
