import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Veraxiv — Authority for autonomous systems",
  description: "Self-hosted authority for consequential agent actions, with deterministic policy, human approval, local execution, reconciliation, and verifiable evidence.",
  icons: {
    icon: "/favicon.svg",
    shortcut: "/favicon.svg",
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="antialiased">{children}</body>
    </html>
  );
}
