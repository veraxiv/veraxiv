import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Veraxiv — Local authority for AI agents",
  description: "Self-hosted authorization, policy-bound local execution, reconciliation, and evidence for AI agent actions.",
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
