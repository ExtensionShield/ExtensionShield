import type { Metadata } from "next";
import { StatusPage } from "@/components/status/StatusPage";

export const metadata: Metadata = {
  title: { absolute: "Page Not Found (404) | ExtensionShield" },
  description: "This page could not be found. Scan a Chrome extension or browse ExtensionShield's open-source security research.",
  robots: { index: false, follow: true },
};

export default function NotFound() {
  return (
    <StatusPage
      code={404}
      title="This page doesn’t exist"
      text="The page you’re looking for may have moved or never existed. Here’s where to go next:"
    />
  );
}
