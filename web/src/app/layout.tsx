import type { Metadata } from "next";
import { Geist, Geist_Mono, Instrument_Serif } from "next/font/google";
import { connection } from "next/server";
import { APP_URL } from "@/lib/core";
import "./globals.css";

const sans = Geist({ variable: "--font-sans", subsets: ["latin"] });
const mono = Geist_Mono({ variable: "--font-mono", subsets: ["latin"] });
const display = Instrument_Serif({ variable: "--font-display", subsets: ["latin"], weight: "400" });

const origin = new URL(APP_URL);
const description = "Private authentication using only an ID, Security Code, Security Key, and offline Recovery Key.";

export const metadata: Metadata = {
  metadataBase: origin,
  title: { default: "AUTH — Private authentication", template: "%s · AUTH" },
  description,
  openGraph: { type: "website", url: origin, siteName: "AUTH", title: "Identity without the usual identity.", description, images: [{ url: "/og.png", width: 1200, height: 630, alt: "AUTH — Identity without the usual identity." }] },
  twitter: { card: "summary_large_image", title: "Identity without the usual identity.", description, images: ["/og.png"] },
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  await connection();
  return <html lang="en" className={`${sans.variable} ${mono.variable} ${display.variable}`}><body>{children}</body></html>;
}
