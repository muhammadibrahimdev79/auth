import AccessClient from "./access-client";

export default async function AccessPage({ searchParams }: { searchParams: Promise<{ mode?: string }> }) {
  const requested = (await searchParams).mode;
  const mode = requested === "register" || requested === "recover" ? requested : "login";
  return <AccessClient initialMode={mode} />;
}
