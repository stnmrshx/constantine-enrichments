// Tests for the Shodan agent enrichment.
//
// Regression guard for the free-tier domain fix: domain lookups must resolve
// the hostname via free DNS-over-HTTPS and then query /shodan/host/{ip}, never
// Shodan's paid /dns/resolve endpoint (which 403s on free "oss" API keys with
// "Requires membership or higher to access"). IP lookups stay direct.
//
// Run: deno test --allow-net enrichments/agent/shodan/code_test.ts
// (fetch is stubbed, so no real network is used; --allow-net is harmless.)

import { enrich } from "./code.ts";

function assert(cond: boolean, msg: string): void {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}
function assertEquals(actual: unknown, expected: unknown, msg = ""): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(
      `Assertion failed: ${msg} — got ${JSON.stringify(actual)}, want ${JSON.stringify(expected)}`,
    );
  }
}
function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

// Install a fetch stub that records every URL and routes by prefix. Restores
// the original fetch afterwards. Returns the recorded URLs.
async function withFetch(
  route: (url: string) => Response,
  run: () => Promise<void>,
): Promise<string[]> {
  const original = globalThis.fetch;
  const calls: string[] = [];
  globalThis.fetch = ((input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    return Promise.resolve(route(url));
  }) as typeof fetch;
  try {
    await run();
  } finally {
    globalThis.fetch = original;
  }
  return calls;
}

const CREDS = { API_KEY: "test-key" };

Deno.test("domain lookup uses free DoH + host lookup, never paid /dns/resolve", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
        return jsonResponse({ Answer: [{ type: 1, data: "93.184.216.34" }] });
      }
      if (url.startsWith("https://api.shodan.io/shodan/host/93.184.216.34")) {
        return jsonResponse({
          ip_str: "93.184.216.34",
          ports: [443],
          hostnames: ["example.com"],
          country_code: "US",
        });
      }
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "example.com", artifact_type: "domain", credentials: CREDS });
    },
  );

  assert(!calls.some((u) => u.includes("/dns/resolve")), "must NOT call paid /dns/resolve");
  assert(calls.some((u) => u.startsWith("https://cloudflare-dns.com/dns-query")), "must resolve via DoH");
  assert(calls.some((u) => u.includes("/shodan/host/93.184.216.34")), "must look up the resolved IP");
  assertEquals(result?.key_type, "domain");
  assertEquals(result?.data.ip, "93.184.216.34");
  assertEquals(result?.data.found, undefined, "a resolved host is not 'found:false'");
});

Deno.test("domain with no A record returns found:false (no throw)", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
        return jsonResponse({ Status: 3 }); // NXDOMAIN, no Answer
      }
      if (url.startsWith("https://dns.google/resolve")) {
        return jsonResponse({ Status: 3 });
      }
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "nx.example", artifact_type: "domain", credentials: CREDS });
    },
  );
  assert(!calls.some((u) => u.includes("/dns/resolve")), "must NOT call paid /dns/resolve");
  assert(!calls.some((u) => u.includes("/shodan/host/")), "no host lookup when unresolved");
  assertEquals(result?.data.found, false);
});

Deno.test("DoH falls back to Google when Cloudflare fails", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
        return jsonResponse({ error: "down" }, 500);
      }
      if (url.startsWith("https://dns.google/resolve")) {
        return jsonResponse({ Answer: [{ type: 1, data: "140.82.121.4" }] });
      }
      if (url.startsWith("https://api.shodan.io/shodan/host/140.82.121.4")) {
        return jsonResponse({ ip_str: "140.82.121.4", ports: [443] });
      }
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "github.com", artifact_type: "domain", credentials: CREDS });
    },
  );
  assert(calls.some((u) => u.startsWith("https://dns.google/resolve")), "must fall back to Google DoH");
  assertEquals(result?.data.ip, "140.82.121.4");
});

Deno.test("domain host lookup error degrades gracefully (no throw)", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
        return jsonResponse({ Answer: [{ type: 1, data: "93.184.216.34" }] });
      }
      if (url.startsWith("https://api.shodan.io/shodan/host/")) {
        return jsonResponse({ error: "Requires membership or higher to access" }, 403);
      }
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "example.com", artifact_type: "domain", credentials: CREDS });
    },
  );
  assertEquals(result?.data.found, false);
  assertEquals(result?.data.resolved_ip, "93.184.216.34");
});

Deno.test("IP lookup queries /shodan/host directly, no DoH", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://api.shodan.io/shodan/host/8.8.8.8")) {
        return jsonResponse({ ip_str: "8.8.8.8", ports: [443, 53], country_code: "US" });
      }
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "8.8.8.8", artifact_type: "ip", credentials: CREDS });
    },
  );
  assert(!calls.some((u) => u.includes("dns")), "IP lookup must not use DoH");
  assert(calls.some((u) => u.includes("/shodan/host/8.8.8.8")), "IP lookup hits host endpoint");
  assertEquals(result?.key_type, "ip");
  assertEquals(result?.data.ip, "8.8.8.8");
});

Deno.test("IP lookup 404 returns found:false", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  await withFetch(
    () => jsonResponse({ error: "not found" }, 404),
    async () => {
      result = await enrich({ artifact: "1.2.3.4", artifact_type: "ip", credentials: CREDS });
    },
  );
  assertEquals(result?.data.found, false);
});
