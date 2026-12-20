// Tests for the Shodan agent enrichment.
//
// Regression guards for free-tier ("oss") Shodan keys:
//   * domains resolve via free DoH (never the paid /dns/resolve endpoint);
//   * host lookups that are membership-gated (403) or missing (404) fall back
//     to the free InternetDB instead of throwing "Shodan API error: 403";
//   * genuine config errors (401) still surface;
//   * IP lookups stay direct (no DoH).
//
// Run: deno test --allow-net enrichments/agent/shodan/code_test.ts
// (fetch is stubbed, so no real network is used.)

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
const HOST_DATA = { ip_str: "93.184.216.34", ports: [443], hostnames: ["example.com"], country_code: "US" };
const INTERNETDB_DATA = { ip: "194.233.67.83", ports: [80, 443], vulns: ["CVE-2013-2220"], hostnames: ["lab.getih.net"], tags: ["pqc"] };

Deno.test("domain uses free DoH + host lookup, never paid /dns/resolve", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
        return jsonResponse({ Answer: [{ type: 1, data: "93.184.216.34" }] });
      }
      if (url.startsWith("https://api.shodan.io/shodan/host/93.184.216.34")) {
        return jsonResponse(HOST_DATA);
      }
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "example.com", artifact_type: "domain", credentials: CREDS });
    },
  );
  assert(!calls.some((u) => u.includes("/dns/resolve")), "must NOT call paid /dns/resolve");
  assert(calls.some((u) => u.startsWith("https://cloudflare-dns.com/dns-query")), "must resolve via DoH");
  assertEquals(result?.key_type, "domain");
  assertEquals(result?.data.ip, "93.184.216.34");
});

Deno.test("domain host 403 falls back to free InternetDB", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
        return jsonResponse({ Answer: [{ type: 1, data: "194.233.67.83" }] });
      }
      if (url.startsWith("https://api.shodan.io/shodan/host/")) {
        return jsonResponse({ error: "Requires membership or higher to access" }, 403);
      }
      if (url.startsWith("https://internetdb.shodan.io/194.233.67.83")) {
        return jsonResponse(INTERNETDB_DATA);
      }
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "lab.getih.net", artifact_type: "domain", credentials: CREDS });
    },
  );
  assert(calls.some((u) => u.startsWith("https://internetdb.shodan.io/")), "must fall back to InternetDB");
  assertEquals(result?.data.ip, "194.233.67.83");
  assertEquals(result?.data.ports, [80, 443]);
});

Deno.test("domain with no A record returns found:false (no throw)", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) return jsonResponse({ Status: 3 });
      if (url.startsWith("https://dns.google/resolve")) return jsonResponse({ Status: 3 });
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "nx.example", artifact_type: "domain", credentials: CREDS });
    },
  );
  assert(!calls.some((u) => u.includes("/dns/resolve")), "must NOT call paid /dns/resolve");
  assertEquals(result?.data.found, false);
});

Deno.test("DoH falls back to Google when Cloudflare fails", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) return jsonResponse({ error: "down" }, 500);
      if (url.startsWith("https://dns.google/resolve")) return jsonResponse({ Answer: [{ type: 1, data: "140.82.121.4" }] });
      if (url.startsWith("https://api.shodan.io/shodan/host/140.82.121.4")) return jsonResponse({ ip_str: "140.82.121.4", ports: [443] });
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "github.com", artifact_type: "domain", credentials: CREDS });
    },
  );
  assert(calls.some((u) => u.startsWith("https://dns.google/resolve")), "must fall back to Google DoH");
  assertEquals(result?.data.ip, "140.82.121.4");
});

Deno.test("domain with no data anywhere degrades gracefully (no throw)", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  await withFetch(
    (url) => {
      if (url.startsWith("https://cloudflare-dns.com/dns-query")) return jsonResponse({ Answer: [{ type: 1, data: "194.233.67.83" }] });
      if (url.startsWith("https://api.shodan.io/shodan/host/")) return jsonResponse({ error: "membership" }, 403);
      if (url.startsWith("https://internetdb.shodan.io/")) return jsonResponse({ error: "no info" }, 404);
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "example.com", artifact_type: "domain", credentials: CREDS });
    },
  );
  assertEquals(result?.data.found, false);
  assertEquals(result?.data.resolved_ip, "194.233.67.83");
});

Deno.test("IP lookup queries host directly, no DoH", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://api.shodan.io/shodan/host/8.8.8.8")) return jsonResponse({ ip_str: "8.8.8.8", ports: [443, 53], country_code: "US" });
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "8.8.8.8", artifact_type: "ip", credentials: CREDS });
    },
  );
  assert(!calls.some((u) => u.includes("dns")), "IP lookup must not use DoH");
  assert(!calls.some((u) => u.includes("internetdb")), "no InternetDB when main API succeeds");
  assertEquals(result?.key_type, "ip");
  assertEquals(result?.data.ip, "8.8.8.8");
});

Deno.test("IP host 403 (membership-gated) falls back to InternetDB, no throw", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  const calls = await withFetch(
    (url) => {
      if (url.startsWith("https://api.shodan.io/shodan/host/194.233.67.83")) return jsonResponse({ error: "Requires membership or higher to access" }, 403);
      if (url.startsWith("https://internetdb.shodan.io/194.233.67.83")) return jsonResponse(INTERNETDB_DATA);
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "194.233.67.83", artifact_type: "ip", credentials: CREDS });
    },
  );
  assert(calls.some((u) => u.startsWith("https://internetdb.shodan.io/")), "must fall back to InternetDB");
  assertEquals(result?.data.ip, "194.233.67.83");
  assertEquals(result?.data.ports, [80, 443]);
  assertEquals(result?.data.vulns, ["CVE-2013-2220"]);
  assert((result?.risk_score ?? 0) > 0, "InternetDB data still yields a risk score");
});

Deno.test("IP host 404 with InternetDB 404 returns found:false", async () => {
  let result: Awaited<ReturnType<typeof enrich>> | undefined;
  await withFetch(
    (url) => {
      if (url.startsWith("https://api.shodan.io/shodan/host/")) return jsonResponse({ error: "no info" }, 404);
      if (url.startsWith("https://internetdb.shodan.io/")) return jsonResponse({ error: "no info" }, 404);
      return jsonResponse({ error: "unexpected call" }, 500);
    },
    async () => {
      result = await enrich({ artifact: "1.2.3.4", artifact_type: "ip", credentials: CREDS });
    },
  );
  assertEquals(result?.data.found, false);
});

Deno.test("IP host 401 (invalid key) still surfaces as an error", async () => {
  let threw = false;
  await withFetch(
    () => jsonResponse({ error: "Invalid API key" }, 401),
    async () => {
      try {
        await enrich({ artifact: "8.8.8.8", artifact_type: "ip", credentials: CREDS });
      } catch (e) {
        threw = true;
        assert(String(e).includes("401"), "error should mention 401");
      }
    },
  );
  assert(threw, "a 401 must throw, not be swallowed");
});
