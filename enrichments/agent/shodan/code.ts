// Shodan Agent Enrichment — IP / host reconnaissance
// Docs: https://developer.shodan.io/api
//
// Free-tier ("oss") Shodan API keys are heavily restricted:
//   * /dns/resolve requires a paid Membership (403 "Requires membership or
//     higher to access"), so domains are resolved via free, key-less
//     DNS-over-HTTPS (Cloudflare, then Google) instead.
//   * /shodan/host/{ip} returns 403 for IPs whose data is membership-gated and
//     404 for IPs with no information. For those, fall back to the free
//     InternetDB (https://internetdb.shodan.io/{ip}), which exposes ports,
//     vulns, hostnames, tags and cpes without a key or membership.
// The resolved IP is looked up on /shodan/host/{ip} (rich data when the plan
// allows) with InternetDB as the free fallback. Lookups degrade gracefully
// (found:false) rather than throwing when no data is available.

interface AgentEnrichmentResult {
  key: string;
  key_type: "ip" | "domain" | "hash" | "url";
  risk_score?: number;
  tags?: string[];
  data: Record<string, unknown>;
}

// Free DNS-over-HTTPS resolvers exposing the JSON DNS API (no key required).
// Tried in order; the first A record wins.
const DOH_RESOLVERS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
];

// Free, key-less Shodan InternetDB — basic host data for any scanned IP.
const INTERNETDB_BASE = "https://internetdb.shodan.io";

// Resolve a hostname to its first IPv4 address via free DoH. Returns null when
// no resolver yields an A record (NXDOMAIN, unreachable resolver, bad JSON).
async function resolveDomain(domain: string): Promise<string | null> {
  for (const base of DOH_RESOLVERS) {
    try {
      const res = await fetch(
        `${base}?name=${encodeURIComponent(domain)}&type=A`,
        { headers: { Accept: "application/dns-json" } },
      );
      if (!res.ok) continue;
      const body = await res.json();
      const answer = (body.Answer ?? []).find(
        (a: { type: number; data?: string }) => a.type === 1 && a.data,
      );
      if (answer) return answer.data as string;
    } catch {
      // Resolver unreachable / malformed response — fall through to the next.
    }
  }
  return null;
}

// Fetch basic host data from the free InternetDB, normalized to the shape
// buildResult expects (ip_str / ports / vulns / hostnames / tags). Returns null
// when InternetDB has no information for the IP or is unreachable.
async function fetchInternetDb(ip: string): Promise<any | null> {
  try {
    const res = await fetch(`${INTERNETDB_BASE}/${encodeURIComponent(ip)}`);
    if (!res.ok) return null;
    const d = await res.json();
    return {
      ip_str: d.ip,
      ports: d.ports ?? [],
      vulns: d.vulns ?? [],
      hostnames: d.hostnames ?? [],
      tags: d.tags ?? [],
      cpes: d.cpes ?? [],
    };
  } catch {
    return null;
  }
}

// Look up an IP on the main Shodan host endpoint. On a membership-gated (403)
// or missing (404) response, fall back to the free InternetDB. Returns null
// when neither source has data. Other errors (e.g. 401 invalid key) propagate
// so genuine misconfiguration surfaces instead of being silently swallowed.
async function fetchHost(ip: string, apiKey: string): Promise<any | null> {
  const res = await fetch(
    `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${apiKey}`,
  );
  if (res.ok) return await res.json();
  if (res.status === 403 || res.status === 404) {
    return await fetchInternetDb(ip);
  }
  throw new Error(`Shodan API error: ${res.status}`);
}

async function enrich(ctx: {
  artifact: string;
  artifact_type: string;
  credentials: Record<string, string>;
}): Promise<AgentEnrichmentResult> {
  // Sandbox contract: the platform calls `enrich(ctx)` with ONE context
  // object ({ mode, artifact, artifact_type, credentials, scope }).
  const { artifact, artifact_type: artifactType, credentials } = ctx;

  // Domain: resolve via free DoH, then look up the IP (with InternetDB
  // fallback). Degrade gracefully when the name does not resolve.
  if (artifactType === "domain") {
    const ip = await resolveDomain(artifact);
    if (!ip) {
      return { key: artifact, key_type: "domain", data: { found: false } };
    }
    const hostData = await fetchHost(ip, credentials.API_KEY);
    if (!hostData) {
      return {
        key: artifact,
        key_type: "domain",
        data: { resolved_ip: ip, found: false },
      };
    }
    return buildResult(artifact, "domain", hostData);
  }

  // IP: direct host lookup with the free InternetDB fallback.
  const hostData = await fetchHost(artifact, credentials.API_KEY);
  if (!hostData) {
    return { key: artifact, key_type: "ip", data: { found: false } };
  }
  return buildResult(artifact, "ip", hostData);
}

function buildResult(
  artifact: string,
  keyType: string,
  data: any,
): AgentEnrichmentResult {
  const tags: string[] = [];
  const ports = data.ports ?? [];
  if (ports.includes(22)) tags.push("ssh");
  if (ports.includes(3389)) tags.push("rdp");
  if (data.vulns && data.vulns.length > 0) tags.push("vulnerable");
  if (data.tags) tags.push(...data.tags);

  const vulnCount = data.vulns?.length ?? 0;
  const risk = Math.min(20 + ports.length * 3 + vulnCount * 15, 100);

  return {
    key: artifact,
    key_type: keyType as any,
    risk_score: risk,
    tags,
    data: {
      ip: data.ip_str,
      hostnames: data.hostnames,
      country_code: data.country_code,
      city: data.city,
      org: data.org,
      isp: data.isp,
      os: data.os,
      ports,
      vulns: data.vulns,
      last_update: data.last_update,
    },
  };
}

export { enrich };
