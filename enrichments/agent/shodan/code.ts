// Shodan Agent Enrichment — IP / host reconnaissance
// Docs: https://developer.shodan.io/api
//
// Domain lookups resolve the hostname to an IP via free, key-less DNS-over-HTTPS
// (Cloudflare, then Google as a fallback) instead of Shodan's /dns/resolve
// endpoint. /dns/resolve requires a paid Shodan Membership and returns
// 403 "Requires membership or higher to access" for free ("oss") API keys, which
// broke domain reputation for free-tier users while IP lookups kept working.
// The resolved IP is looked up via /shodan/host/{ip}, which works on the free
// plan. IP lookups are unchanged.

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

async function enrich(ctx: {
  artifact: string;
  artifact_type: string;
  credentials: Record<string, string>;
}): Promise<AgentEnrichmentResult> {
  // Sandbox contract: the platform calls `enrich(ctx)` with ONE context
  // object ({ mode, artifact, artifact_type, credentials, scope }).
  const { artifact, artifact_type: artifactType, credentials } = ctx;

  // Domain: resolve via free DoH, then look up the IP on Shodan's free host
  // endpoint. Degrade gracefully (found:false) rather than throwing when the
  // name does not resolve or the host lookup is unavailable.
  if (artifactType === "domain") {
    const ip = await resolveDomain(artifact);
    if (!ip) {
      return { key: artifact, key_type: "domain", data: { found: false } };
    }
    const hostRes = await fetch(
      `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${credentials.API_KEY}`,
    );
    if (!hostRes.ok) {
      return {
        key: artifact,
        key_type: "domain",
        data: { resolved_ip: ip, found: false },
      };
    }
    const hostData = await hostRes.json();
    return buildResult(artifact, "domain", hostData);
  }

  // IP: direct host lookup (works on the free Shodan plan).
  const res = await fetch(
    `https://api.shodan.io/shodan/host/${encodeURIComponent(artifact)}?key=${credentials.API_KEY}`,
  );
  if (res.status === 404) {
    return { key: artifact, key_type: "ip", data: { found: false } };
  }
  if (!res.ok) throw new Error(`Shodan API error: ${res.status}`);
  const data = await res.json();
  return buildResult(artifact, "ip", data);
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
