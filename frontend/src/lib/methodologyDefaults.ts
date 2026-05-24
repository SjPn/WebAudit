/** Default 24-phase methodology (mirrors backend `methodology.py`). */
export const DEFAULT_METHODOLOGY_PHASES: Record<string, string> = {
  recon: "Reconnaissance (subdomains, tech fingerprint)",
  crawl: "Web crawl (forms, APIs, links)",
  directory_discovery: "Directory & sensitive path discovery",
  security_headers: "Security headers, cookies, clickjacking",
  policy: "CSRF, CORS, open redirect, rate limits",
  auth_session: "Authentication & session (login spray)",
  injection: "Injection fuzzing (SQLi, XSS, …)",
  ssrf: "SSRF testing",
  idor: "IDOR / broken access control",
  api_graphql: "API & GraphQL testing",
  file_upload: "File upload attacks",
  deserialization: "Deserialization / RCE probes (expert)",
  business_logic: "Business logic & race (light)",
  subdomain_takeover: "Subdomain takeover hints",
  open_redirect: "Open redirect verification",
  secrets: "Secrets & sensitive files",
  cloud_infra: "Cloud panels & infra exposure",
  websocket: "WebSocket endpoints (discovery)",
  cms: "CMS-specific probes",
  active_exploit: "Active exploit verification",
  fuzz_verify: "Fuzz finding re-verification",
  waf_detect: "WAF / CDN detection",
  browser: "Browser DAST (Playwright)",
  oob: "Out-of-band blind SSRF/XSS (Interactsh)",
  nuclei: "Nuclei template scan",
  report: "Report & notifications",
};

export function buildInitialMethodology(
  phases: Record<string, string>
): Record<string, boolean> {
  const initial: Record<string, boolean> = {};
  for (const key of Object.keys(phases)) {
    initial[key] = true;
  }
  return initial;
}
