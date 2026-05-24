import type { ScanOptions } from "@/lib/api";
import {
  DEFAULT_METHODOLOGY_PHASES,
  buildInitialMethodology,
} from "@/lib/methodologyDefaults";

export { DEFAULT_METHODOLOGY_PHASES, buildInitialMethodology };

/** Mirrors backend `app/api/scan_options.py` — used when API is unreachable. */
export const DEFAULT_SCAN_OPTIONS: ScanOptions = {
  modules: {
    recon: "Reconnaissance (crt.sh subdomains, tech fingerprint)",
    dir_discovery: "Directory & sensitive path brute-force",
    waf_detect: "WAF/CDN detection (reduces false positives)",
    crawl: "Web crawler (forms, APIs, robots, sitemap)",
    secrets: "Secret & sensitive file discovery",
    security: "Security headers, cookies, clickjacking",
    policy: "CSRF, CORS, open redirect, rate limiting",
    api_checks: "JWT, GraphQL, IDOR / BOLA",
    extended: "SSRF extended, PII, subdomain hints",
    active: "Active attacks: login spray, SQLi proof, file upload",
    fuzz: "Input fuzzing (selected threat types)",
    browser: "Playwright DOM XSS & SPA interaction",
  },
  threat_types: {
    xss: "Cross-Site Scripting (XSS)",
    sqli: "SQL Injection",
    ssti: "Server-Side Template Injection",
    ssrf: "Server-Side Request Forgery",
    path_traversal: "Path Traversal",
    lfi: "Local File Inclusion",
    open_redirect: "Open Redirect",
    command_injection: "Command Injection",
    header_injection: "Header Injection",
    prototype_pollution: "Prototype Pollution",
    xxe: "XML External Entity (XXE)",
    nosql_injection: "NoSQL Injection (Mongo-style)",
    insecure_deserialization: "Insecure deserialization (expert)",
    http_smuggling: "HTTP request smuggling (expert)",
    csrf: "Cross-Site Request Forgery",
    idor: "IDOR / BOLA",
    cors: "CORS misconfiguration",
    jwt: "JWT / API token issues",
    graphql_abuse: "GraphQL introspection, batching, depth",
  },
  methodology_phases: DEFAULT_METHODOLOGY_PHASES,
};

export const DEFAULT_THREAT_KEYS = [
  "xss",
  "sqli",
  "ssti",
  "ssrf",
  "path_traversal",
  "lfi",
  "open_redirect",
  "csrf",
  "cors",
  "idor",
] as const;

export function buildInitialThreats(
  threatTypes: Record<string, string>
): Record<string, boolean> {
  const initial: Record<string, boolean> = {};
  for (const key of Object.keys(threatTypes)) {
    initial[key] = (DEFAULT_THREAT_KEYS as readonly string[]).includes(key);
  }
  return initial;
}
