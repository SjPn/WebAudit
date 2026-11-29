import type { Finding } from "@/lib/api";

export type VulnLink = {
  label: string;
  href: string;
  group: "docs" | "poc" | "exploits";
};

type VulnMeta = {
  cwe?: string;
  owasp?: string;
  docs: VulnLink[];
  poc: VulnLink[];
};

const GITHUB_CODE_POC = (q: string) =>
  `https://github.com/search?q=${encodeURIComponent(q)}&type=code`;

const EXPLOIT_DB = (q: string) =>
  `https://www.exploit-db.com/search?cve=&q=${encodeURIComponent(q)}`;

const CATALOG: Record<string, VulnMeta> = {
  xss: {
    cwe: "CWE-79",
    owasp: "A03:2021",
    docs: [
      { label: "OWASP XSS", href: "https://owasp.org/www-community/attacks/xss/", group: "docs" },
      { label: "PortSwigger XSS", href: "https://portswigger.net/web-security/cross-site-scripting", group: "docs" },
      { label: "CWE-79", href: "https://cwe.mitre.org/data/definitions/79.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — XSS",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XSS%20Injection",
        group: "poc",
      },
      { label: "HackTricks — XSS", href: "https://book.hacktricks.xyz/pentesting-web/xss-cross-site-scripting", group: "poc" },
    ],
  },
  sqli: {
    cwe: "CWE-89",
    docs: [
      { label: "OWASP SQL Injection", href: "https://owasp.org/www-community/attacks/SQL_Injection", group: "docs" },
      { label: "PortSwigger SQLi", href: "https://portswigger.net/web-security/sql-injection", group: "docs" },
      { label: "CWE-89", href: "https://cwe.mitre.org/data/definitions/89.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — SQLi",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection",
        group: "poc",
      },
      { label: "SQLMap", href: "https://github.com/sqlmapproject/sqlmap", group: "poc" },
    ],
  },
  ssti: {
    cwe: "CWE-94",
    docs: [
      { label: "PortSwigger SSTI", href: "https://portswigger.net/web-security/server-side-template-injection", group: "docs" },
      { label: "CWE-94", href: "https://cwe.mitre.org/data/definitions/94.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — SSTI",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection",
        group: "poc",
      },
    ],
  },
  ssrf: {
    cwe: "CWE-918",
    docs: [
      { label: "OWASP SSRF", href: "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery", group: "docs" },
      { label: "PortSwigger SSRF", href: "https://portswigger.net/web-security/ssrf", group: "docs" },
      { label: "CWE-918", href: "https://cwe.mitre.org/data/definitions/918.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — SSRF",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Request%20Forgery",
        group: "poc",
      },
    ],
  },
  path_traversal: {
    cwe: "CWE-22",
    docs: [
      { label: "OWASP Path Traversal", href: "https://owasp.org/www-community/attacks/Path_Traversal", group: "docs" },
      { label: "PortSwigger directory traversal", href: "https://portswigger.net/web-security/file-path-traversal", group: "docs" },
      { label: "CWE-22", href: "https://cwe.mitre.org/data/definitions/22.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — LFI/Traversal",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/File%20Inclusion",
        group: "poc",
      },
    ],
  },
  lfi: {
    cwe: "CWE-98",
    docs: [
      { label: "OWASP LFI", href: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/11.1-Testing_for_Local_File_Inclusion", group: "docs" },
      { label: "CWE-98", href: "https://cwe.mitre.org/data/definitions/98.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — File Inclusion",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/File%20Inclusion",
        group: "poc",
      },
    ],
  },
  open_redirect: {
    cwe: "CWE-601",
    docs: [
      { label: "OWASP Unvalidated Redirects", href: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/04-Testing_for_Client-side_URL_Redirect", group: "docs" },
      { label: "CWE-601", href: "https://cwe.mitre.org/data/definitions/601.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — Open Redirect",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Open%20Redirect",
        group: "poc",
      },
    ],
  },
  command_injection: {
    cwe: "CWE-78",
    docs: [
      { label: "OWASP Command Injection", href: "https://owasp.org/www-community/attacks/Command_Injection", group: "docs" },
      { label: "CWE-78", href: "https://cwe.mitre.org/data/definitions/78.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — Command Injection",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Command%20Injection",
        group: "poc",
      },
    ],
  },
  header_injection: {
    cwe: "CWE-113",
    docs: [
      { label: "OWASP HTTP Response Splitting", href: "https://owasp.org/www-community/attacks/HTTP_Response_Splitting", group: "docs" },
      { label: "CWE-113", href: "https://cwe.mitre.org/data/definitions/113.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — CRLF",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CRLF%20Injection",
        group: "poc",
      },
    ],
  },
  prototype_pollution: {
    cwe: "CWE-1321",
    docs: [
      { label: "PortSwigger prototype pollution", href: "https://portswigger.net/web-security/prototype-pollution", group: "docs" },
      { label: "CWE-1321", href: "https://cwe.mitre.org/data/definitions/1321.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — Prototype Pollution",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Prototype%20Pollution",
        group: "poc",
      },
    ],
  },
  xxe: {
    cwe: "CWE-611",
    docs: [
      { label: "OWASP XXE", href: "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing", group: "docs" },
      { label: "PortSwigger XXE", href: "https://portswigger.net/web-security/xxe", group: "docs" },
      { label: "CWE-611", href: "https://cwe.mitre.org/data/definitions/611.html", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — XXE",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection",
        group: "poc",
      },
    ],
  },
  "hardcoded-secret": {
    docs: [
      { label: "OWASP Secrets Management", href: "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password", group: "docs" },
      { label: "CWE-798", href: "https://cwe.mitre.org/data/definitions/798.html", group: "docs" },
    ],
    poc: [
      { label: "TruffleHog", href: "https://github.com/trufflesecurity/trufflehog", group: "poc" },
      { label: "Gitleaks", href: "https://github.com/gitleaks/gitleaks", group: "poc" },
    ],
  },
  "env-exposure": {
    docs: [
      { label: "OWASP — Exposed .env", href: "https://owasp.org/www-project-web-security-testing-guide/", group: "docs" },
    ],
    poc: [{ label: "PayloadsAllTheThings — Discovery", href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Discovery", group: "poc" }],
  },
  "git-exposure": {
    docs: [{ label: "OWASP — Information exposure", href: "https://owasp.org/www-project-top-ten/", group: "docs" }],
    poc: [{ label: "GitTools", href: "https://github.com/internetwache/GitTools", group: "poc" }],
  },
  "robots-txt": {
    docs: [
      {
        label: "PortSwigger — Information disclosure",
        href: "https://portswigger.net/web-security/information-disclosure",
        group: "docs",
      },
      {
        label: "OWASP WSTG (index)",
        href: "https://owasp.org/www-project-web-security-testing-guide/",
        group: "docs",
      },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — Discovery",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Discovery",
        group: "poc",
      },
      { label: "GitHub search: robots.txt", href: GITHUB_CODE_POC("robots.txt Disallow admin"), group: "poc" },
    ],
  },
  "admin-panel": {
    docs: [{ label: "OWASP — Broken Access Control", href: "https://owasp.org/Top10/A01_2021-Broken_Access_Control/", group: "docs" }],
    poc: [],
  },
  csrf: {
    cwe: "CWE-352",
    docs: [
      { label: "OWASP CSRF", href: "https://owasp.org/www-community/attacks/csrf", group: "docs" },
      { label: "PortSwigger CSRF", href: "https://portswigger.net/web-security/csrf", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — CSRF",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/CSRF%20Injection",
        group: "poc",
      },
    ],
  },
  cors: {
    cwe: "CWE-942",
    docs: [
      { label: "PortSwigger CORS", href: "https://portswigger.net/web-security/cors", group: "docs" },
      { label: "CWE-942", href: "https://cwe.mitre.org/data/definitions/942.html", group: "docs" },
    ],
    poc: [],
  },
  idor: {
    cwe: "CWE-639",
    docs: [
      { label: "OWASP IDOR", href: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References", group: "docs" },
      { label: "CWE-639", href: "https://cwe.mitre.org/data/definitions/639.html", group: "docs" },
    ],
    poc: [],
  },
  jwt: {
    cwe: "CWE-347",
    docs: [
      { label: "OWASP JWT Cheat Sheet", href: "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html", group: "docs" },
      { label: "PortSwigger JWT", href: "https://portswigger.net/web-security/jwt", group: "docs" },
    ],
    poc: [{ label: "jwt_tool", href: "https://github.com/ticarpi/jwt_tool", group: "poc" }],
  },
  graphql_abuse: {
    docs: [
      { label: "OWASP GraphQL", href: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL", group: "docs" },
    ],
    poc: [{ label: "GraphQLmap", href: "https://github.com/swisskyrepo/GraphQLmap", group: "poc" }],
  },
  nosql_injection: {
    cwe: "CWE-943",
    docs: [
      { label: "OWASP NoSQL Injection", href: "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05.6-Testing_for_NoSQL_Injection", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — NoSQL",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/NoSQL%20Injection",
        group: "poc",
      },
    ],
  },
  "security-headers": {
    docs: [
      { label: "OWASP Secure Headers", href: "https://owasp.org/www-project-secure-headers/", group: "docs" },
    ],
    poc: [],
  },
  "weak-credentials": {
    cwe: "CWE-521",
    docs: [
      { label: "OWASP Broken Authentication", href: "https://owasp.org/www-project-top-ten/2017/A2_2017-Broken_Authentication", group: "docs" },
      { label: "CWE-521", href: "https://cwe.mitre.org/data/definitions/521.html", group: "docs" },
    ],
    poc: [],
  },
  "file-upload": {
    cwe: "CWE-434",
    docs: [
      { label: "OWASP Unrestricted Upload", href: "https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload", group: "docs" },
      { label: "PortSwigger File upload", href: "https://portswigger.net/web-security/file-upload", group: "docs" },
    ],
    poc: [
      {
        label: "PayloadsAllTheThings — Upload",
        href: "https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Upload%20Inclusion",
        group: "poc",
      },
    ],
  },
  "database-exposure": {
    docs: [
      { label: "OWASP Security Misconfiguration", href: "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/", group: "docs" },
    ],
    poc: [],
  },
  clickjacking: {
    cwe: "CWE-1021",
    docs: [
      { label: "PortSwigger Clickjacking", href: "https://portswigger.net/web-security/clickjacking", group: "docs" },
    ],
    poc: [],
  },
};

const DEFAULT_META: VulnMeta = {
  docs: [{ label: "OWASP WSTG", href: "https://owasp.org/www-project-web-security-testing-guide/", group: "docs" }],
  poc: [],
};

function normalizeCategory(category: string): string {
  return category.toLowerCase().replace(/\s+/g, "_");
}

function githubExploitLinks(category: string): VulnLink[] {
  const q = category.replace(/_/g, " ");
  return [
    { label: `GitHub — ${q} PoC code`, href: GITHUB_CODE_POC(`${q} poc`), group: "exploits" },
    { label: `Exploit-DB — ${q}`, href: EXPLOIT_DB(q), group: "exploits" },
  ];
}

/** Up to 3 reference links for optional «Справка» block (no GitHub search spam). */
export function primaryReferenceLinks(finding: Finding): VulnLink[] {
  const refs = getVulnReferences(finding);
  return [...refs.docs.slice(0, 2), ...refs.poc.slice(0, 1)];
}

function parseEvidence(finding: Finding): {
  url?: string;
  method?: string;
  parameter?: string;
  payload?: string;
} {
  const ev = finding.evidence ?? {};
  const url = typeof ev.url === "string" ? ev.url : undefined;
  const parameter = typeof ev.parameter === "string" ? ev.parameter : undefined;
  const payload = typeof ev.payload === "string" ? ev.payload : undefined;
  let method = "GET";
  if (finding.reproduction_steps[0]) {
    const m = finding.reproduction_steps[0].match(/^(GET|POST|PUT|PATCH|DELETE)\s+/i);
    if (m) method = m[1].toUpperCase();
  }
  return { url, method, parameter, payload };
}

export function buildCurlPoc(finding: Finding): string | null {
  const { url, method, parameter, payload } = parseEvidence(finding);
  if (!url || !parameter || payload === undefined) return null;

  const escaped = payload.replace(/'/g, "'\\''");
  if (method === "GET") {
    try {
      const u = new URL(url);
      u.searchParams.set(parameter, payload);
      return `curl -i '${u.toString()}'`;
    } catch {
      return `curl -i '${url}'`;
    }
  }
  return `curl -i -X ${method} '${url}' -d '${parameter}=${escaped}'`;
}

export function getVulnReferences(finding: Finding): {
  docs: VulnLink[];
  poc: VulnLink[];
  exploits: VulnLink[];
  curlPoc: string | null;
} {
  const key = normalizeCategory(finding.category);
  const meta = CATALOG[key] ?? DEFAULT_META;
  const exploits = githubExploitLinks(key);

  return {
    docs: meta.docs.map((l) => ({ ...l, group: "docs" as const })),
    poc: meta.poc.map((l) => ({ ...l, group: "poc" as const })),
    exploits,
    curlPoc: buildCurlPoc(finding),
  };
}
