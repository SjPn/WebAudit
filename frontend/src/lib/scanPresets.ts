/** One-click scan configuration presets for better UX. */

export type ScanPresetId = "quick" | "full" | "waf_safe" | "red";

export interface ScanPreset {
  id: ScanPresetId;
  title: string;
  description: string;
  modules: Partial<Record<string, boolean>>;
  threats?: string[];
  methodologyAll?: boolean;
  confirmedOnly?: boolean;
}

export const SCAN_PRESETS: ScanPreset[] = [
  {
    id: "quick",
    title: "Quick check",
    description: "Crawl, headers, policy, light fuzz — ~5–15 min",
    modules: {
      recon: true,
      waf_detect: true,
      crawl: true,
      secrets: true,
      security: true,
      policy: true,
      api_checks: false,
      extended: false,
      active: false,
      fuzz: true,
      browser: false,
      dir_discovery: false,
      safe_mode: true,
      confirmed_only: false,
    },
    threats: ["xss", "sqli", "open_redirect", "csrf", "cors"],
    methodologyAll: true,
  },
  {
    id: "full",
    title: "Full audit",
    description: "All modules and threat types — thorough, slower",
    modules: {
      recon: true,
      dir_discovery: true,
      waf_detect: true,
      crawl: true,
      secrets: true,
      security: true,
      policy: true,
      api_checks: true,
      extended: true,
      active: true,
      fuzz: true,
      browser: false,
      safe_mode: true,
      confirmed_only: false,
    },
    methodologyAll: true,
  },
  {
    id: "waf_safe",
    title: "WAF / CDN target",
    description: "Detect WAF, verify findings, fewer false positives",
    modules: {
      recon: true,
      waf_detect: true,
      crawl: true,
      security: true,
      policy: true,
      fuzz: true,
      active: false,
      secrets: true,
      api_checks: true,
      extended: true,
      dir_discovery: true,
      browser: false,
      safe_mode: true,
      confirmed_only: true,
    },
    threats: ["xss", "sqli", "ssrf", "path_traversal", "idor", "cors"],
    methodologyAll: true,
    confirmedOnly: true,
  },
  {
    id: "red",
    title: "Red team DAST",
    description: "Xalgorix + CyberStrike: OOB, Nuclei, full methodology, active + browser",
    modules: {
      recon: true,
      dir_discovery: true,
      waf_detect: true,
      crawl: true,
      secrets: true,
      security: true,
      policy: true,
      api_checks: true,
      extended: true,
      active: true,
      fuzz: true,
      browser: true,
      safe_mode: true,
      confirmed_only: false,
      auth_enabled: false,
    },
    methodologyAll: true,
  },
];
