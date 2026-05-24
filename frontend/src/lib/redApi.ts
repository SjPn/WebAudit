import { API_BASE } from "@/lib/api";

const RED = `${API_BASE}/api/v1/red`;

export interface RedEngagement {
  id: string;
  target: string;
  status: string;
  mode?: string;
  scan_id?: string | null;
  final_report?: string | null;
  turns?: number;
  transcript?: string[];
  error?: string | null;
  created_at?: string;
}

export interface RedModuleGroup {
  id: string;
  title: string;
  items: { id: string; title: string; route: string; hint?: string }[];
}

export const redApi = {
  health: () => fetch(`${RED}/health`).then((r) => r.json()),
  modules: (): Promise<{ groups: RedModuleGroup[] }> =>
    fetch(`${RED}/modules`).then((r) => r.json()),
  disclaimer: () => fetch(`${RED}/disclaimer`).then((r) => r.json()),
  listEngagements: (): Promise<RedEngagement[]> => fetch(`${RED}/engagements`).then((r) => r.json()),
  getEngagement: (id: string): Promise<RedEngagement> =>
    fetch(`${RED}/engagements/${id}`).then((r) => r.json()),
  startEngagement: (body: {
    target: string;
    objective?: string;
    authorization_text?: string;
  }) =>
    fetch(`${RED}/engagements`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then(async (r) => {
      if (!r.ok) throw new Error(await r.text());
      return r.json();
    }),
  startAutonomous: (body: {
    target: string;
    objective?: string;
    authorization_text?: string;
    scan_preset?: "quick" | "full" | "red";
  }) =>
    fetch(`${RED}/engagements/autonomous`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }).then(async (r) => {
      if (!r.ok) throw new Error(await r.text());
      return r.json();
    }),
};
