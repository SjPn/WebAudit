"use client";

import { useEffect, useState } from "react";
import { api, type Target } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/PageHeader";

export default function TargetsPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const load = () => {
    api.listTargets().then(setTargets).catch((e) => setError(e.message));
  };

  useEffect(() => {
    load();
  }, []);

  const addTarget = async () => {
    setError(null);
    setLoading(true);
    try {
      await api.createTarget(url.trim());
      setUrl("");
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to add target");
    } finally {
      setLoading(false);
    }
  };

  const acknowledge = async (id: string) => {
    const text = prompt(
      "Authorization statement (min 20 chars): I have written permission to test this target."
    );
    if (!text || text.length < 20) return;
    await api.acknowledgeTarget(id, text);
    load();
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6 p-4">
      <PageHeader
        title="Targets"
        description="Allowlist целей. Добавь URL и подтверди authorization (мин. 20 символов) перед сканом."
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Add target</CardTitle>
        </CardHeader>
        <CardContent className="flex gap-2">
          <input
            className="flex-1 rounded-md border border-border bg-background px-3 py-2 text-sm"
            placeholder="https://example.com"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
          <Button onClick={addTarget} disabled={loading || url.length < 8}>
            Add
          </Button>
        </CardContent>
      </Card>

      {error ? <p className="text-sm text-destructive">{error}</p> : null}

      <ul className="space-y-3">
        {targets.map((t) => (
          <li key={t.id} className="rounded-lg border border-border p-4">
            <div className="flex justify-between gap-4 items-start">
              <div>
                <p className="font-medium">{t.domain}</p>
                <p className="text-sm text-muted-foreground break-all">{t.base_url}</p>
                <p className="text-xs mt-1">
                  {t.authorized ? (
                    <span className="text-green-500">Authorized</span>
                  ) : (
                    <span className="text-amber-500">Not authorized</span>
                  )}
                </p>
              </div>
              {!t.authorized ? (
                <Button size="sm" variant="outline" onClick={() => acknowledge(t.id)}>
                  Acknowledge
                </Button>
              ) : null}
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
