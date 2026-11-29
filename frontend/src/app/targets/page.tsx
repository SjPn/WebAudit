"use client";

import { useCallback, useEffect, useState } from "react";
import { Trash2, RefreshCw } from "lucide-react";
import { PageHeader } from "@/components/ui/PageHeader";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/Alert";
import { api, type Target } from "@/lib/api";

export default function TargetsPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const [authorizedOnly, setAuthorizedOnly] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const load = useCallback(() => {
    setError(null);
    return api
      .listTargets({ authorized_only: authorizedOnly })
      .then(setTargets)
      .catch((e) => setError(e instanceof Error ? e.message : "Не удалось загрузить цели"))
      .finally(() => setLoading(false));
  }, [authorizedOnly]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  async function handleBulkCleanup() {
    setBusy(true);
    setMessage(null);
    try {
      const res = await api.bulkDeleteTargets({
        unauthorized_only: true,
        without_scans_only: true,
      });
      setMessage(`Удалено: ${res.deleted}, пропущено (есть сканы): ${res.skipped}`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Ошибка удаления");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Цели"
        description="Разрешённые цели для сканов. Удалите тестовый мусор (неавторизованные без сканов)."
      />

      <div className="glass-card p-4 mb-6 flex flex-wrap gap-3 items-center">
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input
            type="checkbox"
            checked={authorizedOnly}
            onChange={(e) => setAuthorizedOnly(e.target.checked)}
          />
          Только авторизованные
        </label>
        <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
          <RefreshCw className="h-4 w-4 mr-1" />
          Обновить
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => void handleBulkCleanup()}
          disabled={busy}
          className="text-amber-300 border-amber-500/40"
        >
          <Trash2 className="h-4 w-4 mr-1" />
          Удалить неавторизованные (без сканов)
        </Button>
      </div>

      {error && <Alert variant="error">{error}</Alert>}
      {message && <Alert variant="success">{message}</Alert>}

      {loading ? (
        <p className="text-muted-foreground text-sm">Загрузка…</p>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-border/60">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-muted-foreground">
                <th className="p-2">Домен</th>
                <th className="p-2">URL</th>
                <th className="p-2">Auth</th>
                <th className="p-2">Создан</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr key={t.id} className="border-b border-border/40 hover:bg-muted/20">
                  <td className="p-2 font-mono text-xs">{t.domain}</td>
                  <td className="p-2 text-xs break-all max-w-md">{t.base_url}</td>
                  <td className="p-2">
                    {t.authorized ? (
                      <span className="text-green-400 text-xs">yes</span>
                    ) : (
                      <span className="text-amber-400 text-xs">no</span>
                    )}
                  </td>
                  <td className="p-2 text-xs text-muted-foreground">
                    {new Date(t.created_at).toLocaleDateString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {targets.length === 0 && (
            <p className="text-center py-8 text-muted-foreground text-sm">Нет целей</p>
          )}
        </div>
      )}
    </div>
  );
}
