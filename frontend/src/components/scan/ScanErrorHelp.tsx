"use client";

import { Alert } from "@/components/ui/Alert";

const HINTS: Record<string, string> = {
  HTTP_VERIFY_TLS: "Установите HTTP_VERIFY_TLS=false в .env для лаб с просроченным TLS (demo.testfire.net).",
  connection: "Проверьте URL, VPN и доступность сайта с этой машины (curl).",
  preflight: "Цель недоступна до старта модулей — сеть или TLS.",
};

export function ScanErrorHelp({ message }: { message: string }) {
  const low = message.toLowerCase();
  const hints = Object.entries(HINTS).filter(([k]) => low.includes(k.toLowerCase()) || low.includes("tls") || low.includes("connect"));

  return (
    <Alert variant="error" className="space-y-2">
      <p><strong>Скан завершился с ошибкой</strong></p>
      <p className="text-sm">{message}</p>
      {hints.length > 0 && (
        <ul className="text-xs text-muted-foreground list-disc pl-4 space-y-1">
          {hints.map(([k, v]) => (
            <li key={k}>{v}</li>
          ))}
        </ul>
      )}
      <p className="text-xs text-muted-foreground">
        Подробнее: docs/TROUBLESHOOTING.md · docs/BENCHMARK_VALIDATION.md
      </p>
    </Alert>
  );
}
