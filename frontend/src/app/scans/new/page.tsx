"use client";

import { NewScanForm } from "@/components/scan/NewScanForm";
import { OnboardingBanner } from "@/components/scan/OnboardingBanner";
import { PageHeader } from "@/components/ui/PageHeader";

export default function NewScanPage() {
  return (
    <div className="animate-fade-in">
      <PageHeader
        title="Новый скан"
        description="Три шага: адрес → тип проверки → запуск. Расширенные настройки — по желанию."
      />
      <OnboardingBanner />
      <NewScanForm />
    </div>
  );
}
