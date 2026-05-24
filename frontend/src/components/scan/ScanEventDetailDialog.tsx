"use client";

import type { ScanEvent } from "@/lib/api";
import { ScanEventDetailContent } from "@/components/scan/ScanEventDetailContent";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

interface Props {
  event: ScanEvent | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function ScanEventDetailDialog({ event, open, onOpenChange }: Props) {
  if (!event) return null;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl max-h-[92vh] overflow-y-auto p-6">
        <DialogHeader>
          <DialogTitle className="sr-only">Детали события скана</DialogTitle>
        </DialogHeader>
        <ScanEventDetailContent event={event} />
      </DialogContent>
    </Dialog>
  );
}
