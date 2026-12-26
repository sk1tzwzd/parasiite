"use client";

import { Printer } from "lucide-react";

export function PrintButton() {
  return (
    <button
      type="button"
      onClick={() => window.print()}
      className="no-print btn-primary"
    >
      <Printer size={15} /> Print / Save as PDF
    </button>
  );
}
