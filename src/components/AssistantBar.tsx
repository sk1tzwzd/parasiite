"use client";

import { useState } from "react";
import { Send, Loader2, Sparkles, X } from "lucide-react";
import { AI_NAME } from "@/lib/site";

interface Msg {
  role: "user" | "assistant";
  content: string;
}

export function AssistantBar() {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<Msg[]>([]);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function send() {
    const content = input.trim();
    if (!content || loading) return;
    setError(null);
    setOpen(true);
    const next = [...messages, { role: "user" as const, content }];
    setMessages(next);
    setInput("");
    setLoading(true);
    try {
      const res = await fetch("/api/assistant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ messages: next }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Assistant failed.");
      setMessages((m) => [...m, { role: "assistant", content: data.reply }]);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="mx-auto max-w-4xl">
      {open && (messages.length > 0 || loading || error) && (
        <div className="card mb-2 max-h-72 space-y-2 overflow-y-auto p-3">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold text-[var(--accent)]">
              <Sparkles size={13} /> {AI_NAME}
            </span>
            <button type="button" onClick={() => setOpen(false)} className="btn-ghost btn-sm !p-1" aria-label="Close">
              <X size={15} />
            </button>
          </div>
          {messages.map((m, i) => (
            <div key={i} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
              <div
                className={`max-w-[85%] whitespace-pre-wrap rounded-xl px-3 py-2 text-sm ${
                  m.role === "user"
                    ? "bg-[var(--accent)] text-[var(--accent-fg)]"
                    : "bg-[var(--surface-2)] text-[var(--foreground)]"
                }`}
              >
                {m.content}
              </div>
            </div>
          ))}
          {loading && (
            <div className="flex items-center gap-2 text-sm text-[var(--muted)]">
              <Loader2 size={14} className="animate-spin" /> Thinking…
            </div>
          )}
          {error && <p className="text-sm text-[var(--danger)]">{error}</p>}
        </div>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          send();
        }}
        className="flex items-center gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5"
      >
        <Sparkles size={16} className="shrink-0 text-[var(--accent)]" />
        <span className="hidden shrink-0 text-xs font-medium text-[var(--muted)] sm:inline">{AI_NAME}</span>
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder={`Ask ${AI_NAME} about your security posture, findings or scans…`}
          className="flex-1 !border-0 !bg-transparent px-2 py-1.5 text-sm focus:!shadow-none"
        />
        <button
          type="submit"
          disabled={loading || !input.trim()}
          className="btn-primary h-8 w-8 shrink-0 !p-0"
          aria-label="Send"
        >
          <Send size={14} />
        </button>
      </form>
    </div>
  );
}
