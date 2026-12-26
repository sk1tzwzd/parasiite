import type { ReactNode } from "react";
import type { ArticleBlock } from "@/lib/seo/types";
import { slugify } from "@/lib/seo/text";

function inline(value: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  const pattern = /\[([^\]]{1,160})\]\((https?:\/\/[^)\s]{1,500}|\/[^)\s]{0,500})\)/g;
  let last = 0;
  let match: RegExpExecArray | null;
  let index = 0;
  while ((match = pattern.exec(value))) {
    if (match.index > last) nodes.push(value.slice(last, match.index));
    const href = match[2]!;
    const external = href.startsWith("http");
    nodes.push(
      <a
        key={`inline-${index}`}
        href={href}
        className="text-[var(--accent)] underline decoration-[color-mix(in_srgb,var(--accent)_35%,transparent)] underline-offset-3 hover:text-[var(--accent-hover)]"
        {...(external ? { rel: "noopener noreferrer" } : {})}
      >
        {match[1]}
      </a>
    );
    last = match.index + match[0].length;
    index += 1;
  }
  if (last < value.length) nodes.push(value.slice(last));
  return nodes.length ? nodes : [value];
}

function Block({ block, headingIds }: { block: ArticleBlock; headingIds: Map<string, number> }) {
  if (block.type === "heading") {
    const base = slugify(block.text, 80) || "section";
    const count = headingIds.get(base) ?? 0;
    headingIds.set(base, count + 1);
    const id = count === 0 ? base : `${base}-${count + 1}`;
    if (block.level === 3) {
      return (
        <h3 id={id} className="mt-8 scroll-mt-28 text-lg font-semibold tracking-tight">
          {block.text}
        </h3>
      );
    }
    return (
      <h2 id={id} className="mt-11 scroll-mt-28 text-2xl font-semibold tracking-tight md:text-3xl">
        {block.text}
      </h2>
    );
  }
  if (block.type === "paragraph") {
    return <p className="mt-4 text-[15px] leading-7 text-[var(--foreground-2)]">{inline(block.text)}</p>;
  }
  if (block.type === "list") {
    const Tag = block.ordered ? "ol" : "ul";
    return (
      <Tag className={`mt-5 space-y-2 pl-5 text-[15px] leading-7 text-[var(--foreground-2)] ${block.ordered ? "list-decimal" : "list-disc"}`}>
        {block.items.map((item, index) => (
          <li key={`${index}-${item.slice(0, 24)}`}>{inline(item)}</li>
        ))}
      </Tag>
    );
  }
  if (block.type === "callout") {
    return (
      <aside
        className={`mt-6 rounded-lg border p-5 ${block.tone === "warning" ? "border-[color-mix(in_srgb,var(--warning)_35%,transparent)] bg-[var(--warning-soft)]" : "border-[color-mix(in_srgb,var(--accent)_25%,transparent)] bg-[var(--accent-soft)]"}`}
      >
        <p className="text-sm font-semibold">{block.title}</p>
        <p className="mt-2 text-sm leading-6 text-[var(--foreground-2)]">{inline(block.text)}</p>
      </aside>
    );
  }
  if (block.type === "table") {
    return (
      <div className="mt-6 overflow-x-auto rounded-lg border">
        <table className="w-full min-w-[560px] text-left text-sm">
          {block.caption ? <caption className="border-b bg-[var(--surface-2)] px-4 py-2 text-left text-xs text-[var(--muted)]">{block.caption}</caption> : null}
          <thead className="bg-[var(--surface-2)]">
            <tr>
              {block.headers.map((header) => (
                <th key={header} scope="col" className="border-b px-4 py-2.5 font-medium">{header}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {block.rows.map((row, rowIndex) => (
              <tr key={rowIndex} className="border-b last:border-0">
                {row.map((cell, cellIndex) => (
                  <td key={cellIndex} className="px-4 py-3 align-top text-[var(--foreground-2)]">{inline(cell)}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  return (
    <blockquote className="mt-7 border-l-2 border-[var(--accent)] pl-5 text-base leading-7 text-[var(--foreground-2)]">
      <p>“{inline(block.text)}”</p>
      {block.attribution ? <footer className="mt-2 text-xs text-[var(--muted)]">— {block.attribution}</footer> : null}
    </blockquote>
  );
}

export function ArticleBody({ blocks }: { blocks: ArticleBlock[] }) {
  const headingIds = new Map<string, number>();
  return (
    <div className="article-body">
      {blocks.map((block, index) => (
        <Block key={`${block.type}-${index}`} block={block} headingIds={headingIds} />
      ))}
    </div>
  );
}
