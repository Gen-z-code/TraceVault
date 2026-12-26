import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

/** Markdown renderer: no raw HTML (react-markdown default), links rendered as inert text, images never fetched. */
export function SafeMarkdown({ text }: { text: string }) {
  if (!text.trim()) return <p className="text-muted">Nothing to preview.</p>;
  return (
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      skipHtml
      components={{
        a: ({ children, href }) => (
          <span className="text-cyan underline decoration-dotted" title={`Link (not opened): ${href ?? ""}`}>
            {children}
          </span>
        ),
        img: ({ alt, src }) => (
          <span className="inline-block rounded border border-dashed border-line px-1.5 text-[11px] text-muted" title={typeof src === "string" ? src : ""}>
            [image not loaded{alt ? `: ${alt}` : ""}]
          </span>
        ),
      }}
    >
      {text}
    </ReactMarkdown>
  );
}
