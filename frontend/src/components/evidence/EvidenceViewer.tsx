import { FileCode2 } from "lucide-react";
import { Component, Suspense, lazy } from "react";
import type { ReactNode } from "react";
import type { EvidenceItem } from "../../design/types";

const LazyMonacoPane = lazy(() =>
  import("./MonacoPane").then((mod) => ({ default: mod.MonacoPane })),
);

function inferMonacoLanguage(refPath: string): string {
  const lower = refPath.toLowerCase();
  if (lower.endsWith(".py")) return "python";
  if (lower.endsWith(".java")) return "java";
  if (lower.endsWith(".ts") || lower.endsWith(".tsx")) return "typescript";
  if (lower.endsWith(".js") || lower.endsWith(".jsx")) return "javascript";
  if (lower.endsWith(".yaml") || lower.endsWith(".yml")) return "yaml";
  if (lower.endsWith(".json")) return "json";
  if (lower.endsWith(".xml") || lower.endsWith(".drawio")) return "xml";
  return "plaintext";
}

function isJsdomEnvironment(): boolean {
  if (typeof navigator === "undefined") return true;
  return /jsdom/i.test(navigator.userAgent);
}

class MonacoErrorBoundary extends Component<
  { fallback: ReactNode; children: ReactNode },
  { failed: boolean }
> {
  constructor(props: { fallback: ReactNode; children: ReactNode }) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  override render() {
    if (this.state.failed) return this.props.fallback;
    return this.props.children;
  }
}

function StaticCodeFallback({
  content,
  startLine,
  endLine,
}: {
  content: string;
  startLine?: number;
  endLine?: number;
}) {
  const lines = content.split(/\r?\n/);
  const baseLine = startLine ?? 1;
  return (
    <pre
      data-testid="evidence-code-fallback"
      className="tmp-mono-tabular m-0 max-h-64 overflow-auto bg-surface-subtle p-2 text-xs text-ink"
    >
      {lines.map((lineText, idx) => {
        const lineNum = baseLine + idx;
        const highlighted =
          startLine !== undefined &&
          lineNum >= startLine &&
          lineNum <= (endLine ?? startLine);
        return (
          <div
            key={`${String(idx)}-${lineText.slice(0, 12)}`}
            data-highlighted={highlighted ? "true" : "false"}
            className={`flex gap-3 px-1.5 py-0.5 ${highlighted ? "tmp-evidence-highlight" : ""}`}
          >
            <span className="select-none text-ink-2">{String(lineNum).padStart(3, " ")}</span>
            <code className="whitespace-pre-wrap break-all">{lineText}</code>
          </div>
        );
      })}
    </pre>
  );
}

/**
 * Read-only code/artifact evidence viewer backed by local Monaco editor in browsers
 * and line-numbered accessible code rendering under headless jsdom/fallback.
 */
export function EvidenceViewer({
  evidence,
  emptyMessage = "Select an evidence chip or queue item to inspect source lines or artifact metadata.",
}: {
  evidence: EvidenceItem | null;
  emptyMessage?: string;
}) {
  if (!evidence) {
    return (
      <div
        data-testid="evidence-viewer"
        className="rounded-[var(--radius-control)] border border-rule bg-surface-subtle p-3 text-xs text-ink-2"
      >
        {emptyMessage}
      </div>
    );
  }

  const startLine = evidence.range?.start_line;
  const endLine = evidence.range?.end_line;
  const rangeLabel =
    startLine !== undefined
      ? `lines ${String(startLine)}${endLine !== undefined ? `–${String(endLine)}` : ""}`
      : evidence.range?.element_id
        ? `element ${evidence.range.element_id}`
        : evidence.range?.page !== undefined
          ? `page ${String(evidence.range.page)}`
          : "excerpt";

  const content =
    evidence.excerpt ??
    `// Evidence pointer: ${evidence.ref} (${rangeLabel})\n// Verified excerpt unavailable in offline payload.`;
  const themeMode: "light" | "dark" =
    typeof document !== "undefined" && document.documentElement.dataset["theme"] === "dark"
      ? "dark"
      : "light";
  const fallback = <StaticCodeFallback content={content} startLine={startLine} endLine={endLine} />;

  return (
    <div
      data-testid="evidence-viewer"
      className="flex flex-col overflow-hidden rounded-[var(--radius-control)] border border-rule bg-surface"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule bg-surface-subtle px-3 py-1.5 text-xs">
        <div className="flex items-center gap-1.5 font-medium text-ink">
          <FileCode2 size={14} aria-hidden="true" />
          <span className="tmp-mono-tabular break-all">{evidence.ref}</span>
        </div>
        <span className="tmp-mono-tabular text-ink-2">{rangeLabel}</span>
      </div>

      {isJsdomEnvironment() ? (
        fallback
      ) : (
        <MonacoErrorBoundary fallback={fallback}>
          <Suspense fallback={fallback}>
            <LazyMonacoPane
              value={content}
              language={inferMonacoLanguage(evidence.ref)}
              startLine={startLine}
              endLine={endLine}
              themeMode={themeMode}
            />
          </Suspense>
        </MonacoErrorBoundary>
      )}
    </div>
  );
}
