import * as monaco from "monaco-editor";
import { useEffect, useRef } from "react";

const globalScope = globalThis as typeof globalThis & {
  MonacoEnvironment?: { getWorker: () => Worker };
};
if (!globalScope.MonacoEnvironment && typeof Worker !== "undefined") {
  globalScope.MonacoEnvironment = {
    getWorker: () =>
      new Worker(new URL("monaco-editor/editor/editor.worker.js", import.meta.url), {
        type: "module",
      }),
  };
}

export function MonacoPane({
  value,
  language,
  startLine,
  endLine,
  themeMode,
}: {
  value: string;
  language: string;
  startLine?: number;
  endLine?: number;
  themeMode: "light" | "dark";
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const editorRef = useRef<monaco.editor.IStandaloneCodeEditor | null>(null);
  const decorationsRef = useRef<monaco.editor.IEditorDecorationsCollection | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const editor = monaco.editor.create(el, {
      value,
      language,
      theme: themeMode === "dark" ? "vs-dark" : "vs",
      readOnly: true,
      domReadOnly: true,
      minimap: { enabled: false },
      lineNumbers: "on",
      scrollBeyondLastLine: false,
      wordWrap: "on",
      renderLineHighlight: "none",
      automaticLayout: true,
    });
    editorRef.current = editor;
    return () => {
      decorationsRef.current?.clear();
      decorationsRef.current = null;
      editor.dispose();
      editorRef.current = null;
    };
    // Initial mount uses current props; subsequent updates sync cleanly below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const editor = editorRef.current;
    if (!editor) return;
    const model = editor.getModel();
    if (model) {
      if (model.getValue() !== value) {
        model.setValue(value);
      }
      monaco.editor.setModelLanguage(model, language);
    }
    monaco.editor.setTheme(themeMode === "dark" ? "vs-dark" : "vs");
    decorationsRef.current?.clear();
    if (startLine !== undefined) {
      const from = Math.max(1, startLine);
      const to = Math.max(from, endLine ?? from);
      decorationsRef.current = editor.createDecorationsCollection([
        {
          range: new monaco.Range(from, 1, to, 1),
          options: {
            isWholeLine: true,
            className: "tmp-evidence-highlight",
          },
        },
      ]);
      editor.revealLineInCenter(from);
    }
  }, [value, language, startLine, endLine, themeMode]);

  return <div ref={containerRef} className="h-64 w-full" aria-label="Read-only evidence code viewer" />;
}
