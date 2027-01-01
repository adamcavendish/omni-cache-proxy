import { useEffect, useRef, useState, type ReactNode } from "react";
import { Check, Copy, Download, X } from "lucide-react";
import { useText } from "./i18n";

export function Modal({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null),
    t = useText();
  useEffect(() => {
    const dialog = ref.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={(event) => {
        event.preventDefault();
        close();
      }}
    >
      <div className="spread">
        <h2>{title}</h2>
        <button className="icon" aria-label={t("Close", "关闭")} onClick={close}>
          <X />
        </button>
      </div>
      {children}
    </dialog>
  );
}

export function Code({
  code,
  title,
  file,
  address,
}: {
  code: string;
  title: string;
  file?: string;
  address?: boolean;
}) {
  const t = useText();
  const [copied, set] = useState<{ code: string; status: string }>();
  const result = copied?.code === code ? copied.status : "";
  const area = useRef<HTMLPreElement>(null);

  useEffect(() => {
    if (result) {
      const timer = setTimeout(() => set(undefined), 2500);
      return () => clearTimeout(timer);
    }
  }, [result]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(code);
      set({ code, status: "ok" });
    } catch {
      if (area.current) window.getSelection()?.selectAllChildren(area.current);
      set({ code, status: "manual" });
    }
  }
  return (
    <div className={address ? "code address" : "code"}>
      <div className="spread">
        <span>{title}</span>
        <div className="row">
          {file && (
            <a
              className="icon"
              download={file}
              aria-label={t("Download file", "下载文件")}
              title={t("Download file", "下载文件")}
              href={"data:text/plain;charset=utf-8," + encodeURIComponent(code + "\n")}
            >
              <Download />
            </a>
          )}
          <button aria-label={t("Copy ", "复制") + title} onClick={() => void copy()}>
            {result === "ok" ? <Check /> : <Copy />}
            <span aria-live="polite">
              {result === "ok" ? t("Copied", "已复制") : t("Copy", "复制")}
            </span>
          </button>
        </div>
      </div>
      <pre ref={area}>
        <code>{code}</code>
      </pre>
      {result === "manual" && (
        <p role="status">
          {t("Press Ctrl+C or ⌘C to copy the selection.", "请按 Ctrl+C 或 ⌘C 复制已选内容。")}
        </p>
      )}
    </div>
  );
}

export function Mark({ eco }: { eco: string }) {
  const known: Record<string, string> = {
    crates_io: "Rs",
    npm: "npm",
    pypi: "Py",
    go_proxy: "Go",
    apt: "deb",
    github: "GH",
    maven: "M",
    oci: "OCI",
    rubygems: "Rb",
    pacman: "A",
    helm: "H",
  };
  return (
    <span aria-hidden="true" className={"mark " + eco}>
      {known[eco] ?? eco.slice(0, 2).toUpperCase()}
    </span>
  );
}
export function Fact({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="fact">
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}
