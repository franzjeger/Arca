import type { ReactNode } from "react";

export const INPUT_CLASS =
  "w-full rounded-xl bg-fill/5 px-3 py-2 text-[13px] text-neutral-100 outline-hidden ring-1 ring-line/12 transition-colors placeholder-neutral-500 focus:ring-accent/60";

const SIZE_CLASS = {
  sm: "max-w-sm",
  md: "max-w-md",
  lg: "max-w-lg",
} as const;

export function ModalCard({
  size = "md",
  scrollable = false,
  children,
}: {
  size?: keyof typeof SIZE_CLASS;
  scrollable?: boolean;
  children: ReactNode;
}) {
  return (
    <div
      className={`arca-card-elevated w-full ${SIZE_CLASS[size]} ${
        scrollable ? "flex max-h-[85vh] flex-col" : ""
      } rounded-3xl border border-hairline bg-panel`}
    >
      {children}
    </div>
  );
}

export function ModalHeader({
  icon,
  title,
  right,
}: {
  icon: ReactNode;
  title: string;
  right?: ReactNode;
}) {
  return (
    <div className="flex shrink-0 items-center gap-2.5 border-b border-hairline px-5 py-4">
      <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-accent/15 text-accent ring-1 ring-accent/25">
        {icon}
      </span>
      <h2 className="text-[15px] font-semibold tracking-tight text-neutral-50">
        {title}
      </h2>
      {right ? <div className="ml-auto">{right}</div> : null}
    </div>
  );
}

export function ModalFooter({
  onCancel,
  cancelLabel = "Cancel",
  submitLabel,
  busyLabel,
  busy = false,
  disabled = false,
  onSubmit,
}: {
  onCancel: () => void;
  cancelLabel?: string;
  submitLabel: string;
  busyLabel?: string;
  busy?: boolean;
  disabled?: boolean;
  onSubmit: () => void;
}) {
  return (
    <div className="flex shrink-0 justify-end gap-2 border-t border-hairline px-5 py-3.5">
      <button
        type="button"
        onClick={onCancel}
        disabled={busy}
        className="rounded-xl px-4 py-1.5 text-[13px] font-medium text-neutral-300 transition-colors hover:bg-fill/8 hover:text-neutral-100 disabled:opacity-50"
      >
        {cancelLabel}
      </button>
      <button
        type="button"
        onClick={onSubmit}
        disabled={busy || disabled}
        className="rounded-xl bg-accent px-4 py-1.5 text-[13px] font-medium text-white shadow-sm shadow-accent/20 transition-colors hover:bg-accent/90 disabled:opacity-50"
      >
        {busy ? (busyLabel ?? "Saving…") : submitLabel}
      </button>
    </div>
  );
}

export function FieldLabel({ children }: { children: ReactNode }) {
  return (
    <label className="mb-1.5 block text-[12px] font-medium text-neutral-400">
      {children}
    </label>
  );
}

export function LabeledInput({
  label,
  value,
  onChange,
  placeholder,
  autoFocus,
  mono,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  autoFocus?: boolean;
  mono?: boolean;
}) {
  return (
    <div>
      <FieldLabel>{label}</FieldLabel>
      <input
        value={value}
        autoFocus={autoFocus}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className={`${INPUT_CLASS} ${mono ? "font-mono" : ""}`}
        spellCheck={false}
      />
    </div>
  );
}
