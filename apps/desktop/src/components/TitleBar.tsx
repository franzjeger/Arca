import type { ReactNode } from "react";
import { LockIcon, MoonIcon, SearchIcon, SunIcon, SystemThemeIcon } from "./icons";
import { cycleTheme, useTheme } from "../lib/theme";

const IS_MACOS =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");

/**
 * Custom title bar: centered "🔒 Arca" over a draggable region.
 * On macOS, native traffic lights are drawn in the top-left overlay so we
 * reserve space for them; on Linux/Windows we use that slot for a quick-search
 * trigger when unlocked so the layout stays balanced without dead whitespace.
 */
export function TitleBar({
  right,
  onOpenPalette,
}: {
  right?: ReactNode;
  onOpenPalette?: () => void;
}) {
  return (
    <div
      data-tauri-drag-region
      className="flex h-12 shrink-0 items-center border-b border-hairline bg-sidebar/95 px-3.5 backdrop-blur-md"
    >
      <div
        data-tauri-drag-region
        className={`flex items-center ${IS_MACOS ? "pointer-events-none w-16" : "w-36"}`}
      >
        {!IS_MACOS && onOpenPalette && (
          <button
            type="button"
            onClick={onOpenPalette}
            title="Quick search & actions (Ctrl+K)"
            className="flex items-center gap-2 rounded-lg bg-fill/5 px-2.5 py-1 text-[12px] text-neutral-400 ring-1 ring-line/10 transition-colors hover:bg-fill/10 hover:text-neutral-100"
          >
            <SearchIcon className="h-3.5 w-3.5" />
            <span>Search</span>
            <kbd className="rounded bg-fill/8 px-1 py-0.5 text-[10px] text-neutral-500">
              Ctrl+K
            </kbd>
          </button>
        )}
      </div>
      <div
        data-tauri-drag-region
        className="pointer-events-none flex flex-1 items-center justify-center gap-2 text-[13px] font-semibold tracking-tight text-neutral-100"
      >
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-accent/15 text-accent ring-1 ring-accent/25">
          <LockIcon className="h-3.5 w-3.5" />
        </span>
        <span>Arca</span>
      </div>
      <div
        className={`flex items-center justify-end gap-1.5 ${IS_MACOS ? "w-16" : "w-36"}`}
      >
        {IS_MACOS && onOpenPalette && (
          <button
            type="button"
            onClick={onOpenPalette}
            title="Quick search & actions (⌘K)"
            aria-label="Quick search"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-neutral-400 transition-all hover:bg-fill/8 hover:text-neutral-100"
          >
            <SearchIcon className="h-4 w-4" />
          </button>
        )}
        {right}
        <ThemeToggle />
      </div>
    </div>
  );
}

const THEME_META = {
  system: { Icon: SystemThemeIcon, label: "System (follows your OS)" },
  light: { Icon: SunIcon, label: "Light" },
  dark: { Icon: MoonIcon, label: "Dark" },
} as const;

function ThemeToggle() {
  const { pref } = useTheme();
  const { Icon, label } = THEME_META[pref];
  const title = `Theme: ${label} — click to change`;
  return (
    <button
      type="button"
      onClick={cycleTheme}
      title={title}
      aria-label={title}
      className="flex h-8 w-8 items-center justify-center rounded-lg text-neutral-400 transition-all hover:bg-fill/8 hover:text-neutral-100"
    >
      <Icon className="h-4 w-4" />
    </button>
  );
}
