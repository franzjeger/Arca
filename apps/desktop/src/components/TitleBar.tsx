import type { ReactNode } from "react";
import { LockIcon, MoonIcon, SunIcon, SystemThemeIcon } from "./icons";
import { cycleTheme, useTheme } from "../lib/theme";

/**
 * Custom title bar matching the concept art: centered "🔒 Passwords" over a
 * draggable region. The macOS traffic lights are drawn by the OS (titleBarStyle
 * "Overlay"); we leave space for them on the left.
 *
 * Window dragging uses Tauri's `data-tauri-drag-region` (it calls the native
 * `startDragging`). The CSS `-webkit-app-region: drag` approach does NOT work in
 * the macOS WKWebView. Decorative children are `pointer-events-none` so a
 * mousedown anywhere on the bar lands on the drag-region element; the right slot
 * keeps pointer events so any buttons there stay clickable.
 */
export function TitleBar({ right }: { right?: ReactNode }) {
  return (
    <div
      data-tauri-drag-region
      className="flex h-12 shrink-0 items-center border-b border-hairline bg-sidebar/95 px-3.5 backdrop-blur-md"
    >
      {/* space for the OS traffic-light buttons on macOS */}
      <div data-tauri-drag-region className="pointer-events-none w-16" />
      <div
        data-tauri-drag-region
        className="pointer-events-none flex flex-1 items-center justify-center gap-2 text-[13px] font-semibold tracking-tight text-neutral-100"
      >
        <span className="flex h-6 w-6 items-center justify-center rounded-lg bg-accent/15 text-accent ring-1 ring-accent/25">
          <LockIcon className="h-3.5 w-3.5" />
        </span>
        <span>Arca</span>
      </div>
      <div className="flex w-16 items-center justify-end gap-1.5">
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
