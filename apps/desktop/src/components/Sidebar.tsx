import type { ComponentType } from "react";
import { CATEGORIES, type CategoryId } from "../lib/categories";
import {
  BookmarkIcon,
  ClockIcon,
  GearIcon,
  KeyIcon,
  LockOpenIcon,
  PasskeyIcon,
  SearchIcon,
  NoteIcon,
  ShieldIcon,
  SshIcon,
  StarIcon,
  TrashIcon,
  WifiIcon,
} from "./icons";

const ICONS: Record<CategoryId, ComponentType<{ className?: string }>> = {
  all: KeyIcon,
  favorites: StarIcon,
  passkeys: PasskeyIcon,
  codes: ClockIcon,
  wifi: WifiIcon,
  sshKeys: SshIcon,
  notes: NoteIcon,
  bookmarks: BookmarkIcon,
  security: ShieldIcon,
  deleted: TrashIcon,
};

export function Sidebar({
  counts,
  active,
  onSelect,
  search,
  onSearch,
  onLock,
  onOpenSettings,
}: {
  counts: Record<CategoryId, number>;
  active: CategoryId;
  onSelect: (c: CategoryId) => void;
  search: string;
  onSearch: (s: string) => void;
  onLock: () => void;
  onOpenSettings: () => void;
}) {
  return (
    <div className="flex w-60 shrink-0 flex-col border-r border-hairline bg-sidebar">
      <div className="px-3 pt-3.5 pb-1">
        <div className="flex items-center gap-2 rounded-xl bg-fill/5 px-3 py-2 text-neutral-300 ring-1 ring-line/8 transition-all focus-within:bg-fill/8 focus-within:ring-accent/50">
          <SearchIcon className="h-4 w-4 shrink-0 text-neutral-500" />
          <input
            value={search}
            onChange={(e) => onSearch(e.target.value)}
            placeholder="Search vault…"
            className="w-full bg-transparent text-[13px] text-neutral-100 placeholder-neutral-500 outline-hidden"
            spellCheck={false}
          />
          {search ? (
            <button
              type="button"
              onClick={() => onSearch("")}
              aria-label="Clear search"
              className="rounded-md px-1 text-[11px] text-neutral-500 hover:bg-fill/10 hover:text-neutral-200"
            >
              ×
            </button>
          ) : (
            <kbd className="shrink-0 rounded-md bg-fill/6 px-1.5 py-0.5 text-[10px] font-medium text-neutral-500 ring-1 ring-line/10">
              ^K
            </kbd>
          )}
        </div>
      </div>

      <nav className="mt-2.5 flex-1 space-y-0.5 overflow-y-auto px-2.5 pb-2">
        {CATEGORIES.map((c) => {
          const Icon = ICONS[c.id];
          const count = counts[c.id] ?? 0;
          const isActive = c.id === active;
          const showCount = c.id !== "deleted" && count > 0;
          const isSeparator = c.id === "security";
          return (
            <div key={c.id}>
              {isSeparator && (
                <div className="mx-2 my-2.5 border-t border-hairline" />
              )}
              <button
                onClick={() => onSelect(c.id)}
                className={`group flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-[13px] transition-all ${
                  isActive
                    ? "bg-accent/15 text-neutral-50 ring-1 ring-accent/30 shadow-xs"
                    : "text-neutral-300 hover:bg-fill/5 hover:text-neutral-100"
                }`}
              >
                <span
                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg transition-colors ${
                    isActive
                      ? "bg-accent text-white shadow-xs"
                      : c.id === "deleted"
                        ? "bg-fill/5 text-neutral-400 group-hover:text-neutral-200"
                        : c.id === "favorites"
                          ? "bg-amber-500/12 text-amber-400 group-hover:bg-amber-500/20"
                          : "bg-accent/10 text-accent group-hover:bg-accent/15"
                  }`}
                >
                  <Icon className="h-4 w-4" />
                </span>
                <span className="flex-1 text-left font-medium">{c.label}</span>
                {showCount && (
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-medium tabular-nums ${
                      isActive
                        ? "bg-accent/20 text-neutral-100"
                        : "bg-fill/5 text-neutral-400"
                    }`}
                  >
                    {count}
                  </span>
                )}
              </button>
            </div>
          );
        })}
      </nav>

      <div className="border-t border-hairline p-3">
        <div className="flex items-center justify-between rounded-xl bg-fill/4 px-2.5 py-2 ring-1 ring-line/6">
          <button
            onClick={onLock}
            className="no-drag flex items-center gap-2 text-[12px] font-medium text-green-400 transition-colors hover:text-green-300"
            title="Lock vault"
          >
            <span className="h-2 w-2 rounded-full bg-green-400 shadow-[0_0_8px_rgba(74,222,128,0.65)]" />
            <LockOpenIcon className="h-3.5 w-3.5" />
            Unlocked
          </button>
          <button
            onClick={onOpenSettings}
            className="no-drag flex h-7 w-7 items-center justify-center rounded-lg text-neutral-400 transition-colors hover:bg-fill/10 hover:text-neutral-100"
            title="Settings"
          >
            <GearIcon className="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
