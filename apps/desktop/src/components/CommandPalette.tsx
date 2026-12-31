import { useEffect, useMemo, useState } from "react";
import { api, errorMessage, type ItemSummary } from "../lib/api";
import { toastError, type ToastMessage } from "../lib/toast";
import { Dialog } from "./Dialog";
import { Tile } from "./Tile";
import {
  CopyIcon,
  GearIcon,
  LockIcon,
  PlusIcon,
  SearchIcon,
  StarIcon,
} from "./icons";

type PaletteRow =
  | { kind: "item"; item: ItemSummary }
  | {
      kind: "action";
      id: string;
      label: string;
      hint: string;
      run: () => void;
    };

export function CommandPalette({
  items,
  onClose,
  onSelectItem,
  onAddLogin,
  onOpenSettings,
  onLock,
  onToast,
}: {
  items: ItemSummary[];
  onClose: () => void;
  onSelectItem: (item: ItemSummary) => void;
  onAddLogin: () => void;
  onOpenSettings: () => void;
  onLock: () => void;
  onToast: (msg: ToastMessage) => void;
}) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  const rows = useMemo<PaletteRow[]>(() => {
    const q = query.trim().toLowerCase();
    const activeItems = items
      .filter((i) => !i.isDeleted)
      .sort((a, b) => Number(!!b.favorite) - Number(!!a.favorite));
    const matchedItems = (
      q
        ? activeItems.filter((i) => {
            const hay = `${i.title} ${i.subtitle} ${i.host} ${i.folder}`.toLowerCase();
            return hay.includes(q);
          })
        : activeItems
    ).slice(0, 12);

    const actions: PaletteRow[] = [
      {
        kind: "action",
        id: "new-login",
        label: "New login",
        hint: "Create a new password entry",
        run: () => {
          onClose();
          onAddLogin();
        },
      },
      {
        kind: "action",
        id: "settings",
        label: "Open Settings",
        hint: "Security, Touch ID, sync & backups",
        run: () => {
          onClose();
          onOpenSettings();
        },
      },
      {
        kind: "action",
        id: "lock",
        label: "Lock vault",
        hint: "Lock Arca immediately",
        run: () => {
          onClose();
          onLock();
        },
      },
    ];

    const matchedActions = q
      ? actions.filter(
          (a) =>
            a.kind === "action" &&
            `${a.label} ${a.hint}`.toLowerCase().includes(q),
        )
      : actions;

    return [
      ...matchedItems.map((item): PaletteRow => ({ kind: "item", item })),
      ...matchedActions,
    ];
  }, [items, query, onClose, onAddLogin, onOpenSettings, onLock]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  const activate = (row: PaletteRow | undefined) => {
    if (!row) return;
    if (row.kind === "item") {
      onClose();
      onSelectItem(row.item);
    } else {
      row.run();
    }
  };

  return (
    <Dialog label="Quick search" onClose={onClose} className="items-start pt-[12vh]">
      <div className="arca-card-elevated flex w-full max-w-lg flex-col overflow-hidden rounded-2xl border border-hairline bg-panel">
        <div className="flex items-center gap-2.5 border-b border-hairline px-4 py-3">
          <SearchIcon className="h-4 w-4 shrink-0 text-accent" />
          <input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIndex((i) => (rows.length ? (i + 1) % rows.length : 0));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIndex((i) =>
                  rows.length ? (i - 1 + rows.length) % rows.length : 0,
                );
              } else if (e.key === "Enter") {
                e.preventDefault();
                activate(rows[activeIndex]);
              }
            }}
            placeholder="Jump to login, passkey, note, or action…"
            className="w-full bg-transparent text-[14px] text-neutral-100 placeholder-neutral-500 outline-hidden"
            spellCheck={false}
          />
          <kbd className="rounded-md bg-fill/6 px-1.5 py-0.5 text-[10px] font-medium text-neutral-400 ring-1 ring-line/10">
            ESC
          </kbd>
        </div>

        <div className="max-h-80 overflow-y-auto p-2">
          {rows.length === 0 ? (
            <p className="px-3 py-8 text-center text-[13px] text-neutral-500">
              No matching items or actions.
            </p>
          ) : (
            rows.map((row, index) => {
              const selected = index === activeIndex;
              if (row.kind === "item") {
                const { item } = row;
                return (
                  <div
                    key={item.id}
                    onMouseEnter={() => setActiveIndex(index)}
                    className={`flex items-center gap-2 rounded-xl px-2.5 py-2 transition-colors ${
                      selected
                        ? "bg-accent/18 ring-1 ring-accent/35"
                        : "hover:bg-fill/5"
                    }`}
                  >
                    <button
                      type="button"
                      onClick={() => activate(row)}
                      className="flex min-w-0 flex-1 items-center gap-3 text-left"
                    >
                      <Tile letter={item.letter} seed={item.title || item.id} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate text-[13px] font-semibold text-neutral-100">
                            {item.title || "Untitled"}
                          </span>
                          {item.favorite && (
                            <StarIcon
                              filled
                              className="h-3.5 w-3.5 shrink-0 text-amber-400"
                            />
                          )}
                        </div>
                        {item.subtitle && (
                          <div className="truncate text-[11.5px] text-neutral-400">
                            {item.subtitle}
                          </div>
                        )}
                      </div>
                    </button>
                    {item.kind === "login" && (
                      <button
                        type="button"
                        title={`Copy password for ${item.title}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          api
                            .copyField(item.id, "password")
                            .then(() => {
                              onToast("Password copied");
                              onClose();
                            })
                            .catch((err) =>
                              onToast(toastError(errorMessage(err))),
                            );
                        }}
                        className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-neutral-400 transition-colors hover:bg-fill/10 hover:text-neutral-100"
                      >
                        <CopyIcon className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                );
              }
              return (
                <button
                  key={row.id}
                  type="button"
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => activate(row)}
                  className={`flex w-full items-center gap-3 rounded-xl px-3 py-2 text-left transition-colors ${
                    selected
                      ? "bg-accent/18 ring-1 ring-accent/35"
                      : "hover:bg-fill/5"
                  }`}
                >
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-fill/6 text-accent">
                    {row.id === "new-login" ? (
                      <PlusIcon className="h-4 w-4" />
                    ) : row.id === "settings" ? (
                      <GearIcon className="h-4 w-4" />
                    ) : (
                      <LockIcon className="h-4 w-4" />
                    )}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="text-[13px] font-medium text-neutral-100">
                      {row.label}
                    </div>
                    <div className="text-[11px] text-neutral-500">
                      {row.hint}
                    </div>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>
    </Dialog>
  );
}
