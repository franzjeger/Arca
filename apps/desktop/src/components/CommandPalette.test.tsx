import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ItemSummary } from "../lib/api";
import { CommandPalette } from "./CommandPalette";

const ITEMS: ItemSummary[] = [
  {
    id: "1",
    kind: "login",
    title: "GitHub",
    subtitle: "frank@example.test",
    letter: "G",
    host: "github.com",
    folder: "",
    hasTotp: true,
    isDeleted: false,
    modifiedAt: 100,
  },
  {
    id: "2",
    kind: "login",
    title: "Deleted item",
    subtitle: "old@example.test",
    letter: "D",
    host: "old.test",
    folder: "",
    hasTotp: false,
    isDeleted: true,
    modifiedAt: 50,
  },
];

describe("CommandPalette", () => {
  it("filters active items and activates selection with Enter", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onSelectItem = vi.fn();
    render(
      <CommandPalette
        items={ITEMS}
        onClose={onClose}
        onSelectItem={onSelectItem}
        onAddLogin={vi.fn()}
        onOpenSettings={vi.fn()}
        onLock={vi.fn()}
        onToast={vi.fn()}
      />,
    );

    expect(screen.queryByText("Deleted item")).not.toBeInTheDocument();
    const input = screen.getByPlaceholderText(/jump to login/i);
    await user.type(input, "git{Enter}");

    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onSelectItem).toHaveBeenCalledWith(ITEMS[0]);
  });

  it("runs quick actions when searched", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onLock = vi.fn();
    render(
      <CommandPalette
        items={ITEMS}
        onClose={onClose}
        onSelectItem={vi.fn()}
        onAddLogin={vi.fn()}
        onOpenSettings={vi.fn()}
        onLock={onLock}
        onToast={vi.fn()}
      />,
    );

    const input = screen.getByPlaceholderText(/jump to login/i);
    await user.type(input, "lock vault{Enter}");

    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onLock).toHaveBeenCalledTimes(1);
  });
});
