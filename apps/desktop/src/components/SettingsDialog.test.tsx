import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it, vi } from "vitest";
import { api, checkForUpdate, type Settings, type VaultStatus } from "../lib/api";
import { SettingsDialog } from "./SettingsDialog";

vi.mock("../lib/api", async () => {
  const actual = await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return { ...actual,
    onSyncStatus: vi.fn().mockResolvedValue(() => {}),
    checkForUpdate: vi.fn(),
    api: { ...actual.api,
      getSettings: vi.fn(), setSettings: vi.fn(), enableQuickUnlock: vi.fn(),
      appInfo: vi.fn().mockResolvedValue({ version: "0.5.0", build: "test-build", platform: "linux", vaultFormat: 5, updates: "inApp" }),
      syncStatus: vi.fn().mockResolvedValue({ connected: false, pending: true, syncing: false }),
      backupStatus: vi.fn().mockResolvedValue({ directory: null, lastSuccessUnix: null, lastError: null }),
      sshImportScan: vi.fn().mockResolvedValue([]),
    },
  };
});
const original: Settings = { autoLockSecs: 300, lockOnBlur: false, clipboardClearSecs: 30,
  confirmAutofill: true, savePrompt: true, handlePasskeys: true, passkeyReprompt: false,
  logPasskeyRequests: false };
beforeEach(() => { vi.clearAllMocks(); vi.mocked(api.getSettings).mockResolvedValue(original); });
function show() { render(<SettingsDialog status={{ hasQuickUnlock: false } as VaultStatus}
  onClose={vi.fn()} onStatusChanged={vi.fn()} onToast={vi.fn()} />); }

it("keeps the persisted security setting visible if saving fails", async () => {
  vi.mocked(api.setSettings).mockRejectedValue({ code: "io", message: "Disk full" });
  show();
  const toggle = await screen.findByRole("switch", { name: "Lock when window loses focus" });
  await userEvent.click(toggle);
  expect(await screen.findByRole("alert")).toHaveTextContent("Disk full");
  expect(toggle).toHaveAttribute("aria-checked", "false");
});

it("prevents overlapping writes and applies changes only after persistence", async () => {
  let finish!: () => void;
  vi.mocked(api.setSettings).mockImplementation(() => new Promise((resolve) => { finish = resolve; }));
  show();
  const toggle = await screen.findByRole("switch", { name: "Lock when window loses focus" });
  await userEvent.click(toggle);
  expect(toggle).toBeDisabled();
  expect(toggle).toHaveAttribute("aria-checked", "false");
  await userEvent.click(toggle);
  expect(api.setSettings).toHaveBeenCalledTimes(1);
  await act(async () => finish());
  expect(toggle).toHaveAttribute("aria-checked", "true");
});

it("keeps a passkey log only when asked, and says what it holds", async () => {
  vi.mocked(api.setSettings).mockResolvedValue(undefined);
  show();
  const toggle = await screen.findByRole("switch", { name: "Keep a log of passkey requests" });
  expect(toggle).toHaveAttribute("aria-checked", "false");
  expect(screen.getByText(/It is not encrypted, so it is off by default/)).toBeInTheDocument();
  await userEvent.click(toggle);
  expect(api.setSettings).toHaveBeenCalledWith({ ...original, logPasskeyRequests: true });
});

it("says in the Updates row why an update check failed, not that it is up to date", async () => {
  vi.mocked(checkForUpdate).mockRejectedValue(new Error("Offline"));
  show();
  await userEvent.click(await screen.findByRole("button", { name: "Check…" }));
  expect(await screen.findByText("Could not check for updates: Offline")).toBeInTheDocument();
  expect(screen.queryByText("Arca is up to date.")).not.toBeInTheDocument();
});

// A copy built by install-linux.sh has no updater: offering a check there
// only ever produced an error about missing platforms.
it("tells a copy built from source how to update instead of offering a check", async () => {
  vi.mocked(api.appInfo).mockResolvedValue({ version: "0.8.2", build: "test", platform: "linux", vaultFormat: 5, updates: "source" });
  show();
  expect(await screen.findByText(/git pull, then scripts\/install-linux\.sh --restart/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Check…" })).not.toBeInTheDocument();
  expect(checkForUpdate).not.toHaveBeenCalled();
});

it("leaves a .deb or .rpm install to the package", async () => {
  vi.mocked(api.appInfo).mockResolvedValue({ version: "0.8.2", build: "test", platform: "linux", vaultFormat: 5, updates: "packageManager" });
  show();
  expect(await screen.findByText(/Install the newer package to update it/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Check…" })).not.toBeInTheDocument();
});


it("keeps an unsuccessful Touch ID upgrade visible for retry", async () => {
  vi.mocked(api.appInfo).mockResolvedValue({ version: "0.5.0", build: "test", platform: "macos", vaultFormat: 5, updates: "inApp" });
  vi.mocked(api.enableQuickUnlock).mockRejectedValue(new Error("Touch ID cancelled"));
  const onStatusChanged = vi.fn();
  const onToast = vi.fn();
  render(<SettingsDialog status={{ hasQuickUnlock: true, quickUnlockProtected: false } as VaultStatus}
    onClose={vi.fn()} onStatusChanged={onStatusChanged} onToast={onToast} />);
  await userEvent.click(await screen.findByRole("button", { name: "Upgrade protection…" }));
  expect(onStatusChanged).not.toHaveBeenCalled();
  expect(screen.getByRole("button", { name: "Upgrade protection…" })).toBeEnabled();
  expect(onToast).not.toHaveBeenCalledWith("Touch ID protection verified and enabled");
  vi.mocked(api.enableQuickUnlock).mockResolvedValue();
  await userEvent.click(screen.getByRole("button", { name: "Upgrade protection…" }));
  expect(onStatusChanged).toHaveBeenCalledOnce();
  expect(onToast).toHaveBeenCalledWith("Touch ID protection verified and enabled");
});

it("sets up a USB key after confirming the master password", async () => {
  vi.mocked(api.appInfo).mockResolvedValue({ version: "0.6.2", build: "test", platform: "linux", vaultFormat: 5, updates: "inApp" });
  // Enrollment re-confirms the master password; on Linux the hook asks for it.
  api.vaultStatus = vi.fn().mockResolvedValue({ exists: true, unlocked: true, hasQuickUnlock: false,
    quickUnlockAvailable: false, biometricAvailable: false, keyFile: null });
  api.keyfileCandidates = vi.fn().mockResolvedValue([
    { id: "3CCC-1EA9", label: "ESD-USB", device: "/dev/sda1", sizeBytes: 34359738368, mounted: false, hasKey: false },
  ]);
  api.keyfileEnroll = vi.fn().mockResolvedValue({ enrolled: true, present: true, volumeLabel: "ESD-USB",
    volumeId: "3CCC-1EA9", lockOnRemoval: true });
  const onStatusChanged = vi.fn();
  const onToast = vi.fn();
  render(<SettingsDialog status={{ hasQuickUnlock: false, keyFile: null } as VaultStatus}
    onClose={vi.fn()} onStatusChanged={onStatusChanged} onToast={onToast} />);

  await userEvent.click(await screen.findByRole("button", { name: "Set up…" }));
  // The only stick is preselected, so the user just confirms.
  const radio = await screen.findByRole("radio", { name: /ESD-USB/ });
  expect(radio).toBeChecked();
  await userEvent.click(screen.getByRole("button", { name: "Create key" }));

  const field = await screen.findByLabelText("Current master password");
  await userEvent.type(field, "correct horse");
  await userEvent.click(screen.getByRole("button", { name: /confirm/i }));

  await waitFor(() => expect(api.keyfileEnroll).toHaveBeenCalledWith("3CCC-1EA9", true, "correct horse"));
  expect(onStatusChanged).toHaveBeenCalledOnce();
  expect(onToast).toHaveBeenCalledWith("USB key ready on ESD-USB");
});

it("shows the enrolled key next to the keychain toggle, and removes it after confirmation", async () => {
  vi.mocked(api.appInfo).mockResolvedValue({ version: "0.6.2", build: "test", platform: "linux", vaultFormat: 5, updates: "inApp" });
  api.vaultStatus = vi.fn().mockResolvedValue({ exists: true, unlocked: true, hasQuickUnlock: false,
    quickUnlockAvailable: false, biometricAvailable: false });
  api.keyfileRevoke = vi.fn().mockResolvedValue(undefined);
  const onStatusChanged = vi.fn();
  render(<SettingsDialog status={{ hasQuickUnlock: false,
    keyFile: { enrolled: true, present: false, volumeLabel: "ESD-USB", volumeId: "3CCC-1EA9", lockOnRemoval: true } } as VaultStatus}
    onClose={vi.fn()} onStatusChanged={onStatusChanged} onToast={vi.fn()} />);

  expect(await screen.findByText(/ESD-USB · not plugged in/)).toBeInTheDocument();
  // The keychain / Touch ID path stays available alongside the key.
  expect(screen.getByRole("switch", { name: "Quick unlock (OS keychain)" })).toBeInTheDocument();
  expect(screen.getByRole("switch", { name: "Lock when the USB key is removed" })).toHaveAttribute("aria-checked", "true");

  await userEvent.click(screen.getByRole("button", { name: "Remove…" }));
  await userEvent.type(await screen.findByLabelText("Current master password"), "correct horse");
  await userEvent.click(screen.getByRole("button", { name: /confirm/i }));
  await waitFor(() => expect(api.keyfileRevoke).toHaveBeenCalledWith("correct horse"));
  expect(onStatusChanged).toHaveBeenCalledOnce();
});

it("offers the SSH keys in ~/.ssh next to the password import", async () => {
  show();
  const row = (await screen.findByText("Import SSH keys")).parentElement!.parentElement!;
  await userEvent.click(within(row).getByRole("button", { name: "Import…" }));
  expect(await screen.findByRole("dialog", { name: "Import SSH keys" })).toBeInTheDocument();
  expect(api.sshImportScan).toHaveBeenCalledOnce();
});

it("connects a self-hosted WebDAV sync server from Settings", async () => {
  api.syncConnectWebdav = vi.fn().mockResolvedValue("frank@cloud.example.com");
  api.syncNow = vi.fn().mockResolvedValue(false);
  vi.mocked(api.syncStatus)
    .mockResolvedValueOnce({ connected: false, pending: false, syncing: false, account: null, lastSyncUnix: null, lastError: null })
    .mockResolvedValue({ connected: true, provider: "webdav", pending: false, syncing: false, account: "frank@cloud.example.com", lastSyncUnix: 1700000000, lastError: null });
  const onToast = vi.fn();
  render(<SettingsDialog status={{ hasQuickUnlock: false } as VaultStatus}
    onClose={vi.fn()} onStatusChanged={vi.fn()} onToast={onToast} />);

  await userEvent.click(await screen.findByRole("button", { name: "WebDAV…" }));
  await userEvent.type(screen.getByPlaceholderText(/remote\.php\/dav/), "https://cloud.example.com/dav/Arca");
  await userEvent.type(screen.getByPlaceholderText("Username"), "frank");
  await userEvent.type(screen.getByPlaceholderText("Password / app token"), "app-secret");
  await userEvent.click(screen.getByRole("button", { name: "Connect WebDAV" }));

  await waitFor(() =>
    expect(api.syncConnectWebdav).toHaveBeenCalledWith(
      "https://cloud.example.com/dav/Arca",
      "frank",
      "app-secret",
    ),
  );
  expect(onToast).toHaveBeenCalledWith("Connected to WebDAV (frank@cloud.example.com)");
  expect(await screen.findByText(/Synced via WebDAV \(frank@cloud\.example\.com\)/)).toBeInTheDocument();
});
