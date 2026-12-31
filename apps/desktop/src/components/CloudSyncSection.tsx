import { useState } from "react";
import { api, errorMessage, type SyncStatus } from "../lib/api";
import { syncLabel } from "../hooks/useSyncStatus";
import { toastError, type ToastMessage } from "../lib/toast";
import { SyncDevices } from "./SyncDevices";

export function CloudSyncSection({
  sync,
  setSync,
  busy,
  setBusy,
  onStatusChanged,
  onToast,
}: {
  sync: SyncStatus | null;
  setSync: (status: SyncStatus) => void;
  busy: boolean;
  setBusy: (busy: boolean) => void;
  onStatusChanged: () => void;
  onToast: (msg: ToastMessage) => void;
}) {
  const [webdavOpen, setWebdavOpen] = useState(false);
  const [webdavUrl, setWebdavUrl] = useState("");
  const [webdavUser, setWebdavUser] = useState("");
  const [webdavPass, setWebdavPass] = useState("");

  const connectGoogle = async () => {
    setBusy(true);
    try {
      const account = await api.syncConnect();
      onToast(`Connected to Google (${account})`);
      await api.syncNow();
      setSync(await api.syncStatus());
    } catch (e) {
      onToast(toastError(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  const connectWebdav = async () => {
    if (busy || !webdavUrl.trim()) return;
    setBusy(true);
    try {
      const account = await api.syncConnectWebdav(
        webdavUrl.trim(),
        webdavUser.trim(),
        webdavPass,
      );
      setWebdavPass("");
      setWebdavOpen(false);
      onToast(`Connected to WebDAV (${account})`);
      await api.syncNow();
      setSync(await api.syncStatus());
    } catch (e) {
      onToast(toastError(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  const disconnectSync = async () => {
    setBusy(true);
    try {
      await api.syncDisconnect();
      setSync(await api.syncStatus());
      onToast("Sync disconnected");
    } catch (e) {
      onToast(toastError(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  const runSyncNow = async () => {
    setBusy(true);
    try {
      const merged = await api.syncNow();
      const current = await api.syncStatus();
      setSync(current);
      onToast(syncLabel(current));
      if (merged) onStatusChanged();
    } catch (e) {
      onToast(toastError(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  const suffix =
    (sync?.lastSyncUnix
      ? ` Last sync ${new Date(sync.lastSyncUnix * 1000).toLocaleTimeString()}.`
      : "") + (sync?.lastError ? ` Last error: ${sync.lastError}` : "");

  const hint = sync?.connected
    ? sync.provider === "webdav"
      ? `Synced via WebDAV (${sync.account ?? "self-hosted"}). Only encrypted ciphertext is uploaded.${suffix}`
      : `Connected as ${sync.account ?? "Google"}. The encrypted vault syncs to a hidden app folder in your Drive; Google only ever sees ciphertext.${suffix}`
    : "Keep all your devices in sync via Google Drive or your own WebDAV server (Nextcloud, OwnCloud, Synology). Only the encrypted vault file is uploaded.";

  return (
    <>
      <div className="flex items-center justify-between gap-4 border-b border-hairline py-3 last:border-b-0">
        <div className="min-w-0">
          <div className="text-[13px] text-neutral-100">
            {sync?.provider === "webdav" ? "Sync with WebDAV" : "Cloud sync"}
          </div>
          <div className="mt-0.5 text-[11px] leading-snug text-neutral-500">
            {hint}
          </div>
        </div>
        <div className="shrink-0">
          {sync?.connected ? (
            <div className="flex gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void runSyncNow()}
                className="rounded-lg border border-hairline px-3 py-1.5 text-[13px] text-neutral-200 hover:bg-fill/5 disabled:opacity-50"
              >
                Sync now
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void disconnectSync()}
                className="rounded-lg border border-hairline px-3 py-1.5 text-[13px] text-neutral-400 hover:bg-fill/5 disabled:opacity-50"
              >
                Disconnect
              </button>
            </div>
          ) : (
            <div className="flex flex-wrap justify-end gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => setWebdavOpen((v) => !v)}
                className="rounded-lg border border-hairline px-3 py-1.5 text-[13px] text-neutral-200 hover:bg-fill/5 disabled:opacity-50"
              >
                {webdavOpen ? "Cancel" : "WebDAV…"}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => void connectGoogle()}
                className="rounded-lg bg-accent px-3 py-1.5 text-[13px] font-medium text-white hover:bg-accent/90 disabled:opacity-50"
              >
                Sign in with Google
              </button>
            </div>
          )}
        </div>
      </div>

      {webdavOpen && !sync?.connected && (
        <div className="mb-3 flex flex-col gap-2 rounded-xl border border-hairline bg-fill/5 p-3">
          <p className="text-[12px] text-neutral-400">
            Enter the HTTPS URL of a folder on your WebDAV server. Credentials
            are saved in your OS keychain.
          </p>
          <input
            type="url"
            placeholder="https://cloud.example.com/remote.php/dav/files/user/Arca"
            value={webdavUrl}
            autoFocus
            onChange={(e) => setWebdavUrl(e.target.value)}
            className="rounded-lg bg-fill/5 px-3 py-2 text-[13px] text-neutral-100 outline-hidden ring-1 ring-line/10 placeholder-neutral-600 focus:ring-accent/60"
            spellCheck={false}
          />
          <div className="flex gap-2">
            <input
              type="text"
              placeholder="Username"
              value={webdavUser}
              onChange={(e) => setWebdavUser(e.target.value)}
              className="min-w-0 flex-1 rounded-lg bg-fill/5 px-3 py-2 text-[13px] text-neutral-100 outline-hidden ring-1 ring-line/10 placeholder-neutral-600 focus:ring-accent/60"
              spellCheck={false}
            />
            <input
              type="password"
              placeholder="Password / app token"
              value={webdavPass}
              onChange={(e) => setWebdavPass(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void connectWebdav()}
              className="min-w-0 flex-1 rounded-lg bg-fill/5 px-3 py-2 text-[13px] text-neutral-100 outline-hidden ring-1 ring-line/10 placeholder-neutral-600 focus:ring-accent/60"
            />
          </div>
          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={busy}
              onClick={() => setWebdavOpen(false)}
              className="rounded-lg px-3 py-1.5 text-[13px] text-neutral-300 hover:bg-fill/5"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || !webdavUrl.trim()}
              onClick={() => void connectWebdav()}
              className="rounded-lg bg-accent px-4 py-1.5 text-[13px] font-medium text-white hover:bg-accent/90 disabled:opacity-50"
            >
              Connect WebDAV
            </button>
          </div>
        </div>
      )}

      {sync?.connected && <SyncDevices refreshKey={sync.lastSyncUnix} />}
    </>
  );
}
