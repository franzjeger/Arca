import { Dialog } from "./Dialog";
import { useEffect, useId, useState } from "react";
import { api, errorMessage } from "../lib/api";
import { BookmarkIcon } from "./icons";
import { clearDraft, draftKey, useDraft } from "../lib/drafts";
import { INPUT_CLASS, ModalCard, ModalFooter, ModalHeader } from "./ui";

/** Create or edit a bookmark, with suggestions from existing folder paths. */
export function BookmarkEditDialog({
  itemId,
  folders,
  onClose,
  onSaved,
}: {
  itemId: string | null;
  folders: string[];
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const folderListId = useId();
  const [title, setTitle] = useState("");
  const [url, setUrl] = useState("");
  const [folder, setFolder] = useState("");
  const [notes, setNotes] = useState("");
  const key = draftKey("bookmark", itemId);
  // Scoped to this unlocked session; locking discards the draft.
  const restored = useDraft(key, { title, url, folder, notes }, (d) => {
    setTitle(d.title);
    setUrl(d.url);
    setFolder(d.folder);
    setNotes(d.notes);
  });
  const [loading, setLoading] = useState(itemId !== null && !restored);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    // Closing IS a decision to discard. Only a lock is not.
    clearDraft(key);
    onClose();
  };

  useEffect(() => {
    // A restored draft is newer than the file; refetching would overwrite the
    // user's unsaved edits with what is still on disk.
    if (restored) return;
    if (itemId === null) {
      setLoading(false);
      return;
    }
    let alive = true;
    api
      .getItem(itemId)
      .then((detail) => {
        if (!alive) return;
        if (detail.kind !== "bookmark") {
          throw new Error("This item is not a bookmark.");
        }
        setTitle(detail.title);
        setUrl(detail.url);
        setFolder(detail.folder);
        setNotes(detail.notes);
      })
      .catch((cause) => alive && setError(errorMessage(cause)))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [itemId, restored]);

  const save = async () => {
    if (!url.trim()) {
      setError("Enter a web address.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const id = await api.upsertBookmark({
        id: itemId,
        title,
        url,
        folder,
        notes,
      });
      clearDraft(key);
      onSaved(id);
    } catch (cause) {
      setError(errorMessage(cause));
      setSaving(false);
    }
  };

  return (
    <Dialog label="Bookmark" onClose={close} dismissible={!saving}>
      <ModalCard size="lg" scrollable>
        <ModalHeader
          icon={<BookmarkIcon className="h-4 w-4" />}
          title={itemId === null ? "New bookmark" : "Edit bookmark"}
        />

        <p className="px-5 pt-3 text-xs text-neutral-400">
          Locking discards unsaved changes. Save before switching apps if lock-on-blur is enabled.
        </p>

        {loading ? (
          <div className="px-5 py-10 text-center text-[13px] text-neutral-500">
            Loading…
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col gap-3 px-5 py-4">
            <input
              value={title}
              autoFocus
              placeholder="Title (defaults to the website)"
              onChange={(event) => setTitle(event.target.value)}
              className={`${INPUT_CLASS} text-[14px]`}
            />
            <input
              value={url}
              inputMode="url"
              placeholder="https://example.com"
              onChange={(event) => setUrl(event.target.value)}
              className={`${INPUT_CLASS} text-[14px]`}
              spellCheck={false}
            />
            <div>
              <input
                value={folder}
                list={folderListId}
                placeholder="Folder, e.g. Work/Projects (optional)"
                onChange={(event) => setFolder(event.target.value)}
                className={`${INPUT_CLASS} text-[14px]`}
                spellCheck={false}
              />
              <datalist id={folderListId}>
                {folders.map((known) => (
                  <option key={known} value={known} />
                ))}
              </datalist>
              <p className="mt-1.5 text-[11px] text-neutral-500">
                Choose an existing folder or type a new path using “/”.
              </p>
            </div>
            <textarea
              value={notes}
              placeholder="Notes (optional)"
              onChange={(event) => setNotes(event.target.value)}
              className={`${INPUT_CLASS} min-h-[110px] resize-none`}
            />
            {error && <p className="text-[12px] text-red-400">{error}</p>}
          </div>
        )}

        <ModalFooter
          onCancel={close}
          submitLabel="Save"
          busyLabel="Saving…"
          busy={saving}
          disabled={loading}
          onSubmit={() => void save()}
        />
      </ModalCard>
    </Dialog>
  );
}
