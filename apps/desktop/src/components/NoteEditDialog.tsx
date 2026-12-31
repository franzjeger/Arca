import { Dialog } from "./Dialog";
import { useEffect, useState } from "react";
import { api, errorMessage } from "../lib/api";
import { NoteIcon } from "./icons";
import { clearDraft, draftKey, useDraft } from "../lib/drafts";
import { INPUT_CLASS, ModalCard, ModalFooter, ModalHeader } from "./ui";

/** Create or edit a secure note: a title plus a free-form encrypted body. */
export function NoteEditDialog({
  itemId,
  onClose,
  onSaved,
}: {
  itemId: string | null;
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const key = draftKey("note", itemId);
  // Scoped to this unlocked session; locking discards the draft.
  const restored = useDraft(key, { title, body }, (d) => {
    setTitle(d.title);
    setBody(d.body);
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
    (async () => {
      try {
        const d = await api.getItem(itemId);
        if (!alive) return;
        setTitle(d.title);
        setBody(d.notes); // the note body rides in `notes`
      } catch (e) {
        if (alive) setError(errorMessage(e));
      } finally {
        if (alive) setLoading(false);
      }
    })();
    return () => {
      alive = false;
    };
  }, [itemId, restored]);

  const save = async () => {
    if (!title.trim() && !body.trim()) {
      setError("Add a title or some text.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const id = await api.upsertSecureNote({ id: itemId, title, body });
      clearDraft(key);
      onSaved(id);
    } catch (e) {
      setError(errorMessage(e));
      setSaving(false);
    }
  };

  return (
    <Dialog label="Secure note" onClose={close} dismissible={!saving}>
      <ModalCard size="lg" scrollable>
        <ModalHeader
          icon={<NoteIcon className="h-4 w-4" />}
          title={itemId === null ? "New note" : "Edit note"}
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
              placeholder="Title"
              onChange={(e) => setTitle(e.target.value)}
              className={`${INPUT_CLASS} text-[14px] font-medium`}
              spellCheck={false}
            />
            <textarea
              value={body}
              placeholder="Write anything — recovery codes, secrets, notes… encrypted like everything else."
              onChange={(e) => setBody(e.target.value)}
              className={`${INPUT_CLASS} min-h-[220px] flex-1 resize-none leading-relaxed`}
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
