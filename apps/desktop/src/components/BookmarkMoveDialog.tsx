import { Dialog } from "./Dialog";
import { useId, useState } from "react";
import { api, errorMessage } from "../lib/api";
import { FolderIcon } from "./icons";
import { INPUT_CLASS, ModalCard, ModalFooter, ModalHeader } from "./ui";

export function BookmarkMoveDialog({
  ids,
  folders,
  onClose,
  onMoved,
}: {
  ids: string[];
  folders: string[];
  onClose: () => void;
  onMoved: (count: number) => void;
}) {
  const folderListId = useId();
  const [folder, setFolder] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const move = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      onMoved(await api.moveBookmarks(ids, folder));
    } catch (cause) {
      setError(errorMessage(cause));
      setBusy(false);
    }
  };

  return (
    <Dialog label="Move bookmarks" onClose={onClose}>
      <ModalCard size="md">
        <ModalHeader
          icon={<FolderIcon className="h-4 w-4" />}
          title={`Move ${ids.length} bookmark${ids.length === 1 ? "" : "s"}`}
        />
        <div className="px-5 py-4">
          <input
            autoFocus
            value={folder}
            list={folderListId}
            placeholder="Folder path (blank = top level)"
            onChange={(event) => setFolder(event.target.value)}
            onKeyDown={(event) => event.key === "Enter" && void move()}
            className={`${INPUT_CLASS} text-[14px]`}
            spellCheck={false}
          />
          <datalist id={folderListId}>
            {folders.map((known) => (
              <option key={known} value={known} />
            ))}
          </datalist>
          <p className="mt-2 text-[11px] text-neutral-500">
            Choose a folder, type a new “/”-separated path, or leave it blank to
            move the bookmarks to the top level.
          </p>
          {error && <p className="mt-2 text-[12px] text-red-400">{error}</p>}
        </div>
        <ModalFooter
          onCancel={onClose}
          submitLabel="Move"
          busyLabel="Moving…"
          busy={busy}
          onSubmit={() => void move()}
        />
      </ModalCard>
    </Dialog>
  );
}
