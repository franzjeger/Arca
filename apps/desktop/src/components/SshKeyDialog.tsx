import { Dialog } from "./Dialog";
import { useState } from "react";
import { api, errorMessage } from "../lib/api";
import { SshIcon } from "./icons";
import { SshImportPanel } from "./SshImportPanel";
import { FieldLabel, INPUT_CLASS, ModalCard, ModalFooter, ModalHeader } from "./ui";

/** A new SSH key: generated in the vault, or taken from ~/.ssh (see
 *  `SshImportPanel`). Keys are create-only: the private seed is never shown,
 *  so there is nothing to edit later (beyond deleting the key). */
export function SshKeyDialog({
  onClose,
  onSaved,
}: {
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const [mode, setMode] = useState<"generate" | "import">("generate");
  const [comment, setComment] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const generate = async () => {
    // The button is disabled while saving, but Enter went straight here: key
    // auto-repeat generated a new key per keydown and filled the vault.
    if (saving) return;
    setSaving(true);
    setError(null);
    try {
      const id = await api.generateSshKey(comment.trim());
      onSaved(id);
    } catch (e) {
      setError(errorMessage(e));
      setSaving(false);
    }
  };

  return (
    <Dialog label="New SSH key" onClose={onClose}>
      <ModalCard size="md">
        <ModalHeader
          icon={<SshIcon className="h-4 w-4" />}
          title="New SSH key"
          right={
            <div role="tablist" className="flex rounded-xl bg-fill/6 p-0.5 text-[12px] ring-1 ring-line/10">
              {(["generate", "import"] as const).map((m) => (
                <button
                  key={m}
                  role="tab"
                  aria-selected={mode === m}
                  onClick={() => setMode(m)}
                  className={`rounded-lg px-2.5 py-1 transition-colors ${mode === m ? "bg-fill/12 font-medium text-neutral-100" : "text-neutral-400 hover:text-neutral-200"}`}
                >
                  {m === "generate" ? "Generate" : "Import from ~/.ssh"}
                </button>
              ))}
            </div>
          }
        />

        {mode === "import" ? (
          <SshImportPanel onImported={(ids) => onSaved(ids[0])} onClose={onClose} />
        ) : (
          <>
            <div className="space-y-3 px-5 py-4">
              <div>
                <FieldLabel>Comment / label</FieldLabel>
                <input
                  value={comment}
                  autoFocus
                  placeholder="frank@macbook"
                  onChange={(e) => setComment(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && void generate()}
                  className={INPUT_CLASS}
                  spellCheck={false}
                />
              </div>
              <p className="text-[12px] leading-relaxed text-neutral-500">
                A new Ed25519 key is generated inside the vault. The private key
                never leaves Arca — the ssh-agent signs with it in place. You'll get
                the public key to add to a server or GitHub.
              </p>
              {error && <p className="text-[12px] text-red-400">{error}</p>}
            </div>

            <ModalFooter
              onCancel={onClose}
              submitLabel="Generate key"
              busyLabel="Generating…"
              busy={saving}
              onSubmit={() => void generate()}
            />
          </>
        )}
      </ModalCard>
    </Dialog>
  );
}

/** Keys from ~/.ssh on their own, where people look for an import: next to
 *  "Import passwords" in Settings. */
export function SshImportDialog({
  onClose,
  onImported,
}: {
  onClose: () => void;
  onImported: (ids: string[]) => void;
}) {
  return (
    <Dialog label="Import SSH keys" onClose={onClose}>
      <ModalCard size="md">
        <ModalHeader
          icon={<SshIcon className="h-4 w-4" />}
          title="Import SSH keys"
        />
        <SshImportPanel onImported={onImported} onClose={onClose} />
      </ModalCard>
    </Dialog>
  );
}
