import { api, type BiometricPromptState } from "../lib/api";
import { Dialog } from "./Dialog";
import { TouchIdIcon } from "./icons";

/**
 * In-app prompt shown on Linux while `fprintd` is actively waiting for a
 * fingerprint. macOS (Touch ID) and Windows (Windows Hello) paint their own
 * native system sheets, so they never emit `biometric-prompt`.
 */
export function BiometricPromptDialog({
  prompt,
}: {
  prompt: BiometricPromptState;
}) {
  if (!prompt.active) return null;

  const cancel = () => {
    void api.cancelBiometricPrompt();
  };

  return (
    <Dialog label="Fingerprint verification" onClose={cancel}>
      <div className="w-full max-w-sm space-y-4 rounded-2xl border border-hairline bg-panel p-6 text-center shadow-2xl">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-accent/15 text-accent">
          <TouchIdIcon className="h-6 w-6" />
        </div>
        <div className="space-y-1">
          <h2 className="text-[15px] font-semibold text-neutral-100">
            Touch the fingerprint sensor
          </h2>
          {prompt.reason && (
            <p className="text-[13px] text-neutral-400">
              Arca is trying to {prompt.reason}.
            </p>
          )}
        </div>
        {prompt.hint && (
          <p role="status" className="text-[12px] text-neutral-300">
            {prompt.hint}
          </p>
        )}
        <div className="pt-1">
          <button
            type="button"
            onClick={cancel}
            className="w-full rounded-lg bg-fill/5 py-2 text-[13px] font-medium text-neutral-200 ring-1 ring-line/15 hover:bg-fill/10"
          >
            Cancel
          </button>
        </div>
      </div>
    </Dialog>
  );
}
