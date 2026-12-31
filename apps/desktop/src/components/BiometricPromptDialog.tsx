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
      <div className="arca-card-elevated w-full max-w-sm space-y-5 rounded-3xl border border-hairline bg-panel p-7 text-center">
        <div className="arca-bio-pulse mx-auto flex h-14 w-14 items-center justify-center rounded-2xl bg-accent/15 text-accent ring-1 ring-accent/35">
          <TouchIdIcon className="h-7 w-7" />
        </div>
        <div className="space-y-1.5">
          <h2 className="text-[16px] font-semibold tracking-tight text-neutral-50">
            Touch the fingerprint sensor
          </h2>
          {prompt.reason && (
            <p className="text-[13px] leading-relaxed text-neutral-400">
              Arca is trying to {prompt.reason}.
            </p>
          )}
        </div>
        {prompt.hint && (
          <p
            role="status"
            className="rounded-xl bg-fill/4 px-3 py-2 text-[12px] text-neutral-300 ring-1 ring-line/8"
          >
            {prompt.hint}
          </p>
        )}
        <div className="pt-0.5">
          <button
            type="button"
            onClick={cancel}
            className="w-full rounded-xl bg-fill/6 py-2.5 text-[13px] font-medium text-neutral-200 ring-1 ring-line/12 transition-colors hover:bg-fill/10"
          >
            Cancel
          </button>
        </div>
      </div>
    </Dialog>
  );
}
