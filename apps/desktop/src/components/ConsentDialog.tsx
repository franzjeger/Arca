import { Dialog } from "./Dialog";
import { api, errorMessage, type FillConsent } from "../lib/api";
import { KeyIcon } from "./icons";
import { toastError, type ToastMessage } from "../lib/toast";

/**
 * Blocking Allow/Deny prompt shown when "Confirm before autofill" is on. The
 * bridge thread is parked waiting for the answer, so every path must resolve
 * exactly once; dismissing counts as Deny.
 */
export function ConsentDialog({
  request,
  onResolved,
  onToast,
}: {
  request: FillConsent;
  onResolved: () => void;
  onToast: (msg: ToastMessage) => void;
}) {
  const answer = (approved: boolean) => {
    api
      .resolveAutofillConsent(request.id, approved)
      .catch((e) => onToast(toastError(errorMessage(e))));
    onResolved();
  };

  return (
    <Dialog label="Allow autofill?" onClose={() => answer(false)}>
      <div className="arca-card-elevated w-full max-w-sm rounded-3xl border border-hairline bg-panel">
        <div className="flex flex-col items-center gap-3 px-7 pt-7 pb-3 text-center">
          <div className="flex h-13 w-13 items-center justify-center rounded-2xl bg-accent/15 ring-1 ring-accent/35">
            <KeyIcon className="h-6 w-6 text-accent" />
          </div>
          <h2 className="text-[16px] font-semibold tracking-tight text-neutral-50">
            Allow autofill?
          </h2>
          <p className="text-[13px] leading-relaxed text-neutral-400">
            Fill{" "}
            <span className="font-medium text-neutral-100">
              {request.account || request.title}
            </span>{" "}
            into{" "}
            <span className="font-medium text-neutral-100">{request.site}</span>
            ?
          </p>
        </div>

        <div className="flex gap-2.5 px-7 py-5">
          <button
            autoFocus
            onClick={() => answer(false)}
            className="flex-1 rounded-xl bg-fill/5 py-2.5 text-[13px] font-medium text-neutral-200 ring-1 ring-line/12 transition-colors hover:bg-fill/10"
          >
            Deny
          </button>
          <button
            onClick={() => answer(true)}
            className="flex-1 rounded-xl bg-accent py-2.5 text-[13px] font-semibold text-white shadow-[0_4px_14px_rgba(59,130,246,0.3)] transition-all hover:bg-accent/90"
          >
            Allow
          </button>
        </div>
      </div>
    </Dialog>
  );
}
