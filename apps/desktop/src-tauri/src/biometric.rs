//! Biometric (Touch ID on macOS, Windows Hello on Windows, fprintd on Linux)
//! gate for quick unlock.
//!
//! This is a *presence* gate placed in front of the keychain-backed quick
//! unlock: before the app uses the stored device key to unlock the vault, the
//! device owner must authenticate with their device biometric (falling back to
//! the login password on macOS/Windows). It does **not** change how the device
//! key is stored.
//!
//! Security note: the device key itself stays protected by the OS keychain
//! (see `vault-store`), not by this prompt. A process running as the same user
//! (threat T9 in `THREAT_MODEL.md`, explicitly out of scope) could still read
//! the keychain entry directly without passing this prompt. OS-enforced
//! biometric gating of the key itself (a `SecAccessControl`-protected keychain
//! item that the OS will not release without Touch ID) is the stronger,
//! Apple-equivalent design and is tracked as a hardening follow-up.
//!
//! The unsafe interop lives in `robius-authentication` (macOS) and the
//! `vault-winhello` crate (Windows); on Linux we talk to `fprintd` over the
//! system D-Bus with pure-Rust `zbus`. This module uses only safe APIs, so the
//! crate-wide `#![forbid(unsafe_code)]` still holds.

/// Cancel an in-progress biometric prompt, if the platform's prompt is driven
/// in-app (Linux `fprintd`). No-op on macOS and Windows, which own their own
/// native cancellation dialogs.
#[cfg(not(target_os = "linux"))]
pub fn cancel() {}

/// Whether biometric authentication is wired on this platform.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub fn available() -> bool {
    true
}

/// Windows: Hello, parented to the app's main window.
///
/// The parenting is the fix. The previous implementation (robius) parented the
/// prompt to the DESKTOP window — which cannot legitimately take focus for it —
/// and then forced focus with a synthesized Alt keypress; interrupted half-way,
/// that left Alt logically held and the keyboard unusable until logout.
/// A prompt parented to a real visible window takes focus by itself.
///
/// Still blocking, so the same rule as ever applies — and applies HARDER here:
/// the caller must not be the main thread, because the dialog needs our message
/// pump alive to paint and to hand focus back afterwards.
#[cfg(target_os = "windows")]
pub fn authenticate(app: Option<&tauri::AppHandle>, reason: &str) -> Result<(), String> {
    use tauri::Manager;
    let hwnd = app
        .and_then(|a| a.get_webview_window("main"))
        .and_then(|w| w.hwnd().ok())
        .ok_or_else(|| "No window to attach the Windows Hello prompt to.".to_string())?;
    vault_winhello::verify(hwnd.0 as isize, &format!("Arca is trying to {reason}."))
}

/// Whether biometric authentication is wired on this platform.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn available() -> bool {
    false
}

/// Prompt the device owner to authenticate. `Ok(())` means they succeeded;
/// `Err(message)` means they cancelled, failed, or biometrics are unavailable.
///
/// `reason` is shown to the user as "Arca is trying to <reason>".
/// This call **blocks** until the user responds, so callers must not hold the
/// app-state lock while invoking it.
#[cfg(target_os = "macos")]
pub fn authenticate(_app: Option<&tauri::AppHandle>, reason: &str) -> Result<(), String> {
    use robius_authentication::{
        AndroidText, BiometricStrength, Context, PolicyBuilder, Text, WindowsText,
    };

    let policy = PolicyBuilder::new()
        .biometrics(Some(BiometricStrength::Strong))
        // Allow the login password / Apple Watch as a fallback when a finger
        // isn't recognised, so the user is never locked out of quick unlock.
        .password(true)
        .companion(true)
        .build()
        .ok_or_else(|| "Biometric authentication is not available on this device.".to_string())?;

    let text = Text {
        // `apple` is shown on macOS, `windows` on Windows (Windows Hello); the
        // remaining field is required by the struct but unused on both.
        android: AndroidText {
            title: reason,
            subtitle: None,
            description: None,
        },
        apple: reason,
        windows: WindowsText::new("Arca", reason)
            .unwrap_or_else(|| WindowsText::new_truncated("Arca", reason)),
    };

    // robius 0.3 answers through a callback; this function's contract is to
    // block until the user has. The context stays alive until then. If the
    // prompt is torn down without an answer the sender drops, and that is a
    // refusal, never a success and never a hang.
    let (answered, answer) = std::sync::mpsc::channel();
    let context = Context::new(());
    context
        .authenticate(text, &policy, move |result| {
            let _ = answered.send(result);
        })
        .map_err(|e| format!("Verification could not start ({e:?})."))?;
    match answer.recv() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("Verification was not confirmed ({e:?}).")),
        Err(_) => Err("Verification ended without an answer.".to_string()),
    }
}

/// On platforms without a biometric provider wired up yet, this is a no-op so
/// the existing (non-biometric) quick unlock keeps working unchanged.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn authenticate(_app: Option<&tauri::AppHandle>, _reason: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(target_os = "linux")]
pub use linux::{authenticate, available, cancel};

#[cfg(target_os = "linux")]
mod linux {
    use serde::Serialize;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::{Duration, Instant};
    use tauri::Emitter;
    use zbus::blocking::{Connection, Proxy};
    use zbus::zvariant::{OwnedObjectPath, Value};

    const FPRINT_DEST: &str = "net.reactivated.Fprint";
    const FPRINT_MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
    const FPRINT_MANAGER_IFACE: &str = "net.reactivated.Fprint.Manager";
    const FPRINT_DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";
    const NOTIFY_DEST: &str = "org.freedesktop.Notifications";
    const NOTIFY_PATH: &str = "/org/freedesktop/Notifications";
    const NOTIFY_IFACE: &str = "org.freedesktop.Notifications";
    const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
    const POLL_STEP: Duration = Duration::from_millis(80);

    static ACTIVE_LOCK: Mutex<()> = Mutex::new(());
    static ACTIVE_CANCEL: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

    #[derive(Clone, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct PromptEvent<'a> {
        active: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hint: Option<&'a str>,
    }

    fn emit_prompt(
        app: Option<&tauri::AppHandle>,
        active: bool,
        reason: Option<&str>,
        hint: Option<&str>,
    ) {
        if let Some(app) = app {
            let _ = app.emit(
                "biometric-prompt",
                PromptEvent {
                    active,
                    reason,
                    hint,
                },
            );
        }
    }

    /// Cancel an active Linux fingerprint prompt immediately.
    pub fn cancel() {
        let Ok(slot) = ACTIVE_CANCEL.lock() else {
            return;
        };
        let Some(flag) = slot.as_ref() else {
            return;
        };
        // Relaxed: standalone one-way cancellation bit polled by `wait_for_match`
        // with no associated shared-memory publication requiring acquire/release.
        flag.store(true, Ordering::Relaxed);
    }

    fn default_device_path(conn: &Connection) -> Option<OwnedObjectPath> {
        let manager =
            Proxy::new(conn, FPRINT_DEST, FPRINT_MANAGER_PATH, FPRINT_MANAGER_IFACE).ok()?;
        manager.call("GetDefaultDevice", &()).ok()
    }

    fn has_enrolled_prints(conn: &Connection, device_path: &OwnedObjectPath) -> bool {
        let Ok(device) = Proxy::new(conn, FPRINT_DEST, device_path.as_str(), FPRINT_DEVICE_IFACE)
        else {
            return false;
        };
        device
            .call::<_, _, Vec<String>>("ListEnrolledFingers", &("",))
            .map(|fingers| !fingers.is_empty())
            .unwrap_or(false)
    }

    /// True when `fprintd` reports a fingerprint reader with at least one
    /// enrolled finger for the current user.
    pub fn available() -> bool {
        let Ok(conn) = Connection::system() else {
            return false;
        };
        default_device_path(&conn).is_some_and(|path| has_enrolled_prints(&conn, &path))
    }

    /// Floating desktop notification shown while `fprintd` waits for a finger.
    /// Critical + transient urgency lets KDE Plasma / GNOME paint the prompt
    /// directly over fullscreen apps without stealing keyboard focus or
    /// switching virtual desktops, then dismiss it automatically on completion.
    struct DesktopNotice {
        conn: Option<Connection>,
        id: u32,
    }

    impl DesktopNotice {
        fn new() -> Self {
            Self {
                conn: Connection::session().ok(),
                id: 0,
            }
        }

        fn show(&mut self, reason: &str, hint: &str) {
            let Some(conn) = &self.conn else { return };
            let Ok(proxy) = Proxy::new(conn, NOTIFY_DEST, NOTIFY_PATH, NOTIFY_IFACE) else {
                return;
            };
            let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
            hints.insert("urgency", Value::U8(2));
            hints.insert("transient", Value::Bool(true));
            hints.insert("category", Value::from("device"));
            let body = format!("{hint}\nArca is trying to {reason}.");
            let actions: Vec<&str> = Vec::new();
            if let Ok(id) = proxy.call::<_, _, u32>(
                "Notify",
                &(
                    "Arca",
                    self.id,
                    "arca",
                    "Touch ID — Arca",
                    body.as_str(),
                    actions,
                    hints,
                    30_000i32,
                ),
            ) {
                self.id = id;
            }
        }

        fn close(&mut self) {
            if self.id == 0 {
                return;
            }
            let id = std::mem::take(&mut self.id);
            let Some(conn) = &self.conn else { return };
            let Ok(proxy) = Proxy::new(conn, NOTIFY_DEST, NOTIFY_PATH, NOTIFY_IFACE) else {
                return;
            };
            let _: Result<(), _> = proxy.call("CloseNotification", &(id,));
        }
    }

    struct ClaimGuard<'a> {
        device: Proxy<'a>,
        app: Option<&'a tauri::AppHandle>,
        notice: DesktopNotice,
    }

    impl Drop for ClaimGuard<'_> {
        fn drop(&mut self) {
            let _: Result<(), _> = self.device.call("VerifyStop", &());
            let _: Result<(), _> = self.device.call("Release", &());
            if let Ok(mut slot) = ACTIVE_CANCEL.lock() {
                *slot = None;
            }
            self.notice.close();
            emit_prompt(self.app, false, None, None);
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum VerifyOutcome {
        Matched,
        Retry(&'static str),
        Failed(&'static str),
    }

    pub(super) fn classify_status(status: &str, done: bool) -> VerifyOutcome {
        match status {
            "verify-match" => VerifyOutcome::Matched,
            "verify-no-match" if done => VerifyOutcome::Failed("Fingerprint was not recognized."),
            "verify-no-match" => VerifyOutcome::Retry("Fingerprint not recognized — try again."),
            "verify-retry-scan" => VerifyOutcome::Retry("Could not read fingerprint — try again."),
            "verify-swipe-too-short" => {
                VerifyOutcome::Retry("Touch lasted too briefly — try again.")
            }
            "verify-finger-not-centered" => {
                VerifyOutcome::Retry("Center your finger on the sensor.")
            }
            "verify-remove-and-retry" => {
                VerifyOutcome::Retry("Lift your finger and touch the sensor again.")
            }
            "verify-disconnected" => VerifyOutcome::Failed("Fingerprint sensor was disconnected."),
            _ if done => VerifyOutcome::Failed("Fingerprint verification failed."),
            _ => VerifyOutcome::Retry("Touch the fingerprint sensor."),
        }
    }

    /// Prompt the user via `fprintd` (`net.reactivated.Fprint`).
    ///
    /// On Linux machines without a fingerprint reader or enrolled prints, this
    /// stays a no-op so keychain-only quick unlock continues to behave as
    /// before; callers requiring a hard verification gate check `available()`
    /// first (e.g. `reauth::authorize`).
    pub fn authenticate(app: Option<&tauri::AppHandle>, reason: &str) -> Result<(), String> {
        let Ok(conn) = Connection::system() else {
            return Ok(());
        };
        let Some(device_path) = default_device_path(&conn) else {
            return Ok(());
        };
        if !has_enrolled_prints(&conn, &device_path) {
            return Ok(());
        }

        let _active = ACTIVE_LOCK
            .try_lock()
            .map_err(|_| "Another fingerprint check is already in progress.".to_string())?;

        let device = Proxy::new(
            &conn,
            FPRINT_DEST,
            device_path.as_str(),
            FPRINT_DEVICE_IFACE,
        )
        .map_err(|e| format!("Could not connect to fingerprint sensor ({e})."))?;

        let _: () = device
            .call("Claim", &("",))
            .map_err(|e| format!("Fingerprint sensor is busy ({e})."))?;

        let cancelled = Arc::new(AtomicBool::new(false));
        if let Ok(mut slot) = ACTIVE_CANCEL.lock() {
            *slot = Some(Arc::clone(&cancelled));
        }
        let mut guard = ClaimGuard {
            device: device.clone(),
            app,
            notice: DesktopNotice::new(),
        };

        let signals = device
            .receive_signal("VerifyStatus")
            .map_err(|e| format!("Could not listen for fingerprint events ({e})."))?;

        let _: () = device
            .call("VerifyStart", &("any",))
            .map_err(|e| format!("Could not start fingerprint verification ({e})."))?;

        guard.notice.show(reason, "Touch the fingerprint sensor.");
        emit_prompt(
            app,
            true,
            Some(reason),
            Some("Touch the fingerprint sensor."),
        );

        let (tx, rx) = mpsc::channel();
        // Dedicated connection-owned reader thread: `ClaimGuard::drop` stops
        // verification and closes the bus match when we exit.
        let signal_conn = conn.clone();
        std::thread::spawn(move || {
            let _keep_conn = signal_conn;
            for msg in signals {
                if let Ok((status, done)) = msg.body().deserialize::<(String, bool)>() {
                    let _ = tx.send((status, done));
                    if done {
                        break;
                    }
                }
            }
        });

        wait_for_match(app, reason, &cancelled, &rx, &mut guard.notice)
    }

    fn wait_for_match(
        app: Option<&tauri::AppHandle>,
        reason: &str,
        cancelled: &AtomicBool,
        rx: &mpsc::Receiver<(String, bool)>,
        notice: &mut DesktopNotice,
    ) -> Result<(), String> {
        let deadline = Instant::now() + VERIFY_TIMEOUT;
        loop {
            // Relaxed: pairs with `cancel()`; only this atomic boolean's value
            // is observed, with no dependent state to synchronize.
            if cancelled.load(Ordering::Relaxed) {
                return Err("Fingerprint verification cancelled.".to_string());
            }
            if Instant::now() >= deadline {
                return Err("Fingerprint verification timed out.".to_string());
            }
            match rx.recv_timeout(POLL_STEP) {
                Ok((status, done)) => match classify_status(&status, done) {
                    VerifyOutcome::Matched => return Ok(()),
                    VerifyOutcome::Retry(hint) => {
                        notice.show(reason, hint);
                        emit_prompt(app, true, Some(reason), Some(hint));
                    }
                    VerifyOutcome::Failed(msg) => return Err(msg.to_string()),
                },
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("Fingerprint verification ended unexpectedly.".to_string());
                }
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux::{classify_status, VerifyOutcome};

    #[test]
    fn fprintd_verify_statuses_map_cleanly() {
        assert_eq!(
            classify_status("verify-match", true),
            VerifyOutcome::Matched
        );
        assert!(matches!(
            classify_status("verify-no-match", true),
            VerifyOutcome::Failed(_)
        ));
        assert!(matches!(
            classify_status("verify-no-match", false),
            VerifyOutcome::Retry(_)
        ));
        assert!(matches!(
            classify_status("verify-retry-scan", false),
            VerifyOutcome::Retry(_)
        ));
        assert!(matches!(
            classify_status("verify-finger-not-centered", false),
            VerifyOutcome::Retry(_)
        ));
        assert!(matches!(
            classify_status("verify-disconnected", true),
            VerifyOutcome::Failed(_)
        ));
    }
}
