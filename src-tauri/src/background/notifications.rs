//! System warning scheduling for the macOS helper.
//! Authorization is requested by the foreground tray app. The helper checks
//! the same bundle-scoped authorization before every schedule attempt.

use block2::RcBlock;
use objc2_foundation::{NSBundle, NSError, NSString};
use objc2_user_notifications::{
    UNAlertStyle, UNAuthorizationOptions, UNAuthorizationStatus, UNMutableNotificationContent,
    UNNotificationRequest, UNNotificationSetting, UNNotificationSettings, UNUserNotificationCenter,
};
use std::{ptr::NonNull, sync::mpsc, time::Duration};

const APP_BUNDLE_ID: &str = "io.timelimit.desktop.observe";
pub(super) const COMPLETION_TIMEOUT: Duration = Duration::from_secs(10);

fn accepted_schedule(authorized: bool, scheduled: Option<bool>) -> bool {
    authorized && scheduled == Some(true)
}

pub(super) fn request_authorization() {
    if !expected_bundle_identity() {
        return;
    }
    let center = UNUserNotificationCenter::currentNotificationCenter();
    let completion = RcBlock::new(|_granted, _error| {});
    center.requestAuthorizationWithOptions_completionHandler(
        UNAuthorizationOptions::Alert,
        &completion,
    );
}

fn expected_bundle_identity() -> bool {
    let bundle_id = NSBundle::mainBundle()
        .bundleIdentifier()
        .map(|identifier| identifier.to_string());
    bundle_identity_matches(bundle_id.as_deref())
}

fn bundle_identity_matches(bundle_id: Option<&str>) -> bool {
    bundle_id == Some(APP_BUNDLE_ID)
}

fn settings_allow_alert(authorized: bool, alert_enabled: bool, style_enabled: bool) -> bool {
    authorized && alert_enabled && style_enabled
}

pub(super) struct NotificationClient {
    center: objc2::rc::Retained<UNUserNotificationCenter>,
}

impl NotificationClient {
    pub(super) fn new() -> Option<Self> {
        if !expected_bundle_identity() {
            return None;
        }
        Some(Self {
            center: UNUserNotificationCenter::currentNotificationCenter(),
        })
    }

    /// Completes true only when the system accepts the request; it does not
    /// prove that macOS displays an on-screen alert.
    pub(super) fn schedule_warning(&self, exhausted: bool) -> mpsc::Receiver<bool> {
        let content = UNMutableNotificationContent::new();
        let title = NSString::from_str("TimeLimit");
        let body = NSString::from_str(if exhausted {
            "The time limit has been reached."
        } else {
            "One minute remains. Save work now; this app may be closed."
        });
        content.setTitle(&title);
        content.setBody(&body);
        let identifier = NSString::from_str("timelimit-exhaustion-warning");
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
            &identifier,
            &content,
            None,
        );
        let (sender, receiver) = mpsc::channel();
        let center = self.center.clone();
        let sender = std::cell::RefCell::new(Some(sender));
        let settings_completion = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
            // SAFETY: UserNotifications supplies a non-null settings object for
            // the duration of its completion callback.
            let settings = unsafe { settings.as_ref() };
            let can_alert = settings_allow_alert(
                settings.authorizationStatus() == UNAuthorizationStatus::Authorized,
                settings.alertSetting() == UNNotificationSetting::Enabled,
                settings.alertStyle() != UNAlertStyle::None,
            );
            if !can_alert {
                if let Some(sender) = sender.borrow_mut().take() {
                    let _ = sender.send(false);
                }
                return;
            }
            let completion_sender = std::cell::RefCell::new(sender.borrow_mut().take());
            let add_completion = RcBlock::new(move |error: *mut NSError| {
                if let Some(sender) = completion_sender.borrow_mut().take() {
                    let _ = sender.send(accepted_schedule(true, Some(error.is_null())));
                }
            });
            center.addNotificationRequest_withCompletionHandler(&request, Some(&add_completion));
        });
        self.center
            .getNotificationSettingsWithCompletionHandler(&settings_completion);
        receiver
    }
}

#[cfg(test)]
mod tests {
    use super::{accepted_schedule, bundle_identity_matches, settings_allow_alert};

    #[test]
    fn denied_or_failed_notification_is_not_counted_as_scheduled() {
        assert!(!accepted_schedule(false, Some(true))); // denied or unknown
        assert!(!accepted_schedule(true, Some(false))); // add returned an error
        assert!(!accepted_schedule(true, None)); // completion failed or timed out
        assert!(accepted_schedule(true, Some(true)));
    }

    #[test]
    fn notification_permission_alone_does_not_establish_alert_visibility() {
        assert!(settings_allow_alert(true, true, true));
        assert!(!settings_allow_alert(false, true, true));
        assert!(!settings_allow_alert(true, false, true));
        assert!(!settings_allow_alert(true, true, false));
    }

    #[test]
    fn authorization_request_requires_the_packaged_app_bundle_identity() {
        assert!(bundle_identity_matches(Some(
            "io.timelimit.desktop.observe"
        )));
        assert!(!bundle_identity_matches(Some("org.example.dev")));
        assert!(!bundle_identity_matches(None));
    }
}
