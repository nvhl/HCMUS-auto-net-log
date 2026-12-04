use crate::config::{credentials_fingerprint, matches_ssid, AppConfig, Credentials};
use crate::portal::AuthType;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisual {
    Green,
    Amber,
    Gray,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiSnapshot {
    pub visual: TrayVisual,
    pub status_line: String,
    pub tooltip: String,
}

impl Default for UiSnapshot {
    fn default() -> Self {
        Self {
            visual: TrayVisual::Gray,
            status_line: "○ Đang kiểm tra mạng Wi-Fi...".to_string(),
            tooltip: "AutoLogNet - Đang khởi động".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginDecision {
    SkipInactive(String),
    SkipDisabled(String),
    NeedTermsConsent,
    ProceedAnonymous,
    ProceedPassword { user: String, pass: String },
    HaltedMissingCreds,
    HaltedAuthFailed,
}

#[derive(Debug, Default)]
pub struct SessionTracker {
    auth_failed_halt: Option<(String, u64)>,
    missing_creds_notified_ssid: Option<String>,
    last_authorized_ssid: Option<String>,
}

impl SessionTracker {
    pub fn decide_action(
        &mut self,
        ssid: Option<&str>,
        config: &AppConfig,
        creds: &Credentials,
        auth_type: AuthType,
        manual_trigger: bool,
    ) -> LoginDecision {
        let Some(raw_ssid) = ssid.map(|s| s.trim()).filter(|s| !s.is_empty()) else {
            return LoginDecision::SkipInactive("Chưa kết nối Wi-Fi".to_string());
        };

        if manual_trigger {
            self.clear_halts();
        } else {
            if !matches_ssid(raw_ssid, &config.ssid_keywords) {
                return LoginDecision::SkipInactive(format!("Ngoài mạng trường ({raw_ssid})"));
            }
            if !config.auto_login {
                return LoginDecision::SkipDisabled(format!("{raw_ssid} (Tạm tắt tự động)"));
            }
        }

        if !config.terms_accepted {
            return LoginDecision::NeedTermsConsent;
        }

        match auth_type {
            AuthType::Anonymous => LoginDecision::ProceedAnonymous,
            AuthType::Password => {
                if creds.username.trim().is_empty() || creds.password.is_empty() {
                    return LoginDecision::HaltedMissingCreds;
                }
                let fp = credentials_fingerprint(creds);
                if let Some((ref halted_ssid, halted_fp)) = self.auth_failed_halt {
                    if halted_ssid.eq_ignore_ascii_case(raw_ssid) && halted_fp == fp {
                        return LoginDecision::HaltedAuthFailed;
                    }
                }
                LoginDecision::ProceedPassword {
                    user: creds.username.trim().to_string(),
                    pass: creds.password.clone(),
                }
            }
        }
    }

    /// Records a password authentication failure for (ssid, cred_fingerprint).
    /// Returns `true` only on the first halt for this pair so notifications fire once.
    pub fn record_password_failure(&mut self, ssid: &str, cred_fingerprint: u64) -> bool {
        let already = self
            .auth_failed_halt
            .as_ref()
            .map(|(s, fp)| s.eq_ignore_ascii_case(ssid) && *fp == cred_fingerprint)
            .unwrap_or(false);
        self.auth_failed_halt = Some((ssid.to_string(), cred_fingerprint));
        !already
    }

    /// Returns `true` only on the first time missing credentials are encountered on this SSID.
    pub fn record_missing_creds_notified(&mut self, ssid: &str) -> bool {
        let already = self
            .missing_creds_notified_ssid
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case(ssid))
            .unwrap_or(false);
        self.missing_creds_notified_ssid = Some(ssid.to_string());
        !already
    }

    pub fn record_authorized(&mut self, ssid: &str) {
        self.last_authorized_ssid = Some(ssid.to_string());
        if self
            .missing_creds_notified_ssid
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case(ssid))
            .unwrap_or(false)
        {
            self.missing_creds_notified_ssid = None;
        }
    }

    pub fn clear_halts(&mut self) {
        self.auth_failed_halt = None;
        self.missing_creds_notified_ssid = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepted_config() -> AppConfig {
        AppConfig {
            terms_accepted: true,
            ..AppConfig::default()
        }
    }

    #[test]
    fn test_password_failure_halts_until_credentials_change_or_manual_retry() {
        let mut tracker = SessionTracker::default();
        let cfg = accepted_config();
        let bad_creds = Credentials {
            username: "gv_demo".into(),
            password: "wrong".into(),
        };

        // First attempt proceeds
        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-TEACHER"),
                &cfg,
                &bad_creds,
                AuthType::Password,
                false
            ),
            LoginDecision::ProceedPassword {
                user: "gv_demo".into(),
                pass: "wrong".into()
            }
        );

        // Failure recorded -> notifies once, then halts background retries
        let fp = credentials_fingerprint(&bad_creds);
        assert!(tracker.record_password_failure("HCMUS-TEACHER", fp));
        assert!(!tracker.record_password_failure("HCMUS-TEACHER", fp));
        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-TEACHER"),
                &cfg,
                &bad_creds,
                AuthType::Password,
                false
            ),
            LoginDecision::HaltedAuthFailed
        );

        // Changing password unlocks retry automatically
        let updated_creds = Credentials {
            username: "gv_demo".into(),
            password: "correct".into(),
        };
        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-TEACHER"),
                &cfg,
                &updated_creds,
                AuthType::Password,
                false
            ),
            LoginDecision::ProceedPassword {
                user: "gv_demo".into(),
                pass: "correct".into()
            }
        );

        // Manual retry clears halt even with same credentials
        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-TEACHER"),
                &cfg,
                &bad_creds,
                AuthType::Password,
                true
            ),
            LoginDecision::ProceedPassword {
                user: "gv_demo".into(),
                pass: "wrong".into()
            }
        );
    }

    #[test]
    fn test_anonymous_network_ignores_empty_teacher_credentials() {
        let mut tracker = SessionTracker::default();
        let cfg = accepted_config();
        let empty = Credentials::default();

        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-STUDENT"),
                &cfg,
                &empty,
                AuthType::Anonymous,
                false
            ),
            LoginDecision::ProceedAnonymous
        );
        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-TEACHER"),
                &cfg,
                &empty,
                AuthType::Password,
                false
            ),
            LoginDecision::HaltedMissingCreds
        );
    }

    #[test]
    fn test_terms_not_accepted_blocks_silent_login() {
        let mut tracker = SessionTracker::default();
        let cfg = AppConfig::default(); // terms_accepted == false
        let creds = Credentials {
            username: "gv_demo".into(),
            password: "pw".into(),
        };

        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-STUDENT"),
                &cfg,
                &creds,
                AuthType::Anonymous,
                false
            ),
            LoginDecision::NeedTermsConsent
        );
        assert_eq!(
            tracker.decide_action(
                Some("HCMUS-TEACHER"),
                &cfg,
                &creds,
                AuthType::Password,
                false
            ),
            LoginDecision::NeedTermsConsent
        );
    }
}
