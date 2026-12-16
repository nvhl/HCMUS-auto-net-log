use std::time::{Duration, Instant};

use crate::config::{credentials_fingerprint, matches_ssid, AppConfig, Credentials};
use crate::portal::AuthType;

pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
pub const RETRY_DELAYS_MS: [u64; 4] = [800, 1500, 3000, 5000];
pub const STABILIZE_DELAYS_SECS: [u64; 3] = [3, 6, 10];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleAction {
    SleepIndefinitely,
    Keepalive,
    RetrySoon,
    Stabilize,
}

#[derive(Debug, Default)]
pub struct WaitScheduler {
    retry_step: usize,
    stabilize_step: usize,
    in_stabilize: bool,
}

impl WaitScheduler {
    pub fn on_network_event(&mut self) {
        self.retry_step = 0;
    }

    pub fn on_manual_or_config(&mut self) {
        self.retry_step = 0;
    }

    pub fn is_stabilizing(&self) -> bool {
        self.in_stabilize
    }

    pub fn next_wait(&mut self, action: ScheduleAction) -> Option<Duration> {
        match action {
            ScheduleAction::SleepIndefinitely => {
                self.retry_step = 0;
                self.stabilize_step = 0;
                self.in_stabilize = false;
                None
            }
            ScheduleAction::RetrySoon => {
                self.in_stabilize = false;
                self.stabilize_step = 0;
                if self.retry_step < RETRY_DELAYS_MS.len() {
                    let ms = RETRY_DELAYS_MS[self.retry_step];
                    self.retry_step += 1;
                    Some(Duration::from_millis(ms))
                } else {
                    self.retry_step = 0;
                    Some(KEEPALIVE_INTERVAL)
                }
            }
            ScheduleAction::Stabilize => {
                self.retry_step = 0;
                self.in_stabilize = true;
                self.stabilize_step = 1;
                Some(Duration::from_secs(STABILIZE_DELAYS_SECS[0]))
            }
            ScheduleAction::Keepalive => {
                self.retry_step = 0;
                if self.in_stabilize && self.stabilize_step < STABILIZE_DELAYS_SECS.len() {
                    let secs = STABILIZE_DELAYS_SECS[self.stabilize_step];
                    self.stabilize_step += 1;
                    Some(Duration::from_secs(secs))
                } else {
                    self.in_stabilize = false;
                    self.stabilize_step = 0;
                    Some(KEEPALIVE_INTERVAL)
                }
            }
        }
    }
}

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
    last_logon_balloon: Option<(String, Instant)>,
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

    pub fn should_notify_logon(&mut self, ssid: &str, now: Instant, cooldown: Duration) -> bool {
        let should = !matches!(
            &self.last_logon_balloon,
            Some((prev_ssid, prev_time))
                if prev_ssid.eq_ignore_ascii_case(ssid)
                    && now.saturating_duration_since(*prev_time) < cooldown
        );
        if should {
            self.last_logon_balloon = Some((ssid.to_string(), now));
        }
        should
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

    #[test]
    fn test_wait_scheduler_retries_fast_even_from_keepalive() {
        let mut sched = WaitScheduler::default();
        // Steady-state keepalive first
        assert_eq!(
            sched.next_wait(ScheduleAction::Keepalive),
            Some(KEEPALIVE_INTERVAL)
        );
        // Transient drop on keepalive tick must retry rapidly, NOT jump to 15s
        assert_eq!(
            sched.next_wait(ScheduleAction::RetrySoon),
            Some(Duration::from_millis(800))
        );
        assert_eq!(
            sched.next_wait(ScheduleAction::RetrySoon),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            sched.next_wait(ScheduleAction::RetrySoon),
            Some(Duration::from_millis(3000))
        );
        assert_eq!(
            sched.next_wait(ScheduleAction::RetrySoon),
            Some(Duration::from_millis(5000))
        );
        assert_eq!(
            sched.next_wait(ScheduleAction::RetrySoon),
            Some(KEEPALIVE_INTERVAL)
        );
    }

    #[test]
    fn test_wait_scheduler_runs_stabilize_steps_then_keepalive() {
        let mut sched = WaitScheduler::default();
        assert_eq!(
            sched.next_wait(ScheduleAction::Stabilize),
            Some(Duration::from_secs(3))
        );
        assert!(sched.is_stabilizing());
        assert_eq!(
            sched.next_wait(ScheduleAction::Keepalive),
            Some(Duration::from_secs(6))
        );
        assert_eq!(
            sched.next_wait(ScheduleAction::Keepalive),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            sched.next_wait(ScheduleAction::Keepalive),
            Some(KEEPALIVE_INTERVAL)
        );
        assert!(!sched.is_stabilizing());
    }

    #[test]
    fn test_balloon_cooldown_suppresses_rapid_duplicates() {
        let mut tracker = SessionTracker::default();
        let t0 = Instant::now();
        let cooldown = Duration::from_secs(20);

        assert!(tracker.should_notify_logon("HCMUS-TEACHER", t0, cooldown));
        assert!(!tracker.should_notify_logon(
            "HCMUS-TEACHER",
            t0 + Duration::from_secs(5),
            cooldown
        ));
        assert!(tracker.should_notify_logon(
            "HCMUS-STUDENT",
            t0 + Duration::from_secs(5),
            cooldown
        ));
        assert!(tracker.should_notify_logon(
            "HCMUS-STUDENT",
            t0 + Duration::from_secs(26),
            cooldown
        ));
    }
}
