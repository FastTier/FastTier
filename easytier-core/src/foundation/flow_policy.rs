//! Cumulative-traffic policy for shared relay nodes.
//!
//! A policy is a list of thresholds. Once the bytes metered in the current
//! window reach a threshold, the matching action applies to every further
//! packet until the window resets. The highest reached threshold wins.
//!
//! Text form (the `flow_policy` flag):
//!
//! ```text
//! reset=30d,100GB:limit=2MB,500GB:block
//! ```
//!
//! * `reset=<duration>` optionally restarts the window; units `s`, `m`, `h`,
//!   `d`. Without it the counter only restarts with the process.
//! * `<size>:limit=<size>` throttles to that many bytes per second.
//! * `<size>:block` drops all further data packets.
//! * `<size>:disconnect` closes the connections the policy applies to; they
//!   are closed again for as long as the threshold stays reached.
//!
//! Sizes accept `B`, `K`, `M`, `G`, `T` (optionally followed by `B`, and for
//! rates an optional trailing `/s`) and use powers of 1024.

use std::{
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::foundation::token_bucket::{ArcByteLimiter, BucketConfig, ByteLimiter, TokenBucket};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowAction {
    /// Throttle to this many bytes per second.
    Limit(u64),
    /// Drop every data packet.
    Block,
    /// Drop every data packet and close the connection that carried it.
    Disconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowRule {
    pub threshold: u64,
    pub action: FlowAction,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowPolicy {
    /// Sorted by ascending threshold.
    rules: Vec<FlowRule>,
    reset: Option<Duration>,
}

impl FlowPolicy {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[FlowRule] {
        &self.rules
    }

    pub fn reset(&self) -> Option<Duration> {
        self.reset
    }

    /// Index of the rule in force after `total` bytes, if any.
    fn active_index(&self, total: u64) -> Option<usize> {
        self.rules
            .partition_point(|rule| rule.threshold <= total)
            .checked_sub(1)
    }
}

impl FromStr for FlowPolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut policy = FlowPolicy::default();
        for part in text.split([',', ';']).map(str::trim) {
            if part.is_empty() {
                continue;
            }
            if let Some(value) = part.strip_prefix("reset=") {
                policy.reset = Some(parse_duration(value)?);
                continue;
            }
            let (threshold, action) = part
                .split_once(':')
                .ok_or_else(|| format!("flow policy entry `{part}` must be `<size>:<action>`"))?;
            let threshold = parse_size(threshold)?;
            let action = match action.trim() {
                "block" => FlowAction::Block,
                "disconnect" => FlowAction::Disconnect,
                other => {
                    let rate = other.strip_prefix("limit=").ok_or_else(|| {
                        format!("unknown flow policy action `{other}`, expected `limit=<size>`, `block` or `disconnect`")
                    })?;
                    let rate = parse_size(rate.trim().trim_end_matches("/s"))?;
                    if rate == 0 {
                        return Err("flow policy limit must be greater than zero".to_owned());
                    }
                    FlowAction::Limit(rate)
                }
            };
            policy.rules.push(FlowRule { threshold, action });
        }
        if policy.reset == Some(Duration::ZERO) {
            return Err("flow policy reset must be greater than zero".to_owned());
        }
        policy.rules.sort_by_key(|rule| rule.threshold);
        if policy
            .rules
            .windows(2)
            .any(|pair| pair[0].threshold == pair[1].threshold)
        {
            return Err("flow policy thresholds must be distinct".to_owned());
        }
        Ok(policy)
    }
}

fn parse_size(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let digits_end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits_end);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("invalid size `{text}`"))?;
    let unit = unit.trim().to_ascii_uppercase();
    let unit = unit.strip_suffix('B').unwrap_or(&unit);
    let shift = match unit {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(format!("invalid size unit in `{text}`")),
    };
    number
        .checked_mul(1u64 << shift)
        .ok_or_else(|| format!("size `{text}` is too large"))
}

fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let digits_end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(digits_end);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("invalid duration `{text}`"))?;
    let unit_secs = match unit.trim() {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("invalid duration unit in `{text}`, use s/m/h/d")),
    };
    number
        .checked_mul(unit_secs)
        .map(Duration::from_secs)
        .ok_or_else(|| format!("duration `{text}` is too large"))
}

/// Cumulative byte counter with an optional restart window. It survives policy
/// changes so editing thresholds does not forgive traffic already used. With a
/// state file it also survives restarts: the total and the window start (wall
/// clock) are written at most every `PERSIST_INTERVAL` and when the meter drops.
pub struct FlowMeter {
    total: AtomicU64,
    /// Unix milliseconds at which the current window began.
    window_start_ms: AtomicU64,
    state_file: Option<PathBuf>,
    last_persisted_ms: AtomicU64,
    last_persisted_total: AtomicU64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FlowMeterState {
    total: u64,
    window_start_ms: u64,
}

const PERSIST_INTERVAL_MS: u64 = 10_000;

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

impl FlowMeter {
    pub fn new() -> Arc<Self> {
        Self::build(None, None)
    }

    /// A meter that keeps its counter in `path`. A missing, unreadable or
    /// expired file starts from zero. `reset` decides whether the stored
    /// window is still open.
    pub fn persistent(path: PathBuf, reset: Option<Duration>) -> Arc<Self> {
        let restored = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<FlowMeterState>(&bytes).ok())
            .filter(|state| {
                reset.is_none_or(|reset| {
                    u128::from(unix_ms().saturating_sub(state.window_start_ms)) < reset.as_millis()
                })
            });
        Self::build(Some(path), restored)
    }

    fn build(state_file: Option<PathBuf>, restored: Option<FlowMeterState>) -> Arc<Self> {
        let (total, window_start_ms) = restored
            .map(|state| (state.total, state.window_start_ms))
            .unwrap_or_else(|| (0, unix_ms()));
        Arc::new(Self {
            total: AtomicU64::new(total),
            window_start_ms: AtomicU64::new(window_start_ms),
            state_file,
            last_persisted_ms: AtomicU64::new(unix_ms()),
            last_persisted_total: AtomicU64::new(total),
        })
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    pub fn state_file(&self) -> Option<&Path> {
        self.state_file.as_deref()
    }

    fn add(&self, bytes: u64) {
        self.total.fetch_add(bytes, Ordering::Relaxed);
        self.persist_if_due();
    }

    fn persist_if_due(&self) {
        if self.state_file.is_none() {
            return;
        }
        let now = unix_ms();
        let last = self.last_persisted_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < PERSIST_INTERVAL_MS
            || self
                .last_persisted_ms
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        self.persist();
    }

    /// Write the counter unless it is unchanged since the last write.
    pub fn persist(&self) {
        let Some(path) = &self.state_file else {
            return;
        };
        let total = self.total();
        if self.last_persisted_total.swap(total, Ordering::Relaxed) == total {
            return;
        }
        let state = FlowMeterState {
            total,
            window_start_ms: self.window_start_ms.load(Ordering::Relaxed),
        };
        let Ok(bytes) = serde_json::to_vec(&state) else {
            return;
        };
        let temporary = path.with_extension("tmp");
        if let Err(error) = std::fs::write(&temporary, bytes)
            .and_then(|()| std::fs::rename(&temporary, path))
        {
            tracing::warn!(%error, path = %path.display(), "failed to persist flow meter");
        }
    }

    /// Restart the window when `reset` has elapsed. Returns true if it did.
    fn roll(&self, reset: Option<Duration>) -> bool {
        let Some(reset) = reset else {
            return false;
        };
        let now_ms = unix_ms();
        let start = self.window_start_ms.load(Ordering::Relaxed);
        if u128::from(now_ms.saturating_sub(start)) < reset.as_millis() {
            return false;
        }
        if self
            .window_start_ms
            .compare_exchange(start, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.total.store(0, Ordering::Relaxed);
            return true;
        }
        false
    }
}

impl Drop for FlowMeter {
    fn drop(&mut self) {
        self.persist();
    }
}

/// A policy plus the state its limit rules need. Shared by every limiter the
/// policy applies to, so thresholds count all of their traffic together.
pub struct FlowPolicyState {
    policy: FlowPolicy,
    meter: Arc<FlowMeter>,
    buckets: Vec<Option<Arc<TokenBucket>>>,
}

impl FlowPolicyState {
    pub fn new(policy: FlowPolicy, meter: Arc<FlowMeter>) -> Arc<Self> {
        let buckets = policy
            .rules
            .iter()
            .map(|rule| match rule.action {
                FlowAction::Limit(bps) => Some(TokenBucket::new_from_cfg(
                    BucketConfig::with_default_capacity(bps),
                )),
                FlowAction::Block | FlowAction::Disconnect => None,
            })
            .collect();
        Arc::new(Self {
            policy,
            meter,
            buckets,
        })
    }

    pub fn meter(&self) -> Arc<FlowMeter> {
        self.meter.clone()
    }

    pub fn policy(&self) -> &FlowPolicy {
        &self.policy
    }

    /// Whether the rule in force closes connections.
    fn disconnecting(&self) -> bool {
        self.policy
            .active_index(self.meter.total())
            .is_some_and(|index| self.policy.rules[index].action == FlowAction::Disconnect)
    }

    /// Admit `bytes` against the policy and count them if admitted.
    fn admit(&self, bytes: u64) -> bool {
        self.meter.roll(self.policy.reset);
        if let Some(index) = self.policy.active_index(self.meter.total()) {
            match self.policy.rules[index].action {
                FlowAction::Block | FlowAction::Disconnect => return false,
                FlowAction::Limit(_) => {
                    if let Some(bucket) = &self.buckets[index]
                        && !bucket.try_consume(bytes)
                    {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Applies a [`FlowPolicyState`] in front of an optional static limiter.
pub(crate) struct FlowPolicyLimiter {
    state: Arc<FlowPolicyState>,
    inner: Option<ArcByteLimiter>,
}

impl FlowPolicyLimiter {
    pub(crate) fn new(state: Arc<FlowPolicyState>, inner: Option<ArcByteLimiter>) -> Self {
        Self { state, inner }
    }
}

impl ByteLimiter for FlowPolicyLimiter {
    fn try_consume(&self, bytes: u64) -> bool {
        if !self.state.admit(bytes) {
            return false;
        }
        if let Some(inner) = &self.inner
            && !inner.try_consume(bytes)
        {
            return false;
        }
        self.state.meter.add(bytes);
        true
    }

    fn metered_bytes(&self) -> u64 {
        self.state.meter.total()
    }

    fn should_disconnect(&self) -> bool {
        self.state.disconnecting()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(text: &str) -> (FlowPolicyLimiter, Arc<FlowMeter>) {
        let meter = FlowMeter::new();
        let state = FlowPolicyState::new(text.parse().unwrap(), meter.clone());
        (FlowPolicyLimiter::new(state, None), meter)
    }

    #[test]
    fn parses_rules_sorted_with_units() {
        let policy: FlowPolicy = "reset=30d, 2G:block, 1GB:limit=2MB/s".parse().unwrap();
        assert_eq!(policy.reset(), Some(Duration::from_secs(30 * 86_400)));
        assert_eq!(
            policy.rules(),
            &[
                FlowRule {
                    threshold: 1 << 30,
                    action: FlowAction::Limit(2 << 20)
                },
                FlowRule {
                    threshold: 2 << 30,
                    action: FlowAction::Block
                },
            ]
        );
    }

    #[test]
    fn empty_text_is_empty_policy() {
        assert!("".parse::<FlowPolicy>().unwrap().is_empty());
        assert!(" ; ,".parse::<FlowPolicy>().unwrap().is_empty());
    }

    #[test]
    fn rejects_malformed_policies() {
        for bad in [
            "10GB",
            "10GB:drop",
            "10GB:limit=0",
            "10GB:limit=",
            "xGB:block",
            "10QB:block",
            "reset=5",
            "reset=0s",
            "1G:block,1024M:block",
            "99999999999T:block",
        ] {
            assert!(bad.parse::<FlowPolicy>().is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn below_first_threshold_is_unrestricted_and_counted() {
        let (limiter, meter) = limiter("1K:block");
        assert!(limiter.try_consume(512));
        assert!(limiter.try_consume(400));
        assert_eq!(meter.total(), 912);
        assert_eq!(limiter.metered_bytes(), 912);
    }

    #[test]
    fn block_rule_drops_after_threshold() {
        let (limiter, meter) = limiter("1K:block");
        assert!(limiter.try_consume(1024));
        assert!(!limiter.try_consume(1));
        assert_eq!(meter.total(), 1024);
    }

    #[test]
    fn disconnect_rule_drops_and_asks_for_the_connection_to_close() {
        let (limiter, _meter) = limiter("1K:limit=1,2K:disconnect");
        assert!(limiter.try_consume(1024));
        assert!(!limiter.should_disconnect());
        assert!(limiter.try_consume(1024));
        assert!(!limiter.try_consume(1));
        assert!(limiter.should_disconnect());
    }

    #[test]
    fn limit_rule_throttles_and_later_block_wins() {
        // Limit applies from 1000B at 8196 B/s (the bucket's minimum rate).
        let (limiter, meter) = limiter("1000B:limit=1,3000B:block");
        assert!(limiter.try_consume(1000));
        // Now throttled: the fresh bucket admits one second worth, then stops.
        let mut admitted = 0u64;
        for _ in 0..100 {
            if limiter.try_consume(1000) {
                admitted += 1000;
            }
            if meter.total() >= 3000 {
                break;
            }
        }
        assert!(admitted > 0, "throttled phase should still pass some data");
        assert!(meter.total() >= 3000);
        assert!(!limiter.try_consume(1), "block threshold reached");
    }

    #[test]
    fn inner_limiter_rejection_does_not_count_bytes() {
        struct Deny;
        impl ByteLimiter for Deny {
            fn try_consume(&self, _bytes: u64) -> bool {
                false
            }
        }
        let meter = FlowMeter::new();
        let state = FlowPolicyState::new("1K:block".parse().unwrap(), meter.clone());
        let limiter = FlowPolicyLimiter::new(state, Some(Arc::new(Deny)));
        assert!(!limiter.try_consume(10));
        assert_eq!(meter.total(), 0);
    }

    #[test]
    fn meter_survives_policy_replacement() {
        let (limiter, meter) = limiter("10K:block");
        assert!(limiter.try_consume(600));
        let state = FlowPolicyState::new("500B:block".parse().unwrap(), meter.clone());
        let replaced = FlowPolicyLimiter::new(state, None);
        assert!(!replaced.try_consume(1), "carried-over usage is not forgiven");
    }

    #[test]
    fn persistent_meter_survives_restart_and_honours_the_window() {
        let dir = std::env::temp_dir().join(format!("flow-meter-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("meter.json");
        let _ = std::fs::remove_file(&path);

        let meter = FlowMeter::persistent(path.clone(), None);
        meter.add(4096);
        drop(meter);
        let restored = FlowMeter::persistent(path.clone(), None);
        assert_eq!(restored.total(), 4096);
        drop(restored);

        // A window that ended while the process was down starts over.
        let state = FlowMeterState {
            total: 4096,
            window_start_ms: unix_ms() - 5_000,
        };
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        assert_eq!(
            FlowMeter::persistent(path.clone(), Some(Duration::from_secs(1))).total(),
            0
        );
        assert_eq!(
            FlowMeter::persistent(path.clone(), Some(Duration::from_secs(3600))).total(),
            4096
        );
        std::fs::write(&path, b"garbage").unwrap();
        assert_eq!(FlowMeter::persistent(path, None).total(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn window_reset_restores_traffic() {
        let (limiter, meter) = limiter("reset=1s,100B:block");
        assert!(limiter.try_consume(100));
        assert!(!limiter.try_consume(1));
        std::thread::sleep(Duration::from_millis(1100));
        assert!(limiter.try_consume(1));
        assert_eq!(meter.total(), 1);
    }
}
