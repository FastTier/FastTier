//! Traffic / bandwidth limits with calendar reset cycles.

use serde::{Deserialize, Serialize};

const DAY: i64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResetCycle {
    Never,
    Daily,
    /// `weekday`: 0 = Monday .. 6 = Sunday.
    Weekly { weekday: u8 },
    /// Day of month 1..=31, clamped to the month length.
    Monthly { day: u8 },
    /// Every `n` days counted from the local day containing `anchor_unix`.
    EveryNDays { n: u32, anchor_unix: i64 },
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    let next = if m == 12 {
        days_from_civil(y + 1, 1, 1)
    } else {
        days_from_civil(y, m + 1, 1)
    };
    next - days_from_civil(y, m, 1)
}

fn monthly_day(y: i64, m: i64, day: u8) -> i64 {
    let d = i64::from(day.clamp(1, 31)).min(days_in_month(y, m));
    days_from_civil(y, m, d)
}

fn shift_month(y: i64, m: i64, delta: i64) -> (i64, i64) {
    let index = y * 12 + (m - 1) + delta;
    (index.div_euclid(12), index.rem_euclid(12) + 1)
}

fn local_day(unix: i64, tz_offset_min: i32) -> i64 {
    (unix + i64::from(tz_offset_min) * 60).div_euclid(DAY)
}

fn day_to_unix(day: i64, tz_offset_min: i32) -> i64 {
    day * DAY - i64::from(tz_offset_min) * 60
}

/// Start (inclusive) and end (exclusive) of the usage period containing `now`.
/// `None` boundaries mean the period is unbounded.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Period {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

pub fn period(cycle: &ResetCycle, now: i64, tz_offset_min: i32) -> Period {
    let today = local_day(now, tz_offset_min);
    let (start_day, end_day) = match cycle {
        ResetCycle::Never => return Period { start: None, end: None },
        ResetCycle::Daily => (today, today + 1),
        ResetCycle::Weekly { weekday } => {
            let current = (today + 3).rem_euclid(7);
            let target = i64::from((*weekday).min(6));
            let back = (current - target).rem_euclid(7);
            (today - back, today - back + 7)
        }
        ResetCycle::Monthly { day } => {
            let (y, m, _) = civil_from_days(today);
            let this = monthly_day(y, m, *day);
            if today >= this {
                let (ny, nm) = shift_month(y, m, 1);
                (this, monthly_day(ny, nm, *day))
            } else {
                let (py, pm) = shift_month(y, m, -1);
                (monthly_day(py, pm, *day), this)
            }
        }
        ResetCycle::EveryNDays { n, anchor_unix } => {
            let n = i64::from((*n).max(1));
            let anchor = local_day(*anchor_unix, tz_offset_min);
            let k = (today - anchor).div_euclid(n);
            (anchor + k * n, anchor + (k + 1) * n)
        }
    };
    Period {
        start: Some(day_to_unix(start_day, tz_offset_min)),
        end: Some(day_to_unix(end_day, tz_offset_min)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OnExceed {
    Throttle { rate_bps: u64 },
    Block,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LimitPolicy {
    /// `org`, `network`, `node`, `terminal` or `user`; informational.
    pub scope: String,
    #[serde(default)]
    pub traffic_bytes: Option<u64>,
    #[serde(default)]
    pub bandwidth_up_bps: Option<u64>,
    #[serde(default)]
    pub bandwidth_down_bps: Option<u64>,
    pub cycle: ResetCycle,
    pub on_exceed: OnExceed,
    /// Bytes already used in the current period.
    #[serde(default)]
    pub used_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct EvaluateRequest {
    pub policies: Vec<LimitPolicy>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Verdict {
    Allow {
        up_bps: Option<u64>,
        down_bps: Option<u64>,
    },
    Throttle {
        up_bps: Option<u64>,
        down_bps: Option<u64>,
        reasons: Vec<String>,
    },
    Block {
        reasons: Vec<String>,
    },
}

fn min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

/// Combines every scope that applies to a flow: the strictest value wins.
pub fn evaluate(req: &EvaluateRequest) -> Verdict {
    let mut up = None;
    let mut down = None;
    let mut throttle: Option<u64> = None;
    let mut throttle_reasons = Vec::new();
    let mut block_reasons = Vec::new();
    for policy in &req.policies {
        up = min_opt(up, policy.bandwidth_up_bps);
        down = min_opt(down, policy.bandwidth_down_bps);
        let exceeded = policy
            .traffic_bytes
            .is_some_and(|cap| policy.used_bytes >= cap);
        if !exceeded {
            continue;
        }
        match &policy.on_exceed {
            OnExceed::Block => block_reasons.push(policy.scope.clone()),
            OnExceed::Throttle { rate_bps } => {
                throttle = min_opt(throttle, Some(*rate_bps));
                throttle_reasons.push(policy.scope.clone());
            }
        }
    }
    if !block_reasons.is_empty() {
        return Verdict::Block {
            reasons: block_reasons,
        };
    }
    if let Some(rate) = throttle {
        return Verdict::Throttle {
            up_bps: min_opt(up, Some(rate)),
            down_bps: min_opt(down, Some(rate)),
            reasons: throttle_reasons,
        };
    }
    Verdict::Allow {
        up_bps: up,
        down_bps: down,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-03 12:00:00 UTC, a Thursday.
    const NOW: i64 = 1_796_299_200;

    fn start(cycle: ResetCycle, tz: i32) -> i64 {
        period(&cycle, NOW, tz).start.unwrap()
    }

    #[test]
    fn civil_round_trip() {
        for day in [-1000, 0, 10_000, 20_790] {
            let (y, m, d) = civil_from_days(day);
            assert_eq!(days_from_civil(y, m, d), day);
        }
        assert_eq!(civil_from_days(local_day(NOW, 0)), (2026, 12, 3));
    }

    #[test]
    fn daily_and_weekly() {
        assert_eq!(start(ResetCycle::Daily, 0), NOW - 12 * 3600);
        // Weekly on Monday: 2026-11-30.
        let monday = start(ResetCycle::Weekly { weekday: 0 }, 0);
        assert_eq!(civil_from_days(local_day(monday, 0)), (2026, 11, 30));
        // Weekly on Thursday resets today.
        let thursday = start(ResetCycle::Weekly { weekday: 3 }, 0);
        assert_eq!(civil_from_days(local_day(thursday, 0)), (2026, 12, 3));
    }

    #[test]
    fn monthly_clamps_to_month_length() {
        let p = period(&ResetCycle::Monthly { day: 31 }, NOW, 0);
        // Dec 3 < Dec 31, so the period started on Nov 30 (clamped).
        assert_eq!(civil_from_days(local_day(p.start.unwrap(), 0)), (2026, 11, 30));
        assert_eq!(civil_from_days(local_day(p.end.unwrap(), 0)), (2026, 12, 31));
        let p = period(&ResetCycle::Monthly { day: 1 }, NOW, 0);
        assert_eq!(civil_from_days(local_day(p.start.unwrap(), 0)), (2026, 12, 1));
        assert_eq!(civil_from_days(local_day(p.end.unwrap(), 0)), (2027, 1, 1));
    }

    #[test]
    fn every_n_days_counts_from_anchor() {
        let anchor = NOW - 10 * DAY;
        let p = period(&ResetCycle::EveryNDays { n: 7, anchor_unix: anchor }, NOW, 0);
        assert_eq!(p.end.unwrap() - p.start.unwrap(), 7 * DAY);
        assert!(p.start.unwrap() <= NOW && NOW < p.end.unwrap());
    }

    #[test]
    fn timezone_shifts_the_boundary() {
        // UTC+8: local midnight is 16:00 UTC the previous day.
        let utc = start(ResetCycle::Daily, 0);
        let cst = start(ResetCycle::Daily, 480);
        assert_eq!(utc - cst, 8 * 3600);
    }

    fn policy(scope: &str, cap: Option<u64>, used: u64, on: OnExceed) -> LimitPolicy {
        LimitPolicy {
            scope: scope.into(),
            traffic_bytes: cap,
            bandwidth_up_bps: None,
            bandwidth_down_bps: Some(1000),
            cycle: ResetCycle::Monthly { day: 1 },
            on_exceed: on,
            used_bytes: used,
        }
    }

    #[test]
    fn strictest_scope_wins() {
        let verdict = evaluate(&EvaluateRequest {
            policies: vec![
                policy("org", Some(100), 10, OnExceed::Block),
                policy("user", Some(50), 60, OnExceed::Throttle { rate_bps: 200 }),
            ],
        });
        assert_eq!(
            verdict,
            Verdict::Throttle {
                up_bps: Some(200),
                down_bps: Some(200),
                reasons: vec!["user".into()],
            }
        );
        let blocked = evaluate(&EvaluateRequest {
            policies: vec![
                policy("org", Some(100), 100, OnExceed::Block),
                policy("user", Some(50), 60, OnExceed::Throttle { rate_bps: 200 }),
            ],
        });
        assert_eq!(blocked, Verdict::Block { reasons: vec!["org".into()] });
    }
}
