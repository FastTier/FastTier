//! Negotiation of the number of parallel physical tunnels to one peer.
//!
//! Each end advertises its wish in the handshake `features` list, so an
//! official peer simply ignores it and the pair stays on a single tunnel.

use crate::proto::common::Flags;

pub(crate) const FEATURE_PREFIX: &str = "parallel-conns-v1=";
pub(crate) const MIN_CONNECTIONS: u32 = 1;
pub(crate) const MAX_CONNECTIONS: u32 = 16;
const DISABLED: &str = "off";

/// What the local end wants: `None` when parallel tunnels are disabled.
pub(crate) fn local_wish(flags: &Flags) -> Option<u32> {
    (!flags.disable_parallel_connections)
        .then(|| flags.parallel_connections.clamp(MIN_CONNECTIONS, MAX_CONNECTIONS))
}

pub(crate) fn local_feature(flags: &Flags) -> String {
    match local_wish(flags) {
        Some(count) => format!("{FEATURE_PREFIX}{count}"),
        None => format!("{FEATURE_PREFIX}{DISABLED}"),
    }
}

fn remote_wish(features: &[String]) -> Option<u32> {
    features
        .iter()
        .find_map(|feature| feature.strip_prefix(FEATURE_PREFIX))
        .and_then(|value| value.parse::<u32>().ok())
        .map(|count| count.clamp(MIN_CONNECTIONS, MAX_CONNECTIONS))
}

/// The agreed tunnel count: the average of both wishes rounded half up, and a
/// single tunnel as soon as either end disables the feature or lacks it.
pub(crate) fn negotiate(local: Option<u32>, remote_features: &[String]) -> u32 {
    match (local, remote_wish(remote_features)) {
        (Some(local), Some(remote)) => ((local + remote + 1) / 2).clamp(MIN_CONNECTIONS, MAX_CONNECTIONS),
        _ => MIN_CONNECTIONS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(count: u32, disabled: bool) -> Flags {
        Flags {
            parallel_connections: count,
            disable_parallel_connections: disabled,
            ..Default::default()
        }
    }

    fn remote(flags: &Flags) -> Vec<String> {
        vec!["liveness-echo-v1".to_owned(), local_feature(flags)]
    }

    #[test]
    fn target_is_the_rounded_average_of_both_wishes() {
        let (a, b) = (flags(1, false), flags(5, false));
        assert_eq!(negotiate(local_wish(&a), &remote(&b)), 3);
        assert_eq!(negotiate(local_wish(&b), &remote(&a)), 3);
        assert_eq!(negotiate(local_wish(&flags(2, false)), &remote(&flags(1, false))), 2);
        assert_eq!(negotiate(local_wish(&flags(16, false)), &remote(&flags(16, false))), 16);
    }

    #[test]
    fn either_end_disabling_or_lacking_the_feature_keeps_one_tunnel() {
        let on = flags(8, false);
        let off = flags(8, true);
        assert_eq!(negotiate(local_wish(&on), &remote(&off)), 1);
        assert_eq!(negotiate(local_wish(&off), &remote(&on)), 1);
        assert_eq!(negotiate(local_wish(&on), &["liveness-echo-v1".to_owned()]), 1);
        assert_eq!(
            negotiate(local_wish(&on), &[format!("{FEATURE_PREFIX}garbage")]),
            1
        );
    }

    #[test]
    fn wishes_are_clamped_to_the_supported_range() {
        assert_eq!(local_wish(&flags(0, false)), Some(1));
        assert_eq!(local_wish(&flags(99, false)), Some(MAX_CONNECTIONS));
        assert_eq!(
            negotiate(Some(16), &[format!("{FEATURE_PREFIX}1000")]),
            16
        );
    }
}
