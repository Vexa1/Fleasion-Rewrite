//! Per-host TLS version fallback for intercepted connections.
//!
//! Roblox's TLS client rejects a proxy certificate by closing the connection
//! right after the handshake, before it sends a request, and the proxy cannot
//! see which part of the certificate it disliked. The one knob that is cheap to
//! try is the protocol version: Apple's TLS stack and Roblox's HTTP stack place
//! different constraints on a session depending on the negotiated version.
//!
//! The rule here is deliberately small. A connection that completes the
//! handshake and then ends without a single byte of plaintext is counted as a
//! rejection for that host. Two rejections pin that host to the other version
//! for the rest of the run; the first request that arrives on the pinned
//! version is reported as the version that works. A host is switched at most
//! once, so a client that rejects both versions cannot make the proxy flap.

use std::collections::HashMap;
use std::sync::Mutex;

use rustls::ProtocolVersion;

use crate::tls::InterceptTlsVersion;

/// How many post-handshake rejections pin a host to the other version.
pub const SWITCH_AFTER_REJECTIONS: u32 = 2;

/// What a post-handshake rejection did to one host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// Counted, still below [`SWITCH_AFTER_REJECTIONS`].
    Counted(u32),
    /// The threshold was reached and the host now uses this policy.
    Switched(InterceptTlsVersion),
    /// Both versions have already been rejected for this host.
    Exhausted,
}

#[derive(Debug, Default)]
struct HostVerdict {
    rejections: u32,
    pinned: Option<InterceptTlsVersion>,
    confirmed: bool,
}

/// Which TLS version each intercepted host should be served with.
#[derive(Debug)]
pub struct InterceptTlsState {
    configured: InterceptTlsVersion,
    hosts: Mutex<HashMap<String, HostVerdict>>,
}

impl InterceptTlsState {
    /// State for one proxy run with the user's configured policy.
    #[must_use]
    pub fn new(configured: InterceptTlsVersion) -> Self {
        Self {
            configured,
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// The policy the user chose.
    #[must_use]
    pub fn configured(&self) -> InterceptTlsVersion {
        self.configured
    }

    /// Policy for the next connection to `host`.
    #[must_use]
    pub fn version_for(&self, host: &str) -> InterceptTlsVersion {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(host)
            .and_then(|verdict| verdict.pinned)
            .unwrap_or(self.configured)
    }

    /// The policy a host is pinned to, if it was switched.
    #[must_use]
    pub fn pinned(&self, host: &str) -> Option<InterceptTlsVersion> {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(host)
            .and_then(|verdict| verdict.pinned)
    }

    /// How many rejections `host` has accumulated since its last switch.
    #[must_use]
    pub fn rejections(&self, host: &str) -> u32 {
        self.hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(host)
            .map_or(0, |verdict| verdict.rejections)
    }

    /// Count one connection that closed right after its handshake.
    ///
    /// `used` is the policy the connection was served with; `negotiated` is what
    /// the handshake actually picked, which is the only way to tell the two
    /// versions apart under [`InterceptTlsVersion::Auto`].
    pub fn note_rejected(
        &self,
        host: &str,
        used: InterceptTlsVersion,
        negotiated: Option<ProtocolVersion>,
    ) -> Rejection {
        let mut hosts = self
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verdict = hosts.entry(host.to_owned()).or_default();
        verdict.rejections += 1;
        if verdict.rejections < SWITCH_AFTER_REJECTIONS {
            return Rejection::Counted(verdict.rejections);
        }
        if verdict.pinned.is_some() {
            // The other version was already tried for this host.
            verdict.rejections = 0;
            return Rejection::Exhausted;
        }

        let next = used.alternate().or_else(|| match negotiated {
            Some(ProtocolVersion::TLSv1_2) => Some(InterceptTlsVersion::Tls13Only),
            Some(ProtocolVersion::TLSv1_3) => Some(InterceptTlsVersion::Tls12Only),
            _ => None,
        });
        let Some(next) = next else {
            verdict.rejections = 0;
            return Rejection::Exhausted;
        };
        verdict.pinned = Some(next);
        verdict.rejections = 0;
        verdict.confirmed = false;
        Rejection::Switched(next)
    }

    /// Record that a request arrived for `host`.
    ///
    /// Returns the pinned policy the first time a switched host serves a
    /// request, so the caller can log which version works. Later requests
    /// return `None`.
    pub fn note_request(&self, host: &str) -> Option<InterceptTlsVersion> {
        let mut hosts = self
            .hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let verdict = hosts.get_mut(host)?;
        match verdict.pinned {
            Some(pinned) if !verdict.confirmed => {
                verdict.confirmed = true;
                Some(pinned)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "clientsettingscdn.roblox.com";

    #[test]
    fn two_rejections_switch_a_host_to_the_other_version() {
        let state = InterceptTlsState::new(InterceptTlsVersion::Tls12Only);
        assert_eq!(
            state.version_for(HOST),
            InterceptTlsVersion::Tls12Only,
            "the configured policy is used first"
        );

        assert_eq!(
            state.note_rejected(HOST, InterceptTlsVersion::Tls12Only, None),
            Rejection::Counted(1)
        );
        assert_eq!(state.version_for(HOST), InterceptTlsVersion::Tls12Only);

        assert_eq!(
            state.note_rejected(HOST, InterceptTlsVersion::Tls12Only, None),
            Rejection::Switched(InterceptTlsVersion::Tls13Only)
        );
        assert_eq!(state.version_for(HOST), InterceptTlsVersion::Tls13Only);
        assert_eq!(state.rejections(HOST), 0, "the counter restarts");
    }

    #[test]
    fn a_switched_host_is_confirmed_once_and_never_flaps() {
        let state = InterceptTlsState::new(InterceptTlsVersion::Tls12Only);
        state.note_rejected(HOST, InterceptTlsVersion::Tls12Only, None);
        state.note_rejected(HOST, InterceptTlsVersion::Tls12Only, None);

        assert_eq!(
            state.note_request(HOST),
            Some(InterceptTlsVersion::Tls13Only),
            "the first request reports the working version"
        );
        assert_eq!(state.note_request(HOST), None, "reported once");

        // Two rejections on the pinned version do not switch back.
        state.note_rejected(HOST, InterceptTlsVersion::Tls13Only, None);
        assert_eq!(
            state.note_rejected(HOST, InterceptTlsVersion::Tls13Only, None),
            Rejection::Exhausted
        );
        assert_eq!(state.version_for(HOST), InterceptTlsVersion::Tls13Only);
    }

    #[test]
    fn auto_switches_from_the_version_that_was_negotiated() {
        let state = InterceptTlsState::new(InterceptTlsVersion::Auto);
        state.note_rejected(
            HOST,
            InterceptTlsVersion::Auto,
            Some(ProtocolVersion::TLSv1_3),
        );
        assert_eq!(
            state.note_rejected(
                HOST,
                InterceptTlsVersion::Auto,
                Some(ProtocolVersion::TLSv1_3)
            ),
            Rejection::Switched(InterceptTlsVersion::Tls12Only)
        );
        assert_eq!(state.version_for(HOST), InterceptTlsVersion::Tls12Only);
    }

    #[test]
    fn hosts_are_tracked_independently() {
        let state = InterceptTlsState::new(InterceptTlsVersion::Tls12Only);
        state.note_rejected("apis.roblox.com", InterceptTlsVersion::Tls12Only, None);
        state.note_rejected("apis.roblox.com", InterceptTlsVersion::Tls12Only, None);

        assert_eq!(
            state.version_for("apis.roblox.com"),
            InterceptTlsVersion::Tls13Only
        );
        assert_eq!(state.version_for(HOST), InterceptTlsVersion::Tls12Only);
        assert_eq!(state.pinned(HOST), None);
        assert_eq!(state.configured(), InterceptTlsVersion::Tls12Only);
    }

    #[test]
    fn a_host_without_rejections_has_no_verdict() {
        let state = InterceptTlsState::new(InterceptTlsVersion::Tls13Only);
        assert_eq!(state.note_request(HOST), None);
        assert_eq!(state.rejections(HOST), 0);
        assert_eq!(state.version_for(HOST), InterceptTlsVersion::Tls13Only);
    }
}
