//! AuthnRequests bound to the browser that started the login.
//!
//! When the agent sends a browser to the IdP it also sets a cookie naming the
//! AuthnRequest, and a response is only accepted if its `InResponseTo` names
//! a request in the cookie the same browser sends with it. Another browser's
//! (an attacker's) response does not match, which closes login CSRF: a
//! signed response for the attacker's account, auto-posted from the victim's
//! browser, answers a request the victim's browser never made.
//!
//! The cookie carries the state itself: `<request-id>.<issued>.<mac>`, with
//! an HMAC-SHA256 over the ID and issue time under a key that is generated
//! when the provider starts and never leaves memory. Nothing is stored per
//! redirect, so unauthenticated requests cannot fill a store and push out
//! the logins of real users. The only server-side state is the set of
//! requests already answered (one entry per successful login, kept for
//! [`REQUEST_TTL_SECS`]), so each request is answered at most once.
//!
//! A browser keeps up to [`MAX_PENDING_PER_BROWSER`] requests in the cookie
//! (entries separated by `~`), so logins started in several tabs at once
//! each complete.

use anyhow::{anyhow, Result};
use ring::hmac;
use ring::rand::SystemRandom;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// How long an issued AuthnRequest may be answered, in seconds.
pub(crate) const REQUEST_TTL_SECS: u64 = 600;

/// The most AuthnRequests one browser's cookie carries; the oldest is
/// dropped first. It only bounds the cookie: one browser's logins cannot
/// affect another's.
pub(crate) const MAX_PENDING_PER_BROWSER: usize = 4;

/// Seconds since the Unix epoch.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// An AuthnRequest a browser is waiting on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingRequest {
    pub request_id: String,
    /// When it was issued, in seconds since the Unix epoch.
    pub issued: u64,
}

impl PendingRequest {
    fn is_live(&self, now: u64) -> bool {
        now.saturating_sub(self.issued) < REQUEST_TTL_SECS
    }
}

/// Signs and checks the request cookie, and remembers answered requests.
pub(crate) struct RequestBinding {
    key: hmac::Key,
    /// Requests already answered, with when they would have expired.
    answered: Mutex<HashMap<String, u64>>,
}

impl RequestBinding {
    pub(crate) fn new() -> Result<Self> {
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
            .map_err(|_| anyhow!("could not generate the SAML request-binding key"))?;
        Ok(Self {
            key,
            answered: Mutex::new(HashMap::new()),
        })
    }

    fn signed_text(request_id: &str, issued: u64) -> String {
        format!("{request_id}.{issued}")
    }

    /// The cookie value carrying `pending`.
    pub(crate) fn encode(&self, pending: &[PendingRequest]) -> String {
        pending
            .iter()
            .map(|p| {
                let text = Self::signed_text(&p.request_id, p.issued);
                let tag = hmac::sign(&self.key, text.as_bytes());
                format!("{text}.{}", hex::encode(tag.as_ref()))
            })
            .collect::<Vec<_>>()
            .join("~")
    }

    /// The requests in a cookie value that this provider issued and that may
    /// still be answered, newest first. Anything else is ignored.
    pub(crate) fn decode(&self, value: &str, now: u64) -> Vec<PendingRequest> {
        let mut pending: Vec<PendingRequest> = value
            .split('~')
            .take(MAX_PENDING_PER_BROWSER)
            .filter_map(|entry| {
                let mut parts = entry.split('.');
                let (id, issued, tag) = (parts.next()?, parts.next()?, parts.next()?);
                if parts.next().is_some() || id.is_empty() {
                    return None;
                }
                let issued: u64 = issued.parse().ok()?;
                let tag = hex::decode(tag).ok()?;
                hmac::verify(&self.key, Self::signed_text(id, issued).as_bytes(), &tag).ok()?;
                let pending = PendingRequest {
                    request_id: id.to_string(),
                    issued,
                };
                pending.is_live(now).then_some(pending)
            })
            .collect();
        pending.sort_by_key(|p| std::cmp::Reverse(p.issued));
        pending
    }

    /// Record that `request` has been answered. False if it was before.
    pub(crate) fn consume(&self, request: &PendingRequest, now: u64) -> bool {
        let Ok(mut answered) = self.answered.lock() else {
            return false;
        };
        // Only successful logins are recorded, so this stays small.
        answered.retain(|_, expires| *expires > now);
        answered
            .insert(
                request.request_id.clone(),
                request.issued + REQUEST_TTL_SECS,
            )
            .is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(id: &str, issued: u64) -> PendingRequest {
        PendingRequest {
            request_id: id.to_string(),
            issued,
        }
    }

    #[test]
    fn a_cookie_round_trips() {
        let binding = RequestBinding::new().unwrap();
        let pending = vec![request("_id-b", 1_000), request("_id-a", 990)];
        let value = binding.encode(&pending);
        assert_eq!(binding.decode(&value, 1_100), pending);
    }

    #[test]
    fn a_request_expires() {
        let binding = RequestBinding::new().unwrap();
        let value = binding.encode(&[request("_id", 1_000)]);
        assert_eq!(
            binding.decode(&value, 1_000 + REQUEST_TTL_SECS - 1).len(),
            1
        );
        assert!(binding.decode(&value, 1_000 + REQUEST_TTL_SECS).is_empty());
    }

    #[test]
    fn a_forged_or_foreign_cookie_is_ignored() {
        let binding = RequestBinding::new().unwrap();
        let other = RequestBinding::new().unwrap();
        let value = binding.encode(&[request("_id", 1_000)]);

        // Another provider's key.
        assert!(other.decode(&value, 1_000).is_empty());
        // Another request ID, or a later issue time, under the same MAC.
        let tag = value.rsplit('.').next().unwrap();
        for forged in [format!("_other.1000.{tag}"), format!("_id.1500.{tag}")] {
            assert!(binding.decode(&forged, 1_000).is_empty(), "{forged}");
        }
        for junk in [
            "",
            "~",
            "_id",
            "_id.1000",
            "_id.x.00",
            "_id.1000.zz",
            "a.b.c.d",
        ] {
            assert!(binding.decode(junk, 1_000).is_empty(), "{junk}");
        }
    }

    #[test]
    fn a_request_is_answered_once() {
        let binding = RequestBinding::new().unwrap();
        let first = request("_id", 1_000);
        assert!(binding.consume(&first, 1_010));
        assert!(!binding.consume(&first, 1_020));
        assert!(binding.consume(&request("_id-2", 1_000), 1_020));
    }
}
