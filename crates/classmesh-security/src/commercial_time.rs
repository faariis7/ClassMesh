//! Synthetic signed time, not an OS-authenticated boot or durable time source.
use crate::commercial_grant::{decode, decode_json_object, id, uuid};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

const MAX_SAFE: u64 = 9_007_199_254_740_991;
const MAX_ELAPSED: u64 = 37 * 86_400_000;

#[derive(Clone, Copy)]
pub struct TimeRequest<'a> {
    pub device: &'a str,
    pub challenge: &'a str,
    pub boot: &'a str,
    pub sent_ms: u64,
    pub received_ms: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeCheckpoint {
    device: String,
    challenge: String,
    boot: String,
    anchor_ms: u64,
    last_ms: u64,
    anchor_floor: u64,
    floor: u64,
    anchor_issuance_floor: Option<u64>,
}
// Private wire adapter. Recovered arithmetic is checked before observation.
#[derive(Serialize, Deserialize)]
#[serde(remote = "TimeCheckpoint", deny_unknown_fields)]
pub(crate) struct TimeCheckpointWire {
    device: String,
    challenge: String,
    boot: String,
    anchor_ms: u64,
    last_ms: u64,
    anchor_floor: u64,
    floor: u64,
    // Keep the original wire field so existing canonical records are readable.
    #[serde(
        rename = "anchor_server_time",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    anchor_issuance_floor: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeUncertain;
impl TimeCheckpoint {
    pub(crate) fn valid_retained_for_device(&self, device: &str) -> bool {
        self.device == device
            && id(device)
            && uuid(&self.challenge)
            && uuid(&self.boot)
            && self.anchor_ms <= self.last_ms
            && self.last_ms <= MAX_SAFE
            && self.last_ms - self.anchor_ms <= MAX_ELAPSED
            && self.floor <= MAX_SAFE
            && self.anchor_issuance_floor.is_none_or(|issuance_floor| {
                self.anchor_floor
                    .checked_sub(issuance_floor)
                    .is_some_and(|delay_seconds| delay_seconds <= 10)
            })
            && self
                .anchor_floor
                .checked_add((self.last_ms - self.anchor_ms) / 1000)
                == Some(self.floor)
    }
    pub(crate) fn observe_for_device(
        &self,
        device: &str,
        boot: &str,
        tick: u64,
    ) -> Result<Self, TimeUncertain> {
        if self.device != device {
            return Err(TimeUncertain);
        }
        self.observe(boot, tick)
    }
    pub fn floor(&self) -> u64 {
        self.floor
    }
    /// Earliest defensible issuance time from signed time and the same-boot
    /// monotonic clock. Network transit alone never advances this bound.
    /// A legacy checkpoint must refresh before admitting a new session.
    pub(crate) fn issuance_time(&self) -> Option<u64> {
        self.anchor_issuance_floor?
            .checked_add((self.last_ms - self.anchor_ms) / 1000)
    }
    pub fn observe(&self, boot: &str, tick: u64) -> Result<Self, TimeUncertain> {
        if boot != self.boot
            || tick < self.last_ms
            || tick > MAX_SAFE
            || tick - self.anchor_ms > MAX_ELAPSED
        {
            return Err(TimeUncertain);
        }
        let floor = self
            .anchor_floor
            .checked_add((tick - self.anchor_ms) / 1000)
            .filter(|n| *n <= MAX_SAFE)
            .ok_or(TimeUncertain)?;
        Ok(Self {
            last_ms: tick,
            floor,
            ..self.clone()
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    typ: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Anchor {
    environment: String,
    device_id: String,
    challenge: String,
    server_time: u64,
}
/// Caller supplies independently pinned time key and exact request context.
/// The prior checkpoint must be independently protected; None is only fresh
/// synthetic enrollment, not recovery after storage loss.
fn accept_test_time_anchor(
    token: &str,
    kid: &str,
    key: &[u8],
    request: TimeRequest<'_>,
    previous: Option<&TimeCheckpoint>,
) -> Result<TimeCheckpoint, TimeUncertain> {
    let r = request;
    if token.len() > 4096
        || key.len() != 65
        || key[0] != 4
        || !kid.strip_prefix("test-time-").is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        })
        || !id(r.device)
        || !uuid(r.challenge)
        || !uuid(r.boot)
        || r.received_ms > MAX_SAFE
        || r.received_ms < r.sent_ms
        || r.received_ms - r.sent_ms > 10000
    {
        return Err(TimeUncertain);
    }
    let mut parts = token.split('.');
    let h = parts.next().ok_or(TimeUncertain)?;
    let p = parts.next().ok_or(TimeUncertain)?;
    let s = parts.next().ok_or(TimeUncertain)?;
    if parts.next().is_some() {
        return Err(TimeUncertain);
    }
    let header: Header =
        decode_json_object(&decode(h).map_err(|_| TimeUncertain)?).map_err(|_| TimeUncertain)?;
    if header.alg != "ES256" || header.kid != kid || header.typ != "classmesh-test-time-anchor+jwt"
    {
        return Err(TimeUncertain);
    }
    let raw = decode(p).map_err(|_| TimeUncertain)?;
    let sig = decode(s).map_err(|_| TimeUncertain)?;
    if sig.len() != 64 {
        return Err(TimeUncertain);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key)
        .verify(&token.as_bytes()[..h.len() + 1 + p.len()], &sig)
        .map_err(|_| TimeUncertain)?;
    let a: Anchor = serde_json::from_slice(&raw).map_err(|_| TimeUncertain)?;
    if a.environment != "testing"
        || a.device_id != r.device
        || a.challenge != r.challenge
        || serde_json::to_vec(&a).map_err(|_| TimeUncertain)? != raw
    {
        return Err(TimeUncertain);
    }
    let floor = a
        .server_time
        .checked_add((r.received_ms - r.sent_ms).div_ceil(1000))
        .filter(|n| *n <= MAX_SAFE)
        .ok_or(TimeUncertain)?;
    let mut issuance_floor = a.server_time;
    if let Some(old) = previous {
        if old.device != r.device || old.challenge == r.challenge || a.server_time < old.floor {
            return Err(TimeUncertain);
        }
        if old.boot == r.boot {
            if r.sent_ms < old.last_ms {
                return Err(TimeUncertain);
            }
            let projected = old
                .anchor_floor
                .checked_add((r.received_ms - old.anchor_ms) / 1000)
                .filter(|n| *n <= MAX_SAFE)
                .ok_or(TimeUncertain)?;
            if floor < projected {
                return Err(TimeUncertain);
            }
            if let Some(prior_issuance) = old
                .observe(r.boot, r.received_ms)
                .ok()
                .and_then(|prior| prior.issuance_time())
            {
                issuance_floor = issuance_floor.max(prior_issuance);
            }
        }
    }
    Ok(TimeCheckpoint {
        device: r.device.into(),
        challenge: r.challenge.into(),
        boot: r.boot.into(),
        anchor_ms: r.received_ms,
        last_ms: r.received_ms,
        anchor_floor: floor,
        floor,
        anchor_issuance_floor: Some(issuance_floor),
    })
}

/// Explicit fresh synthetic enrollment. Never use this after loss of enrolled
/// state. The lab does not authenticate an actual enrollment authority.
pub fn initialize_test_time_anchor(
    token: &str,
    kid: &str,
    key: &[u8],
    request: TimeRequest<'_>,
) -> Result<TimeCheckpoint, TimeUncertain> {
    accept_test_time_anchor(token, kid, key, request, None)
}
/// Refresh of an enrolled synthetic device. Missing retained state is uncertain,
/// even when the replacement signature and all request data are valid.
pub fn refresh_test_time_anchor(
    token: &str,
    kid: &str,
    key: &[u8],
    request: TimeRequest<'_>,
    previous: Option<&TimeCheckpoint>,
) -> Result<TimeCheckpoint, TimeUncertain> {
    let retained = previous.ok_or(TimeUncertain)?;
    accept_test_time_anchor(token, kid, key, request, Some(retained))
}
