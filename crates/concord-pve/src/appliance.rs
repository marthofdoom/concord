//! What the controller may ask of an appliance (`docs/APPLIANCE-API.md`), checked before
//! anything is sent, and how its answers are read.
//!
//! The appliance serves PVE-shaped reads under `/v1` with PVE's `{"data": ...}` envelope, so
//! the client is [`crate::HttpPveClient`] with another base, another credential and this
//! allowlist. A request whose method and path are not listed here is refused with
//! [`PveError::NotSupported`] and never leaves the process: the allowlist is the controller's
//! side of the contract, and a route is added by the change that starts calling it.

use reqwest::Response;
use serde_json::Value;

use crate::api::Method;
use crate::error::PveError;
use crate::http::map_transport;

/// Where an appliance serves its API, below the origin.
pub(crate) const API_PREFIX: &str = "/v1";

/// The most of a response that is read. The card of a board with its 128 guests is tens of
/// kilobytes; this stops a wrong or hostile answer from filling memory.
const MAX_BODY: usize = 4 << 20;

#[derive(Clone, Copy)]
enum Seg {
    Lit(&'static str),
    /// One segment of any value: a node name, a vmid, a UPID. The path has already passed
    /// `check_raw_path`, so it is not empty and not a dot segment.
    Any,
}
use Seg::{Any, Lit};

/// Reads, answered to either token (the inventory token is the one sent).
const READS: &[&[Seg]] = &[
    &[Lit("version")],
    &[Lit("nodes")],
    &[Lit("nodes"), Any, Lit("status")],
    &[Lit("nodes"), Any, Lit("lxc")],
    &[Lit("nodes"), Any, Lit("qemu")],
    &[
        Lit("nodes"),
        Any,
        Lit("lxc"),
        Any,
        Lit("status"),
        Lit("current"),
    ],
    &[Lit("nodes"), Any, Lit("lxc"), Any, Lit("config")],
    &[Lit("nodes"), Any, Lit("storage")],
    &[Lit("nodes"), Any, Lit("network")],
    &[Lit("nodes"), Any, Lit("tasks"), Any, Lit("status")],
    &[Lit("nodes"), Any, Lit("tasks"), Any, Lit("log")],
    &[Lit("cluster"), Lit("replication")],
    &[Lit("host"), Lit("report")],
    &[Lit("appliance")],
    &[Lit("appliance"), Lit("script-check")],
    &[Lit("appliance"), Lit("pools"), Lit("importable")],
];

/// Writes, which need the action token: the guest power actions of the contract's "Guest
/// actions", and the acknowledgement of an alert (`POST /v1/appliance/ack`, "OS update", step 5).
/// The rest of the write side is added by the change that calls it.
const WRITES: &[&[Seg]] = &[
    &[Lit("appliance"), Lit("ack")],
    &[
        Lit("nodes"),
        Any,
        Lit("lxc"),
        Any,
        Lit("status"),
        Lit("start"),
    ],
    &[
        Lit("nodes"),
        Any,
        Lit("lxc"),
        Any,
        Lit("status"),
        Lit("stop"),
    ],
    &[
        Lit("nodes"),
        Any,
        Lit("lxc"),
        Any,
        Lit("status"),
        Lit("shutdown"),
    ],
    &[
        Lit("nodes"),
        Any,
        Lit("lxc"),
        Any,
        Lit("status"),
        Lit("reboot"),
    ],
];

fn matches(pattern: &[Seg], segments: &[&str]) -> bool {
    pattern.len() == segments.len()
        && pattern.iter().zip(segments).all(|(p, s)| match p {
            Lit(l) => l == s,
            Any => true,
        })
}

/// Refuses a request the appliance contract does not have. `path` is already checked by
/// `check_raw_path`.
pub(crate) fn check_route(method: Method, path: &str) -> Result<(), PveError> {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let table = match method {
        Method::Get => READS,
        Method::Post => WRITES,
        // No PUT or DELETE route is used yet.
        Method::Put | Method::Delete => &[],
    };
    if table.iter().any(|p| matches(p, &segments)) {
        Ok(())
    } else {
        Err(PveError::NotSupported(format!(
            "the controller does not send {} {path} to an appliance",
            method.as_str()
        )))
    }
}

/// The response body, refused beyond [`MAX_BODY`] whether it announces its size or not.
pub(crate) async fn read_bounded(mut resp: Response) -> Result<bytes::Bytes, PveError> {
    let too_big = || PveError::Decode(format!("response is larger than {MAX_BODY} bytes"));
    if resp.content_length().is_some_and(|n| n > MAX_BODY as u64) {
        return Err(too_big());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(map_transport)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(too_big());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.into())
}

/// The envelope's result, with the appliance's `501 not_supported` read as what it is: the
/// appliance cannot do this, and says why.
pub(crate) fn answer(parsed: Result<Value, PveError>) -> Result<Value, PveError> {
    match parsed {
        Err(PveError::Http {
            status: 501,
            message,
            ..
        }) => Err(PveError::NotSupported(if message.trim().is_empty() {
            "the appliance does not support this".into()
        } else {
            message
        })),
        other => other,
    }
}
