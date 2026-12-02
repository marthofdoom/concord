use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{ACCEPT, AUTHORIZATION};
use reqwest::{Client, Url};
use serde_json::Value;

use crate::api::{is_dot_or_empty, Method, PveApi};
use crate::appliance;
use crate::auth::{bearer_header, ApiToken, Secret};
use crate::error::PveError;
use crate::tls::{find_pin_mismatch, pinned_client_config, Fingerprint};

/// Longest slice of a non-JSON error body kept in an error message.
const MAX_BODY_IN_ERROR: usize = 512;

/// Idle connections kept per host. A poll makes a handful of calls, so more
/// than this would only hold sockets pveproxy will close anyway.
const POOL_MAX_IDLE_PER_HOST: usize = 4;

/// How long an idle connection may be reused. pveproxy's per-connection read
/// timeout is 5 s (`timeout` in `PVE::APIServer::AnyEvent`, re-armed after each
/// response), after which it closes the socket; staying under it avoids
/// sending a request into a connection the server is closing at that instant.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(4);

/// What a client presents, and so what it may send.
enum Credentials {
    /// A PVE API token: every request carries it.
    Pve(reqwest::header::HeaderValue),
    /// An appliance's two bearer tokens. A read carries the inventory token and a
    /// write the action token, never the other way round; with no action token
    /// configured a write is refused here instead of being sent with the wrong one.
    Appliance {
        inventory: reqwest::header::HeaderValue,
        action: Option<reqwest::header::HeaderValue>,
    },
}

/// A PVE API client for one host, authenticated by API token and pinned to one
/// certificate; or, from [`HttpPveClient::appliance`], the same for an island
/// appliance's API (`docs/APPLIANCE-API.md`), which answers PVE's `{"data": ...}`
/// envelope under `/v1`.
pub struct HttpPveClient {
    /// `scheme://host[:port]/api2/json` (`/v1` for an appliance), no trailing slash.
    base: String,
    client: Client,
    auth: Credentials,
    pin: Fingerprint,
}

// Manual so nothing about the credential is ever formatted.
impl fmt::Debug for HttpPveClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpPveClient")
            .field("base", &self.base)
            .field("pin", &self.pin)
            .field(
                "appliance",
                &matches!(self.auth, Credentials::Appliance { .. }),
            )
            .finish_non_exhaustive()
    }
}

impl HttpPveClient {
    /// The credential to send with a request, or why it is not sent. An appliance is asked
    /// only for what its contract lists, a read carries its inventory token and a write its
    /// action token, and a write with no action token is refused rather than sent with the
    /// other one.
    fn credential(
        &self,
        method: Method,
        path: &str,
    ) -> Result<&reqwest::header::HeaderValue, PveError> {
        match &self.auth {
            Credentials::Pve(a) => Ok(a),
            Credentials::Appliance { inventory, action } => {
                appliance::check_route(method, path)?;
                match (method, action) {
                    (Method::Get, _) => Ok(inventory),
                    (_, Some(action)) => Ok(action),
                    (_, None) => Err(PveError::InvalidRequest(
                        "no action token is configured for this appliance, so it is only read"
                            .into(),
                    )),
                }
            }
        }
    }

    /// `base_url` is the host's origin, e.g. `https://pve1:8006`. Plain http is
    /// refused: the client carries a root-equivalent credential.
    pub fn new(
        base_url: Url,
        token: ApiToken,
        fingerprint: Fingerprint,
        timeout: Duration,
    ) -> Result<Self, PveError> {
        let auth = token.header_value()?;
        let (base, client) = pinned_client(&base_url, fingerprint, timeout)?;
        Ok(HttpPveClient {
            base,
            client,
            auth: Credentials::Pve(auth),
            pin: fingerprint,
        })
    }

    /// A client for an appliance at `base_url`, e.g. `https://192.0.2.25:8017`, pinned
    /// to its certificate. Reads carry `inventory`, writes carry `action`; without
    /// `action` every write is refused locally. The two must differ, because an
    /// appliance that holds one hash for both roles serves it as the inventory token
    /// only, so a write would be refused there anyway, and it is clearer to say so now.
    ///
    /// Only the routes in `docs/APPLIANCE-API.md` that the controller uses are sent
    /// (see [`crate::appliance`]); anything else is refused with
    /// [`PveError::NotSupported`] before it leaves this process. Responses are
    /// bounded in size.
    pub fn appliance(
        base_url: Url,
        inventory: Secret,
        action: Option<Secret>,
        fingerprint: Fingerprint,
        timeout: Duration,
    ) -> Result<Self, PveError> {
        let inv = bearer_header(&inventory)?;
        let act = match &action {
            Some(a) => {
                if bool::from(subtle::ConstantTimeEq::ct_eq(
                    inventory.expose().as_bytes(),
                    a.expose().as_bytes(),
                )) {
                    return Err(PveError::InvalidRequest(
                        "the action token must differ from the inventory token".into(),
                    ));
                }
                Some(bearer_header(a)?)
            }
            None => None,
        };
        let (base, client) = pinned_client(&base_url, fingerprint, timeout)?;
        Ok(HttpPveClient {
            // The same origin, another API: `pinned_client` has validated it.
            base: match base.strip_suffix(PVE_API_PREFIX) {
                Some(origin) => format!("{origin}{}", appliance::API_PREFIX),
                None => return Err(PveError::InvalidRequest("unexpected API base".into())),
            },
            client,
            auth: Credentials::Appliance {
                inventory: inv,
                action: act,
            },
            pin: fingerprint,
        })
    }
}

/// Where PVE serves its API, below the origin.
const PVE_API_PREFIX: &str = "/api2/json";

pub(crate) fn map_transport(e: reqwest::Error) -> PveError {
    if let Some(m) = find_pin_mismatch(&e) {
        return PveError::FingerprintMismatch {
            expected: m.expected.to_string(),
            actual: m.actual.to_string(),
        };
    }
    // The URL may carry query parameters; none of it belongs in an error.
    let e = e.without_url();
    if e.is_timeout() {
        PveError::Timeout
    } else if e.is_connect() {
        PveError::Connect(error_chain(&e))
    } else {
        PveError::Transport(error_chain(&e))
    }
}

/// A client that speaks to one pinned origin and nowhere else, and the base of
/// its API.
pub(crate) fn pinned_client(
    base_url: &Url,
    fingerprint: Fingerprint,
    timeout: Duration,
) -> Result<(String, Client), PveError> {
    if base_url.scheme() != "https" {
        return Err(PveError::InvalidRequest(
            "PVE base URL must be https".into(),
        ));
    }
    if base_url.host_str().is_none() {
        return Err(PveError::InvalidRequest("PVE base URL has no host".into()));
    }
    if base_url.path() != "/"
        || base_url.query().is_some()
        || base_url.fragment().is_some()
        || !base_url.username().is_empty()
        || base_url.password().is_some()
    {
        return Err(PveError::InvalidRequest(
            "PVE base URL must be a bare origin such as https://host:8006".into(),
        ));
    }
    let tls = pinned_client_config(fingerprint)?;

    let client = Client::builder()
        .use_preconfigured_tls(tls)
        .https_only(true)
        .timeout(timeout)
        // A redirect could carry the credential to another host.
        .redirect(reqwest::redirect::Policy::none())
        // PVE hosts are addressed directly; an ambient proxy would see the
        // credential.
        .no_proxy()
        // The pool lives inside this `Client`, which is built for one origin and
        // one pin, so a connection can never be reused for another host or after
        // a pin change (that takes a new client, hence a new pool and a fresh
        // verified handshake).
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .build()
        .map_err(|e| {
            PveError::InvalidRequest(format!("HTTP client setup failed: {}", e.without_url()))
        })?;

    let origin = base_url.origin().ascii_serialization();
    Ok((format!("{origin}{PVE_API_PREFIX}"), client))
}

/// `path` is joined onto the base as text and re-parsed as a URL, so anything
/// the parser would reinterpret is refused rather than sent: `?` and `#` would
/// move the rest out of the path, `\` is a path separator for https URLs,
/// and dot or empty segments would be resolved into another endpoint.
///
/// Control characters go first: the WHATWG parser silently deletes tab, LF
/// and CR anywhere in a URL, so `/nodes/.\t./x` would pass the segment check
/// below and then be sent as `/nodes/../x`. Non-ASCII is refused too, because
/// the parser percent-encodes it, so what is checked here would not be what is
/// sent; `api_path` output is pure ASCII, so nothing built properly is lost.
fn check_raw_path(path: &str) -> Result<(), PveError> {
    if !path.bytes().all(|b| b.is_ascii() && !b.is_ascii_control()) {
        return Err(PveError::InvalidRequest(
            "API path must be printable ASCII; build it with api_path".into(),
        ));
    }
    let Some(rest) = path.strip_prefix('/') else {
        return Err(PveError::InvalidRequest(
            "API path must start with '/'".into(),
        ));
    };
    if path.contains(['?', '#', '\\']) {
        return Err(PveError::InvalidRequest(
            "API path must not contain '?', '#' or '\\'; pass parameters separately".into(),
        ));
    }
    if rest.split('/').any(is_dot_or_empty) {
        return Err(PveError::InvalidRequest(
            "API path must not have empty, '.' or '..' segments".into(),
        ));
    }
    Ok(())
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(inner) = src {
        s.push_str(": ");
        s.push_str(&inner.to_string());
        src = inner.source();
    }
    s
}

#[async_trait]
impl PveApi for HttpPveClient {
    async fn request(
        &self,
        method: Method,
        path: &str,
        params: &[(&str, String)],
    ) -> Result<Value, PveError> {
        check_raw_path(path)?;
        let auth = self.credential(method, path)?;
        let url = format!("{}{}", self.base, path);
        let builder = match method {
            Method::Get => self.client.get(&url).query(params),
            Method::Delete => self.client.delete(&url).query(params),
            // pveproxy reads urlencoded bodies on POST/PUT.
            Method::Post => self.client.post(&url).form(params),
            Method::Put => self.client.put(&url).form(params),
        };
        let decorate = |b: reqwest::RequestBuilder| {
            b.header(AUTHORIZATION, auth.clone())
                .header(ACCEPT, "application/json")
        };
        // A pooled connection can be closed by pveproxy between the pool's
        // liveness check and our write, which surfaces as a transport error
        // with nothing processed. Only a GET is safe to resend; a POST/PUT/
        // DELETE may have been acted on, so those fail to the caller.
        let retry = (method == Method::Get)
            .then(|| builder.try_clone())
            .flatten();
        let mut sent = decorate(builder).send().await;
        if let (Err(e), Some(retry)) = (&sent, retry) {
            // Not a refused/timed-out connect, a timeout, or a pin failure:
            // those are not stale-connection symptoms and must surface as is.
            if !e.is_timeout() && !e.is_connect() && find_pin_mismatch(e).is_none() {
                sent = decorate(retry).send().await;
            }
        }
        let resp = sent.map_err(map_transport)?;
        let status = resp.status();
        // pveproxy sends some errors (401s, observed) with an empty body and the
        // text only in a custom reason phrase. hyper records the phrase only
        // when it differs from the canonical one, hence the fallback.
        let reason = resp
            .extensions()
            .get::<hyper::ext::ReasonPhrase>()
            .and_then(|r| std::str::from_utf8(r.as_bytes()).ok())
            .or_else(|| status.canonical_reason())
            .map(str::to_owned);
        let is_appliance = matches!(self.auth, Credentials::Appliance { .. });
        let body = if is_appliance {
            appliance::read_bounded(resp).await?
        } else {
            resp.bytes().await.map_err(map_transport)?
        };
        let parsed = parse_envelope(status.as_u16(), reason.as_deref(), &body);
        if is_appliance {
            return appliance::answer(parsed);
        }
        parsed
    }
}

/// Unwraps PVE's JSON-format envelope.
///
/// On error statuses the `json` formatter puts the text in `message` and any
/// per-parameter failures in `errors`. A 200 carrying `success: 0` is the
/// `extjs` formatter's way of reporting failure; `/api2/json` never produces
/// it, but it is checked so that a body which says it failed is never returned
/// as data.
///
/// `reason` is the HTTP reason phrase, used as the message when the body has
/// none.
pub(crate) fn parse_envelope(
    status: u16,
    reason: Option<&str>,
    body: &[u8],
) -> Result<Value, PveError> {
    let json: Option<Value> = serde_json::from_slice(body).ok();

    if !(200..300).contains(&status) {
        let from_body = match &json {
            Some(j) => j.get("message").and_then(Value::as_str).map(str::to_owned),
            None => Some(plain_text(body)),
        };
        let message = from_body
            .filter(|m| !m.trim().is_empty())
            .or_else(|| reason.map(str::to_owned))
            .unwrap_or_default();
        let errors = json
            .as_ref()
            .and_then(|j| j.get("errors"))
            .filter(|e| !e.is_null())
            .cloned();
        return Err(PveError::Http {
            status,
            message,
            errors,
        });
    }

    let Some(Value::Object(mut obj)) = json else {
        return Err(PveError::Decode(
            "response body is not a JSON object".into(),
        ));
    };
    let failed = match obj.get("success") {
        Some(Value::Bool(b)) => !b,
        Some(Value::Number(n)) => n.as_i64() == Some(0),
        _ => false,
    };
    if failed {
        let message = obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("request reported failure")
            .to_owned();
        let errors = obj.get("errors").filter(|e| !e.is_null()).cloned();
        return Err(PveError::Http {
            status,
            message,
            errors,
        });
    }
    obj.remove("data")
        .ok_or_else(|| PveError::Decode("response has no `data` field".into()))
}

fn plain_text(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    match text.char_indices().nth(MAX_BODY_IN_ERROR) {
        Some((i, _)) => format!("{}...", &text[..i]),
        None => text.to_string(),
    }
}
