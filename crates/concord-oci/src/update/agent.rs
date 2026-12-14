//! Concord's side of the host agent: the calls an update makes, behind a
//! trait so the update's tests run against a fake.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use concord_core::agent::{
    ApiError, GuestBinds, GuestConfigView, HostFacts, MountLine, MountVerdict, MountsCheck,
    MoveDone, MoveExpect, MoveRecord, MoveReleased, PathCheck, SnapshotInfo, SnapshotRequest,
};
use concord_pve::{pinned_client_config, Fingerprint};
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
#[error("host agent: {message}")]
pub struct AgentCallError {
    /// The HTTP status, when the agent answered at all.
    pub status: Option<u16>,
    pub message: String,
}

fn err(message: impl Into<String>) -> AgentCallError {
    AgentCallError {
        status: None,
        message: message.into(),
    }
}

#[async_trait]
pub trait BindAgent: Send + Sync + fmt::Debug {
    /// The guest's binds as the agent reads them, sizing those in `size`.
    async fn binds(&self, vmid: u32, size: &[u16]) -> Result<GuestBinds, AgentCallError>;
    async fn snapshot(
        &self,
        vmid: u32,
        req: &SnapshotRequest,
    ) -> Result<SnapshotInfo, AgentCallError>;
    async fn restore(&self, vmid: u32, id: &str) -> Result<SnapshotInfo, AgentCallError>;
    /// `Ok(false)` when the agent holds no such snapshot.
    async fn delete(&self, vmid: u32, id: &str) -> Result<bool, AgentCallError>;
}

/// The agent over HTTPS, trusting only the certificate it was pinned to.
pub struct HttpAgent {
    base: String,
    token: Zeroizing<String>,
    client: reqwest::Client,
}

impl fmt::Debug for HttpAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAgent")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl HttpAgent {
    /// `timeout` bounds one call, a full copy included.
    pub fn new(
        base: &str,
        pin: Fingerprint,
        token: String,
        timeout: Duration,
    ) -> Result<Self, AgentCallError> {
        let base = base.trim_end_matches('/');
        if !base.starts_with("https://") {
            return Err(err("the agent URL must be https://"));
        }
        let tls = pinned_client_config(pin).map_err(|e| err(e.to_string()))?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(timeout)
            .build()
            .map_err(|e| err(e.to_string()))?;
        Ok(HttpAgent {
            base: base.into(),
            token: Zeroizing::new(token.trim().to_string()),
            client,
        })
    }

    async fn call<T: DeserializeOwned>(
        &self,
        m: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Option<T>, AgentCallError> {
        let mut r = self
            .client
            .request(m, format!("{}{path}", self.base))
            .bearer_auth(self.token.as_str());
        if let Some(b) = body {
            r = r.header("content-type", "application/json").body(b);
        }
        let resp = r.send().await.map_err(|e| err(e.to_string()))?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.map_err(|e| err(e.to_string()))?;
        if (200..300).contains(&status) {
            if bytes.is_empty() {
                return Ok(None);
            }
            return serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| err(format!("unreadable answer: {e}")));
        }
        let message = serde_json::from_slice::<ApiError>(&bytes)
            .map(|a| a.error)
            .unwrap_or_else(|_| format!("HTTP {status}"));
        Err(AgentCallError {
            status: Some(status),
            message,
        })
    }

    async fn need<T: DeserializeOwned>(
        &self,
        m: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<T, AgentCallError> {
        self.call(m, path, body)
            .await?
            .ok_or_else(|| err("empty answer"))
    }
}

/// Read-only host facts. Inherent rather than on `BindAgent`: the update's
/// fakes have no use for them, and the migration code that does will bring
/// its own seam.
impl HttpAgent {
    /// `GET /v1/host/report`.
    pub async fn host_report(&self) -> Result<HostFacts, AgentCallError> {
        self.need(reqwest::Method::GET, "/v1/host/report", None)
            .await
    }

    /// `GET /v1/config/{vmid}`: the container's config as the agent reads it on
    /// the host, allowlisted keys only (never `env`). A guest this host does not
    /// have is an error with status 404; an agent older than this route answers
    /// 404 as well.
    pub async fn guest_config(&self, vmid: u32) -> Result<GuestConfigView, AgentCallError> {
        self.need(reqwest::Method::GET, &format!("/v1/config/{vmid}"), None)
            .await
    }

    /// `GET /v1/paths/{vmid}/mp{index}`: whether the guest's bind source
    /// exists on that host. A guest or mount the agent does not know is an
    /// error with status 404.
    pub async fn path_check(&self, vmid: u32, index: u16) -> Result<PathCheck, AgentCallError> {
        self.need(
            reqwest::Method::GET,
            &format!("/v1/paths/{vmid}/mp{index}"),
            None,
        )
        .await
    }
}

/// The migration calls (`/v1/migrations/{id}`), and the read-only mount check.
impl HttpAgent {
    /// `POST /v1/mounts/check`.
    pub async fn mounts_check(
        &self,
        mounts: &[MountLine],
    ) -> Result<Vec<MountVerdict>, AgentCallError> {
        let body = serde_json::to_vec(&MountsCheck {
            mounts: mounts.to_vec(),
        })
        .map_err(|e| err(e.to_string()))?;
        self.need(reqwest::Method::POST, "/v1/mounts/check", Some(body))
            .await
    }

    /// `PUT /v1/migrations/{id}`.
    pub async fn move_announce(
        &self,
        id: &str,
        e: &MoveExpect,
    ) -> Result<MoveRecord, AgentCallError> {
        let body = serde_json::to_vec(e).map_err(|e| err(e.to_string()))?;
        self.need(
            reqwest::Method::PUT,
            &format!("/v1/migrations/{id}"),
            Some(body),
        )
        .await
    }

    /// `DELETE /v1/migrations/{id}`.
    pub async fn move_forget(&self, id: &str) -> Result<(), AgentCallError> {
        self.call::<serde_json::Value>(
            reqwest::Method::DELETE,
            &format!("/v1/migrations/{id}"),
            None,
        )
        .await
        .map(drop)
    }

    /// `POST /v1/migrations/{id}/release`.
    pub async fn move_release(&self, id: &str) -> Result<MoveReleased, AgentCallError> {
        self.need(
            reqwest::Method::POST,
            &format!("/v1/migrations/{id}/release"),
            None,
        )
        .await
    }

    /// `POST /v1/migrations/{id}/{step}`: `detach`, `attach`,
    /// `remove-arrival`, or `restore` and `retire` with their bodies.
    pub async fn move_step(
        &self,
        id: &str,
        step: &str,
        body: Option<Vec<u8>>,
    ) -> Result<MoveDone, AgentCallError> {
        self.need(
            reqwest::Method::POST,
            &format!("/v1/migrations/{id}/{step}"),
            body,
        )
        .await
    }
}

#[async_trait]
impl BindAgent for HttpAgent {
    async fn binds(&self, vmid: u32, size: &[u16]) -> Result<GuestBinds, AgentCallError> {
        let q: Vec<String> = size.iter().map(u16::to_string).collect();
        self.need(
            reqwest::Method::GET,
            &format!("/v1/binds/{vmid}?size={}", q.join(",")),
            None,
        )
        .await
    }

    async fn snapshot(
        &self,
        vmid: u32,
        req: &SnapshotRequest,
    ) -> Result<SnapshotInfo, AgentCallError> {
        let body = serde_json::to_vec(req).map_err(|e| err(e.to_string()))?;
        self.need(
            reqwest::Method::POST,
            &format!("/v1/binds/{vmid}/snapshot"),
            Some(body),
        )
        .await
    }

    async fn restore(&self, vmid: u32, id: &str) -> Result<SnapshotInfo, AgentCallError> {
        self.need(
            reqwest::Method::POST,
            &format!("/v1/binds/{vmid}/restore/{id}"),
            None,
        )
        .await
    }

    async fn delete(&self, vmid: u32, id: &str) -> Result<bool, AgentCallError> {
        match self
            .call::<serde_json::Value>(
                reqwest::Method::DELETE,
                &format!("/v1/binds/{vmid}/snapshot/{id}"),
                None,
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if e.status == Some(404) => Ok(false),
            Err(e) => Err(e),
        }
    }
}
