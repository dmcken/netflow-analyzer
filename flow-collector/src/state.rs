//! Configuration pushed through the control API (rules, webhook, forward
//! targets), persisted to a JSON file so the collector restarts with the
//! last known configuration even if the SOC is unreachable, plus the
//! runtime state shared between threads.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use crate::detect::{Alert, RuleCounters, RuleSet};
use crate::forward::Forwarder;
use crate::metrics::Metrics;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub url: String,
    /// HMAC-SHA256 key for the X-Flow-Signature header.
    pub secret: String,
}

impl Webhook {
    pub fn validate(&self) -> Result<(), String> {
        if !(self.url.starts_with("http://") || self.url.starts_with("https://")) {
            return Err("url must start with http:// or https://".into());
        }
        if self.secret.len() < 16 {
            return Err("secret must be at least 16 characters".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ForwardMode {
    /// Plain UDP from the collector's own address.
    #[default]
    Relay,
    /// Raw IPv4 packets carrying the exporter's source address, so the
    /// receiver keys templates per router. Needs CAP_NET_RAW.
    Spoof,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ForwardTarget {
    pub addr: SocketAddr,
    #[serde(default)]
    pub mode: ForwardMode,
    /// Only forward exports from these routers (empty = all).
    #[serde(default)]
    pub exporters: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct State {
    #[serde(default)]
    pub rules: RuleSet,
    #[serde(default)]
    pub webhook: Option<Webhook>,
    #[serde(default)]
    pub forward_targets: Vec<ForwardTarget>,
}

impl State {
    /// Load from `path`; a missing file means an empty configuration.
    pub fn load(path: &Path) -> io::Result<State> {
        match fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e),
        }
    }

    /// Write atomically, mode 0600 (it holds the webhook secret).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(self).map_err(io::Error::other)?)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)
    }
}

pub const RECENT_ALERTS: usize = 500;

/// Runtime state shared by the rx, detector, sender and control threads.
pub struct Shared {
    /// The configuration as last accepted (source of truth for persistence).
    pub state: Mutex<State>,
    pub state_path: Option<PathBuf>,
    /// Hot-path copies, swapped atomically on update.
    pub rules: ArcSwap<RuleSet>,
    pub webhook: ArcSwap<Option<Webhook>>,
    pub forwarders: ArcSwap<Vec<Forwarder>>,
    /// Most recent alerts and shadow matches, newest last.
    pub recent: Mutex<VecDeque<Alert>>,
    pub rule_counters: Mutex<Vec<(String, RuleCounters)>>,
    pub metrics: Arc<Metrics>,
}

impl Shared {
    pub fn new(state: State, state_path: Option<PathBuf>, forwarders: Vec<Forwarder>, metrics: Arc<Metrics>) -> Self {
        Shared {
            rules: ArcSwap::from_pointee(state.rules.clone()),
            webhook: ArcSwap::from_pointee(state.webhook.clone()),
            forwarders: ArcSwap::from_pointee(forwarders),
            state: Mutex::new(state),
            state_path,
            recent: Mutex::new(VecDeque::with_capacity(RECENT_ALERTS)),
            rule_counters: Mutex::new(Vec::new()),
            metrics,
        }
    }

    /// Persist the current configuration (no-op without a state file).
    pub fn persist(&self, state: &State) -> io::Result<()> {
        match &self.state_path {
            Some(p) => state.save(p),
            None => Ok(()),
        }
    }

    pub fn remember(&self, alert: &Alert) {
        let mut r = self.recent.lock().unwrap();
        if r.len() >= RECENT_ALERTS {
            r.pop_front();
        }
        r.push_back(alert.clone());
    }
}
