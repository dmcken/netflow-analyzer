//! Webhook delivery: HMAC-signed JSON POSTs with retries, on its own
//! thread so a slow or dead SOC can never hold up detection.
//!
//! Request: `POST <url>`, body = the Alert as JSON, headers
//! `X-Flow-Signature: sha256=<hex HMAC-SHA256(secret, body)>` and
//! `X-Flow-Alert-Id`. 2xx = delivered. 4xx other than 408/429 = rejected,
//! not retried. Anything else is retried with backoff (5 s doubling to
//! 2 min) for up to `give_up_after`.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, RecvTimeoutError};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::detect::Alert;
use crate::state::Shared;

pub fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256=");
    for b in tag {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

struct Pending {
    id: String,
    body: String,
    attempts: u32,
    first_try: Instant,
    next_try: Instant,
}

enum Outcome {
    Delivered,
    Rejected(String),
    Retry(String),
}

fn post(agent: &ureq::Agent, url: &str, secret: &str, p: &Pending) -> Outcome {
    let res = agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("X-Flow-Signature", &sign(secret.as_bytes(), p.body.as_bytes()))
        .set("X-Flow-Alert-Id", &p.id)
        .send_string(&p.body);
    match res {
        Ok(_) => Outcome::Delivered,
        Err(ureq::Error::Status(code, _)) if (400..500).contains(&code) && code != 408 && code != 429 => {
            Outcome::Rejected(format!("HTTP {code}"))
        }
        Err(ureq::Error::Status(code, _)) => Outcome::Retry(format!("HTTP {code}")),
        Err(e) => Outcome::Retry(e.to_string()),
    }
}

pub fn sender_loop(rx: Receiver<Alert>, shared: Arc<Shared>, max_pending: usize, give_up_after: Duration) {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
    let m = shared.metrics.clone();
    let mut pending: VecDeque<Pending> = VecDeque::new();
    loop {
        let wait = pending
            .iter()
            .map(|p| p.next_try.saturating_duration_since(Instant::now()))
            .min()
            .unwrap_or(Duration::from_secs(3600));
        match rx.recv_timeout(wait) {
            Ok(alert) => {
                let body = match serde_json::to_string(&alert) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::error!("alert {}: could not serialise: {e}", alert.alert_id);
                        continue;
                    }
                };
                if pending.len() >= max_pending {
                    pending.pop_front();
                    m.alerts_dropped.fetch_add(1, Ordering::Relaxed);
                    tracing::error!("alert queue full ({max_pending}); dropped the oldest undelivered alert");
                }
                let now = Instant::now();
                pending.push_back(Pending { id: alert.alert_id, body, attempts: 0, first_try: now, next_try: now });
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }

        let hook = shared.webhook.load();
        let Some(hook) = hook.as_ref() else {
            if !pending.is_empty() {
                tracing::warn!("{} alerts discarded: no webhook configured", pending.len());
                m.alerts_failed.fetch_add(pending.len() as u64, Ordering::Relaxed);
                pending.clear();
            }
            continue;
        };
        let now = Instant::now();
        let mut i = 0;
        while i < pending.len() {
            if pending[i].next_try > now {
                i += 1;
                continue;
            }
            let p = &mut pending[i];
            p.attempts += 1;
            match post(&agent, &hook.url, &hook.secret, p) {
                Outcome::Delivered => {
                    m.alerts_sent.fetch_add(1, Ordering::Relaxed);
                    tracing::info!("alert {} delivered", p.id);
                    pending.remove(i);
                }
                Outcome::Rejected(why) => {
                    m.alerts_failed.fetch_add(1, Ordering::Relaxed);
                    tracing::error!("alert {} rejected by webhook: {why}", p.id);
                    pending.remove(i);
                }
                Outcome::Retry(why) => {
                    if p.first_try.elapsed() >= give_up_after {
                        m.alerts_failed.fetch_add(1, Ordering::Relaxed);
                        tracing::error!("alert {} undeliverable after {} attempts: {why}", p.id, p.attempts);
                        pending.remove(i);
                    } else {
                        let backoff = Duration::from_secs((5u64 << (p.attempts - 1).min(5)).min(120));
                        tracing::warn!("alert {} attempt {} failed ({why}); retry in {}s", p.id, p.attempts, backoff.as_secs());
                        p.next_try = Instant::now() + backoff;
                        i += 1;
                    }
                }
            }
        }
        m.alerts_pending.store(pending.len() as u64, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_matches_rfc4231_vector() {
        // RFC 4231 test case 2.
        assert_eq!(
            sign(b"Jefe", b"what do ya want for nothing?"),
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
