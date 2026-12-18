//! Synchronisation entre nœuds.
//!
//! Chaque nœud interroge ses pairs (`/api/sync/pull`) en envoyant ses vecteurs de versions
//! et reçoit ce qui lui manque : objets de configuration et entrées du journal.
//! Lors d'un changement local, les pairs sont prévenus (`/api/sync/notify`) pour tirer
//! immédiatement. Une interrogation périodique rattrape tout retard.

use crate::qlog::LogEntry;
use crate::state::{App, Peer, PeerStatus, PendingRekey};
use crate::store::{now_ms, Obj};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize)]
pub struct PullReq {
    #[serde(default)]
    pub node_id: String,
    pub cfg_vv: HashMap<String, u64>,
    pub log_vv: HashMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
pub struct PullResp {
    pub node_id: String,
    pub node_name: String,
    /// Adresse annoncée par le nœud qui répond.
    #[serde(default)]
    pub url: String,
    /// Les nœuds qu'il connaît : permet de former un maillage à partir de 3 nœuds.
    #[serde(default)]
    pub peers: Vec<Peer>,
    pub cfg: Vec<Obj>,
    pub logs: Vec<LogEntry>,
    #[serde(default)]
    pub version: String,
    /// Heure du nœud au moment de la réponse (ms).
    #[serde(default)]
    pub time: u64,
    #[serde(default)]
    pub cert_expires: Option<u64>,
    #[serde(default)]
    pub dns_ok: Option<bool>,
    #[serde(default)]
    pub cfg_vv: HashMap<String, u64>,
    #[serde(default)]
    pub uptime_s: u64,
    #[serde(default)]
    pub rules_loaded: u64,
    #[serde(default)]
    pub cache_entries: u64,
}

const LOG_BATCH: usize = 5000;

async fn pull_from(app: &Arc<App>, peer_id: &str, url: &str, token: &str) -> anyhow::Result<(usize, usize)> {
    let req = PullReq { node_id: app.node_id(), cfg_vv: app.store.vv(), log_vv: app.qlog.vv() };
    let t = Instant::now();
    let t0 = now_ms();
    let resp = app
        .sync_client
        .load_full()
        .post(format!("{}/api/sync/pull", url.trim_end_matches('/')))
        .bearer_auth(token)
        .timeout(Duration::from_secs(15))
        .json(&req)
        .send()
        .await?;
    if !resp.status().is_success() {
        anyhow::bail!("HTTP {}", resp.status());
    }
    let r: PullResp = resp.json().await?;
    // Découverte des autres nœuds du cluster.
    {
        let me = app.node_id();
        let mut n = app.node.lock();
        let mut added = false;
        for p in r.peers.iter() {
            let url_ok = p.url.starts_with("http://") || p.url.starts_with("https://");
            if p.id != me && url_ok && !n.forgotten.contains(&p.id) && !n.peers.iter().any(|x| x.id == p.id) {
                tracing::info!("nœud « {} » découvert via {}", p.name, r.node_name);
                n.peers.push(Peer { id: p.id.clone(), name: p.name.clone(), url: p.url.trim_end_matches('/').to_string(), ca_pem: p.ca_pem.clone() });
                added = true;
            }
            // Mode « auto-signé » : on retient l'autorité des nœuds présentés par un nœud de confiance.
            if p.id != me && n.tls.cluster_mode == "selfsigned" && !p.ca_pem.is_empty() {
                let f = format!("peers/{}.crt", p.id);
                if crate::tls::read(app, &f).is_none() && crate::tls::certs_from_pem(&p.ca_pem).is_ok() {
                    let _ = crate::tls::write(app, &f, &p.ca_pem);
                    added = true;
                }
            }
        }
        drop(n);
        if added {
            app.save_node();
            crate::tls::refresh_sync_client(app);
            app.tls_reload.notify_one();
        }
    }
    let (nc, nl) = (r.cfg.len(), r.logs.len());
    if nc > 0 {
        app.store.apply_remote(r.cfg);
    }
    if nl > 0 {
        app.qlog.apply_remote(r.logs);
    }
    let latency = t.elapsed().as_millis() as u64;
    let mine = app.store.vv();
    let behind: u64 = mine.iter().map(|(o, n)| n.saturating_sub(r.cfg_vv.get(o).copied().unwrap_or(0))).sum();
    let mut ps = app.peer_status.lock();
    let e = ps.entry(peer_id.to_string()).or_default();
    *e = PeerStatus {
        ok: true,
        last_ok: now_ms(),
        last_error: None,
        latency_ms: latency,
        name: r.node_name,
        version: r.version,
        skew_ms: if r.time > 0 { r.time as i64 - (t0 + latency / 2) as i64 } else { 0 },
        cert_expires: r.cert_expires,
        dns_ok: r.dns_ok,
        behind_ops: behind,
        uptime_s: r.uptime_s,
        rules_loaded: r.rules_loaded,
        cache_entries: r.cache_entries,
    };
    Ok((nc, nl))
}

pub fn answer_pull(app: &Arc<App>, req: PullReq) -> PullResp {
    if !req.node_id.is_empty() {
        app.store.note_peer_vv(&req.node_id, req.cfg_vv.clone());
    }
    let (url, peers) = {
        let n = app.node.lock();
        (n.advertise_url.clone(), n.peers.clone())
    };
    PullResp {
        node_id: app.node_id(),
        node_name: app.node_name(),
        url,
        peers,
        cfg: app.store.pull(&req.cfg_vv),
        logs: app.qlog.pull(&req.log_vv, LOG_BATCH),
        version: crate::state::VERSION.to_string(),
        time: now_ms(),
        cert_expires: crate::tls::own_cert_expiry(app),
        dns_ok: Some(app.dns_ok.load(std::sync::atomic::Ordering::Relaxed)),
        cfg_vv: app.store.vv(),
        uptime_s: app.started.elapsed().as_secs(),
        rules_loaded: app.engine.load().lists.iter().map(|l| l.count as u64).sum(),
        cache_entries: app.cache.lock().len() as u64,
    }
}

#[derive(Serialize, Deserialize)]
pub struct Rekey {
    pub token: String,
    #[serde(default)]
    pub revoked: Vec<String>,
}

/// Retire des nœuds de la liste des pairs, sans que la découverte puisse les ramener.
pub fn forget(app: &Arc<App>, ids: &[String]) {
    {
        let mut n = app.node.lock();
        let me = n.node_id.clone();
        for id in ids.iter().filter(|i| **i != me) {
            n.peers.retain(|p| &p.id != id);
            n.pending_rekey.retain(|p| &p.id != id);
            if !n.forgotten.contains(id) {
                n.forgotten.push(id.clone());
            }
            crate::tls::remove(app, &format!("peers/{id}.crt"));
        }
    }
    for id in ids {
        app.store.forget_peer(id);
        app.peer_status.lock().remove(id);
    }
    app.save_node();
    crate::tls::refresh_sync_client(app);
    app.tls_reload.notify_one();
}

/// Change le code du cluster et le transmet aux nœuds restants. Les nœuds `revoked` ne le reçoivent pas.
pub async fn rotate_token(app: &Arc<App>, revoked: Vec<String>) {
    forget(app, &revoked);
    {
        let mut n = app.node.lock();
        let old = n.set_token(crate::state::random_hex(16));
        let peers = n.peers.clone();
        for p in peers {
            // Un nœud déjà en attente connaît encore un code plus ancien : on le garde.
            if !n.pending_rekey.iter().any(|x| x.id == p.id) {
                n.pending_rekey.push(PendingRekey { id: p.id, name: p.name, url: p.url, old_token: old.clone(), revoked: Vec::new() });
            }
        }
        for x in n.pending_rekey.iter_mut() {
            x.revoked.extend(revoked.iter().filter(|r| !x.revoked.contains(r)).cloned().collect::<Vec<_>>());
        }
    }
    app.save_node();
    deliver_rekeys(app).await;
}

async fn deliver_rekeys(app: &Arc<App>) {
    let (pending, token) = {
        let n = app.node.lock();
        (n.pending_rekey.clone(), n.cluster_token.clone())
    };
    let mut set = tokio::task::JoinSet::new();
    for p in pending {
        let client = app.sync_client.load_full();
        let body = Rekey { token: token.clone(), revoked: p.revoked.clone() };
        set.spawn(async move {
            let sent = client
                .post(format!("{}/api/sync/rekey", p.url.trim_end_matches('/')))
                .bearer_auth(&p.old_token)
                .timeout(Duration::from_secs(5))
                .json(&body)
                .send()
                .await;
            sent.is_ok_and(|r| r.status().is_success()).then_some(p.id)
        });
    }
    let mut done = Vec::new();
    while let Some(r) = set.join_next().await {
        done.extend(r.ok().flatten());
    }
    // Le code a pu changer de nouveau pendant l'envoi : dans ce cas on renverra le plus récent.
    let changed = {
        let mut n = app.node.lock();
        let before = n.pending_rekey.len();
        if n.cluster_token == token {
            n.pending_rekey.retain(|x| !done.contains(&x.id));
        }
        before != n.pending_rekey.len()
    };
    if changed {
        app.save_node();
    }
}

pub async fn sync_once(app: &Arc<App>) {
    deliver_rekeys(app).await;
    let (peers, token) = {
        let n = app.node.lock();
        (n.peers.clone(), n.cluster_token.clone())
    };
    // En parallèle : un nœud éteint ne retarde pas les autres.
    let mut set = tokio::task::JoinSet::new();
    for p in peers {
        let (app, token) = (app.clone(), token.clone());
        set.spawn(async move {
            match pull_from(&app, &p.id, &p.url, &token).await {
                Ok((nc, _)) => {
                    if nc > 0 {
                        tracing::info!("synchro depuis {} : {nc} objet(s) de configuration", p.name);
                    }
                }
                Err(e) => {
                    let mut ps = app.peer_status.lock();
                    let s = ps.entry(p.id.clone()).or_default();
                    s.ok = false;
                    s.last_error = Some(format!("{e:#}"));
                    if s.name.is_empty() {
                        s.name = p.name.clone();
                    }
                }
            }
        });
    }
    while set.join_next().await.is_some() {}
}

async fn notify_peers(app: &Arc<App>) {
    let (peers, token) = {
        let n = app.node.lock();
        (n.peers.clone(), n.cluster_token.clone())
    };
    let mut set = tokio::task::JoinSet::new();
    for p in peers {
        let request = app.sync_client.load_full().post(format!("{}/api/sync/notify", p.url.trim_end_matches('/'))).bearer_auth(&token).timeout(Duration::from_secs(3));
        set.spawn(async move {
            let _ = request.send().await;
        });
    }
    while set.join_next().await.is_some() {}
}

pub async fn run(app: Arc<App>) {
    // Prévient les pairs à chaque changement local.
    let a2 = app.clone();
    tokio::spawn(async move {
        let mut rx = a2.store.local_version.subscribe();
        while rx.changed().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            notify_peers(&a2).await;
        }
    });
    loop {
        sync_once(&app).await;
        tokio::select! {
            _ = app.sync_wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
}
