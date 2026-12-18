//! État partagé de l'application et fichier propre au nœud.

use crate::engine::Engine;
use crate::filter::ParsedList;
use crate::qlog::QLog;
use crate::store::Store;
use crate::upstream::HealthMap;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Notify;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug)]
pub struct RunCfg {
    pub data_dir: PathBuf,
    pub dns_listen: String,
    pub http_listen: String,
    pub node_name: Option<String>,
    pub password: Option<String>,
    /// IP à laquelle on fait confiance sans mot de passe (ingress Home Assistant).
    pub trusted_ip: Option<String>,
    pub advertise_url: Option<String>,
    pub log_retention: usize,
    /// IP de reverse proxies dont on accepte l'en-tête X-Forwarded-For.
    pub trusted_proxies: Vec<String>,
    /// Origines supplémentaires acceptées pour les requêtes de l'interface (ex. https://atom.exemple.fr).
    pub allowed_origins: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Peer {
    pub id: String,
    pub name: String,
    pub url: String,
    /// Certificat d'autorité du nœud (mode « auto-signé »), transmis aux autres nœuds.
    #[serde(default)]
    pub ca_pem: String,
}

/// Nœud à prévenir d'un changement de code : on s'adresse à lui avec celui qu'il connaît encore.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PendingRekey {
    pub id: String,
    pub name: String,
    pub url: String,
    pub old_token: String,
    /// Nœuds retirés qu'il doit oublier aussi.
    pub revoked: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct NodeFile {
    pub node_id: String,
    pub name: String,
    pub cluster_token: String,
    /// Hash Argon2id du mot de passe.
    pub pw: Option<crate::auth::PwHash>,
    /// Ancien format (SHA-256 salé), migré à la première connexion.
    pub pw_salt: String,
    pub pw_hash: String,
    /// Mot de passe d'un second accès, en lecture seule (propre à ce nœud).
    pub ro_pw: Option<crate::auth::PwHash>,
    pub advertise_url: String,
    pub peers: Vec<Peer>,
    /// Nœuds retirés à la main : la propagation automatique ne les rajoute pas.
    pub forgotten: Vec<String>,
    /// Anciens codes du cluster : refusés, mais sans compter comme des tentatives d'intrusion.
    pub retired_tokens: Vec<String>,
    /// Nœuds qui n'ont pas encore reçu le nouveau code du cluster.
    pub pending_rekey: Vec<PendingRekey>,
    /// Réglages HTTPS et chiffrement du cluster (propres à ce nœud).
    pub tls: crate::tls::TlsSettings,
    /// Adresse du nœud qui détient l'autorité du cluster (pour renouveler le certificat).
    pub ca_url: String,
    /// Adresse d'écoute choisie depuis l'interface (« 0.0.0.0 » ou « 127.0.0.1 »), vide = valeur de la configuration.
    pub bind_dns: String,
    pub bind_http: String,
}

impl NodeFile {
    /// Adopte un nouveau code du cluster et retourne l'ancien.
    pub fn set_token(&mut self, token: String) -> String {
        let old = std::mem::replace(&mut self.cluster_token, token);
        self.retired_tokens.retain(|t| *t != old && *t != self.cluster_token);
        self.retired_tokens.push(old.clone());
        let extra = self.retired_tokens.len().saturating_sub(10);
        self.retired_tokens.drain(..extra);
        old
    }
}

/// Remplace l'adresse (pas le port) d'une écoute `hôte:port`.
pub fn with_host(listen: &str, host: &str) -> String {
    if host.is_empty() {
        return listen.to_string();
    }
    match listen.rsplit_once(':') {
        Some((_, port)) => format!("{host}:{port}"),
        None => listen.to_string(),
    }
}

/// Applique les adresses d'écoute choisies dans l'interface (elles priment sur la configuration).
pub fn apply_bind(cfg: &mut RunCfg, n: &NodeFile) {
    cfg.dns_listen = with_host(&cfg.dns_listen, &n.bind_dns);
    cfg.http_listen = with_host(&cfg.http_listen, &n.bind_http);
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct PeerStatus {
    pub ok: bool,
    pub last_ok: u64,
    pub last_error: Option<String>,
    pub latency_ms: u64,
    pub name: String,
    pub version: String,
    /// Écart d'horloge estimé avec ce nœud (positif = son horloge avance).
    pub skew_ms: i64,
    pub cert_expires: Option<u64>,
    pub dns_ok: Option<bool>,
    /// Nombre de modifications de configuration que ce nœud n'a pas encore reçues de nous.
    pub behind_ops: u64,
    pub uptime_s: u64,
    pub rules_loaded: u64,
    pub cache_entries: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ListMeta {
    pub updated_at: u64,
    pub etag: Option<String>,
    pub rules: usize,
    pub unsupported: usize,
    pub error: Option<String>,
    pub last_attempt: u64,
}

pub struct CacheEntry {
    pub data: Vec<u8>,
    pub inserted: Instant,
    pub expires: Instant,
    pub hits: u32,
    /// Un rafraîchissement anticipé est en cours.
    pub refreshing: bool,
}

pub type CacheKey = (String, u16, u16);
/// Réponse d'un upstream partagée entre les demandes identiques en attente : (réponse, upstream) ou erreur.
pub type Fetched = Result<(Vec<u8>, String), String>;

pub struct App {
    pub cfg: RunCfg,
    pub node: Mutex<NodeFile>,
    pub store: Arc<Store>,
    pub qlog: Arc<QLog>,
    pub engine: ArcSwap<Engine>,
    pub cache: Mutex<HashMap<CacheKey, CacheEntry>>,
    /// Demandes en cours vers les upstreams, pour ne pas envoyer deux fois la même question.
    pub inflight: Mutex<HashMap<CacheKey, tokio::sync::broadcast::Sender<Fetched>>>,
    pub health: HealthMap,
    pub lists_meta: Mutex<HashMap<String, ListMeta>>,
    pub parse_cache: Mutex<HashMap<String, (String, Arc<ParsedList>)>>,
    pub rebuild: Notify,
    pub sync_wake: Notify,
    pub peer_status: Mutex<HashMap<String, PeerStatus>>,
    pub started: Instant,
    pub http: reqwest::Client,
    pub dns_ok: std::sync::atomic::AtomicBool,
    pub auth: crate::auth::Auth,
    /// Dernière erreur d'écoute du serveur DNS (port occupé, droits manquants…).
    pub dns_error: Mutex<String>,
    /// Dernière utilisation de chaque jeton d'API : (date, adresse).
    pub token_used: Mutex<HashMap<String, (u64, String)>>,
    pub tls_reload: Notify,
    pub tls_cfg: arc_swap::ArcSwapOption<rustls::ServerConfig>,
    pub tls_error: Mutex<String>,
    pub tls_listening: Mutex<Option<u16>>,
    /// Client HTTP utilisé pour parler aux autres nœuds (mTLS quand il est activé).
    pub sync_client: ArcSwap<reqwest::Client>,
    pub cache_hits: std::sync::atomic::AtomicU64,
    pub cache_misses: std::sync::atomic::AtomicU64,
    /// Mot de passe imposé par la configuration (non modifiable dans l'interface).
    pub pw_locked: bool,
    /// Dernières opérations automatiques sur les certificats : (date, message).
    pub cert_log: Mutex<Vec<(u64, String)>>,
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl App {
    pub fn node_id(&self) -> String {
        self.node.lock().node_id.clone()
    }

    pub fn node_name(&self) -> String {
        self.node.lock().name.clone()
    }

    pub fn save_node(&self) {
        let n = self.node.lock().clone();
        let path = self.cfg.data_dir.join("node.json");
        if let Ok(data) = serde_json::to_vec_pretty(&n) {
            let _ = crate::fsutil::write_keep(&path, &data);
        }
    }

    pub fn save_lists_meta(&self) {
        let m = self.lists_meta.lock().clone();
        let dir = self.cfg.data_dir.join("lists");
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(data) = serde_json::to_vec(&m) {
            let _ = crate::fsutil::write(&dir.join("meta.json"), &data);
        }
    }
}

/// Charge ou crée le fichier du nœud. Retourne aussi le mot de passe généré, le cas échéant.
pub fn load_node(cfg: &RunCfg) -> anyhow::Result<(NodeFile, Option<String>)> {
    let path = cfg.data_dir.join("node.json");
    let mut n: NodeFile = crate::fsutil::read_json(&path)?.unwrap_or_default();
    let mut generated = None;
    if n.node_id.is_empty() {
        n.node_id = random_hex(6);
    }
    if n.name.is_empty() {
        n.name = format!("atom-{}", &n.node_id[..4]);
    }
    if let Some(name) = &cfg.node_name {
        if !name.is_empty() {
            n.name = name.clone();
        }
    }
    if n.cluster_token.is_empty() {
        n.cluster_token = random_hex(16);
    }
    if let Some(u) = &cfg.advertise_url {
        n.advertise_url = u.clone();
    }
    if let Some(pw) = cfg.password.as_ref().filter(|p| !p.is_empty()) {
        n.pw = Some(crate::auth::hash_pw(pw));
        n.pw_hash.clear();
        n.pw_salt.clear();
    } else if n.pw.is_none() && n.pw_hash.is_empty() {
        let pw = random_hex(8);
        n.pw = Some(crate::auth::hash_pw(&pw));
        generated = Some(pw);
    }
    crate::fsutil::write_keep(&path, &serde_json::to_vec_pretty(&n)?)?;
    Ok((n, generated))
}
