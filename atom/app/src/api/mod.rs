//! API HTTP (interface web, intégration Home Assistant, synchronisation entre nœuds).

mod gate;
mod config;
mod journal;
mod clients;
mod cluster;

use crate::auth;
use crate::clients::{ClientSet, Identity};
use crate::dnswire::{self, Query};
use crate::engine::RwAns;
use crate::filter::{self, HitKind};
use crate::model::{self, ClientCfg, ListCfg, Settings, UpstreamCfg};
use crate::state::{self, App, Peer, VERSION};
use crate::store::now_ms;
use crate::sync::{self, PullReq};
use crate::upstream;
use axum::extract::{ConnectInfo, Path, Query as QS, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Extension, Json, Router};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use gate::*;
use config::*;
use clients::*;
use cluster::*;
pub use journal::{check, CheckReq};
use journal::*;

#[derive(RustEmbed)]
#[folder = "ui/"]
struct Ui;

pub type Res = Result<Json<Value>, ApiErr>;

#[derive(Clone)]
pub struct Actor(pub String);

pub struct ApiErr(pub StatusCode, pub String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

pub fn bad(msg: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::BAD_REQUEST, msg.into())
}

fn not_found(msg: impl Into<String>) -> ApiErr {
    ApiErr(StatusCode::NOT_FOUND, msg.into())
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/auth/password", post(change_password))
        .route("/api/auth/revoke-others", post(revoke_others))
        .route("/api/auth/events", get(auth_events))
        .route("/api/auth/unlock", post(auth_unlock))
        .route("/api/auth/readonly", post(set_readonly))
        .route("/api/info", get(info))
        .route("/api/c/{col}", get(list_col).post(create))
        .route("/api/c/{col}/{id}", put(update).delete(remove))
        .route("/api/upstreams/reorder", post(reorder))
        .route("/api/upstreams/status", get(upstream_status))
        .route("/api/upstreams/test", post(upstream_test_new))
        .route("/api/upstreams/{id}/test", post(upstream_test))
        .route("/api/lists/status", get(lists_status))
        .route("/api/lists/refresh", post(lists_refresh_all))
        .route("/api/lists/{id}/refresh", post(list_refresh))
        .route("/api/check", post(check))
        .route("/api/log", get(log))
        .route("/api/log/clear", post(log_clear))
        .route("/api/log/facets", get(log_facets))
        .route("/api/stats", get(stats))
        .route("/api/cache", get(cache_list))
        .route("/api/cache/delete", post(cache_delete))
        .route("/api/cache/flush", post(cache_flush))
        .route("/api/clients", get(clients_list))
        .route("/api/pause", post(pause))
        .route("/api/cluster", get(cluster))
        .route("/api/cluster/join", post(cluster_join))
        .route("/api/cluster/sync", post(cluster_sync))
        .route("/api/cluster/peers/{id}", delete(peer_remove))
        .route("/api/cluster/rekey", post(cluster_rekey))
        .route("/api/sync/rekey", post(sync_rekey))
        .route("/api/sync/pull", post(sync_pull))
        .route("/api/sync/hello", post(sync_hello))
        .route("/api/sync/notify", post(sync_notify))
        .merge(crate::api_extra::routes())
        .merge(crate::api_more::routes())
        .merge(crate::api_tls::routes())
        .fallback(static_files)
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(app.clone(), auth))
        .layer(tower_http::compression::CompressionLayer::new())
        .with_state(app)
}

// ---------- statique ----------

async fn static_files(uri: Uri) -> Response {
    let mut path = uri.path().trim_start_matches('/').to_string();
    if path.is_empty() {
        path = "index.html".into();
    }
    match Ui::get(&path) {
        Some(f) => {
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            (
                [(header::CONTENT_TYPE, mime.to_string()), (header::CACHE_CONTROL, "no-cache".to_string())],
                f.data.into_owned(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "introuvable").into_response(),
    }
}

// ---------- général ----------

async fn info(State(app): State<Arc<App>>) -> Res {
    let eng = app.engine.load();
    let n = app.node.lock();
    Ok(Json(json!({
        "node_id": n.node_id,
        "name": n.name,
        "version": VERSION,
        "dns_listen": app.cfg.dns_listen,
        "dns_ok": app.dns_ok.load(std::sync::atomic::Ordering::Relaxed),
        "dns_error": app.dns_error.lock().clone(),
        "uptime_s": app.started.elapsed().as_secs(),
        "filtering_enabled": eng.settings.filtering_enabled,
        "paused_until": eng.settings.pause_until.filter(|t| *t > now_ms()),
        "rules_loaded": eng.lists.iter().map(|l| l.count).sum::<usize>(),
        "peers": n.peers.len(),
    })))
}
