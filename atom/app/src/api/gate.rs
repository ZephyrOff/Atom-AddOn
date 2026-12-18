//! Authentification : contrôle de chaque requête, sessions, jetons et comptes.

use super::*;

// ---------- authentification ----------

/// Fichiers et routes accessibles sans session.
pub(super) const PUBLIC: &[&str] = &["/login.html", "/login.js", "/theme.js", "/style.css", "/logo.png", "/api/auth/login", "/api/auth/me"];

pub(super) fn is_trusted_proxy(app: &App, peer: &SocketAddr) -> bool {
    let p = peer.ip().to_string();
    app.cfg.trusted_proxies.iter().any(|t| *t == p)
}

/// Adresse du client, en tenant compte d'un reverse proxy déclaré.
pub(super) fn client_ip(app: &App, peer: &SocketAddr, h: &HeaderMap) -> String {
    if is_trusted_proxy(app, peer) {
        if let Some(first) = h
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
        {
            if first.parse::<std::net::IpAddr>().is_ok() {
                return first.to_string();
            }
        }
    }
    peer.ip().to_string()
}

pub(super) fn session_token(h: &HeaderMap) -> Option<String> {
    let c = h.get(header::COOKIE)?.to_str().ok()?;
    c.split(';')
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == auth::COOKIE)
        .map(|(_, v)| v.to_string())
}

pub(super) fn cookie_value(token: &str, max_age: u64, secure: bool) -> String {
    format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        auth::COOKIE,
        token,
        max_age,
        if secure { "; Secure" } else { "" }
    )
}

pub(super) fn too_many(wait: Duration) -> Response {
    let s = wait.as_secs() + 1;
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, s.to_string())],
        Json(json!({"error": format!("Trop de tentatives. Réessaie dans {s} s."), "retry_after": s})),
    )
        .into_response()
}

/// Une requête qui modifie l'état doit venir de l'interface elle-même : en-tête `x-atom` présent et,
/// si le navigateur envoie `Origin`, une origine qui correspond à l'adresse utilisée pour joindre Atom.
/// En HTTP/2 il n'y a pas d'en-tête `Host` (l'adresse est dans l'URI) ; derrière un reverse proxy déclaré,
/// `X-Forwarded-Host` est aussi accepté.
pub(super) fn csrf_check(h: &HeaderMap, uri_host: Option<&str>, via_proxy: bool, allowed: &[String]) -> Result<(), String> {
    if h.get("x-atom").is_none() {
        return Err("requête refusée : l'en-tête « x-atom » est absent (l'interface l'envoie ; un script doit utiliser un jeton d'API)".into());
    }
    let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return Ok(());
    };
    if allowed.iter().any(|a| a.trim().trim_end_matches('/').eq_ignore_ascii_case(origin)) {
        return Ok(());
    }
    let (scheme, rest) = origin.split_once("://").unwrap_or(("", ""));
    let mut hosts: Vec<String> = Vec::new();
    if let Some(v) = h.get(header::HOST).and_then(|v| v.to_str().ok()) {
        hosts.push(v.to_string());
    }
    if let Some(v) = uri_host {
        hosts.push(v.to_string());
    }
    if via_proxy {
        if let Some(v) = h.get("x-forwarded-host").and_then(|v| v.to_str().ok()) {
            hosts.extend(v.split(',').map(|x| x.trim().to_string()));
        }
    }
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let ok = !rest.is_empty()
        && hosts.iter().any(|x| {
            x.eq_ignore_ascii_case(rest) || x.strip_suffix(default_port).map_or(false, |y| y.eq_ignore_ascii_case(rest)) || rest.strip_suffix(default_port).map_or(false, |y| y.eq_ignore_ascii_case(x))
        });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "requête refusée : l'origine « {origin} » ne correspond pas à l'adresse « {} » utilisée pour joindre Atom. Derrière un reverse proxy, déclare-le (--trusted-proxies) ou autorise cette origine (ATOM_ALLOWED_ORIGINS).",
            hosts.first().cloned().unwrap_or_default()
        ))
    }
}

pub(super) fn add_security_headers(h: &mut HeaderMap, ingress: bool) {
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    let mut csp = String::from(
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'",
    );
    if !ingress {
        // Dans l'ingress, Home Assistant affiche l'interface dans un cadre.
        csp.push_str("; frame-ancestors 'none'");
        h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    }
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

pub(super) async fn auth(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ingress = match (&app.cfg.trusted_ip, &peer) {
        (Some(t), Some(p)) => *t == p.ip().to_string(),
        _ => false,
    };
    let mut resp = gate(&app, req, next, peer, ingress).await;
    add_security_headers(resp.headers_mut(), ingress);
    resp
}

pub(super) async fn gate(app: &Arc<App>, mut req: Request, next: Next, peer: Option<SocketAddr>, ingress: bool) -> Response {
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let unsafe_method = !matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS);
    let ip = peer.map(|p| client_ip(app, &p, &headers)).unwrap_or_default();

    let is_tls = req.extensions().get::<crate::tls::IsTls>().is_some();
    let peer_cert = req.extensions().get::<crate::tls::PeerCert>().cloned();

    // Redirection de l'interface vers HTTPS quand elle est demandée.
    if !is_tls && !ingress && !path.starts_with("/api/sync/") {
        let st = app.node.lock().tls.clone();
        let port = *app.tls_listening.lock();
        if let (true, Some(port)) = (st.redirect_http, port) {
            let uri_auth = req.uri().authority().map(|a| a.as_str().to_string()).unwrap_or_default();
            let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or(&uri_auth);
            let bare = host.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map_or(host, |(h, _)| h);
            let target = if st.hostname.is_empty() { bare.to_string() } else { st.hostname.clone() };
            let pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
            if let Ok(loc) = HeaderValue::from_str(&format!("https://{target}:{port}{pq}")) {
                let mut r = StatusCode::PERMANENT_REDIRECT.into_response();
                r.headers_mut().insert(header::LOCATION, loc);
                return r;
            }
        }
    }

    // Synchronisation entre nœuds : jeton de cluster, avec la même protection.
    if path.starts_with("/api/sync/") {
        // Quand le chiffrement du cluster est actif, seul un nœud présentant un certificat valide est reçu
        // (sauf pour l'appairage, qui se fait avec le code et sans certificat).
        let mode = app.node.lock().tls.cluster_mode.clone();
        let open_route = path == "/api/sync/enroll" || path == "/api/sync/tlsinfo";
        if mode != "off" && !open_route && peer_cert.is_none() {
            app.auth.event(&ip, "sync_fail", "certificat de nœud requis");
            return (StatusCode::FORBIDDEN, Json(json!({"error": "certificat de nœud requis (chiffrement du cluster activé)"}))).into_response();
        }
        if let Some(w) = app.auth.locked(&ip) {
            return too_many(w);
        }
        let token = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or("");
        let expected = app.node.lock().cluster_token.clone();
        if !state::ct_eq(token, &expected) {
            // Un nœud en retard ou retiré présente un ancien code : refusé, sans bloquer son adresse
            // (il pourra être réajouté tout de suite avec le nouveau).
            if app.node.lock().retired_tokens.iter().any(|t| state::ct_eq(token, t)) {
                return (StatusCode::UNAUTHORIZED, Json(json!({"error": "ce code du cluster n'est plus valable"}))).into_response();
            }
            app.auth.failure(&ip);
            app.auth.event(&ip, "sync_fail", "jeton de cluster invalide");
            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "jeton de cluster invalide"}))).into_response();
        }
        if let Some(pc) = &peer_cert {
            tracing::debug!("synchro reçue de {} (empreinte {})", pc.subject, pc.fingerprint);
        }
        return next.run(req).await;
    }

    // Jeton d'API : accès programmatique, sans cookie ni contrôle d'origine.
    if let Some(tok) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| t.starts_with("atm_"))
    {
        if let Some(w) = app.auth.locked(&ip) {
            return too_many(w);
        }
        return match check_api_token(app, tok, &ip, unsafe_method, &path) {
            Ok(name) => {
                req.extensions_mut().insert(Actor(format!("jeton {name}")));
                next.run(req).await
            }
            Err((status, msg)) => {
                if status == StatusCode::UNAUTHORIZED {
                    app.auth.failure(&ip);
                    app.auth.event(&ip, "login_fail", "jeton d'API invalide");
                }
                (status, Json(json!({"error": msg}))).into_response()
            }
        };
    }

    if !ingress && unsafe_method {
        let uri_host = req.uri().authority().map(|a| a.as_str().to_string());
        let via_proxy = peer.map_or(false, |p| is_trusted_proxy(app, &p));
        if let Err(m) = csrf_check(&headers, uri_host.as_deref(), via_proxy, &app.cfg.allowed_origins) {
            return (StatusCode::FORBIDDEN, Json(json!({"error": m}))).into_response();
        }
    }

    let public = PUBLIC.contains(&path.as_str());
    let session_ok = session_token(&headers).map_or(false, |t| app.auth.validate(&t));
    if !(public || ingress || session_ok) {
        return if path.starts_with("/api/") {
            (StatusCode::UNAUTHORIZED, Json(json!({"error": "authentification requise"}))).into_response()
        } else {
            (StatusCode::FOUND, [(header::LOCATION, "login.html")]).into_response()
        };
    }
    if session_ok && !ingress && session_token(&headers).map_or(false, |t| app.auth.is_ro(&t)) {
        if let Some(m) = readonly_denied(&path, unsafe_method) {
            return (StatusCode::FORBIDDEN, Json(json!({"error": m}))).into_response();
        }
    }
    let actor = if ingress {
        "admin (Home Assistant)"
    } else if session_ok {
        "admin"
    } else {
        "anonyme"
    };
    req.extensions_mut().insert(Actor(actor.into()));
    next.run(req).await
}

/// Routes qui révèlent des secrets : réservées à l'administrateur connecté.
pub(super) const SECRET: &[&str] = &["/api/tokens", "/api/backup", "/api/tls/", "/api/cluster", "/api/auth/events", "/api/auth/readonly"];

/// Un jeton, même en écriture, n'atteint ni les comptes ni rien qui contienne le code du cluster.
pub(super) fn token_denied(path: &str, write: bool) -> bool {
    path.starts_with("/api/tokens")
        || (path.starts_with("/api/auth/") && path != "/api/auth/me")
        || path == "/api/cluster"
        || path.starts_with("/api/tls/")
        || (!write && SECRET.iter().any(|p| path.starts_with(p)))
}

/// Routes interdites à une session en lecture seule : toute modification, plus ce qui révèle des secrets.
pub(super) fn readonly_denied(path: &str, unsafe_method: bool) -> Option<&'static str> {
    if SECRET.iter().any(|p| path.starts_with(p)) {
        return Some("accès en lecture seule : cette page est réservée à l'administrateur");
    }
    if unsafe_method && !matches!(path, "/api/auth/logout" | "/api/check" | "/api/resolve") {
        return Some("accès en lecture seule : modification impossible");
    }
    None
}

/// Vérifie un jeton d'API : existence, expiration, adresse du client, portée.
pub(super) fn check_api_token(app: &Arc<App>, tok: &str, ip: &str, unsafe_method: bool, path: &str) -> Result<String, (StatusCode, String)> {
    let denied = |m: &str| (StatusCode::UNAUTHORIZED, m.to_string());
    let forbidden = |m: &str| (StatusCode::FORBIDDEN, m.to_string());
    let hash = auth::token_hash(tok);
    let (id, v) = app
        .store
        .find("tokens", |v| v["hash"].as_str().is_some_and(|h| state::ct_eq(h, &hash)))
        .ok_or_else(|| denied("jeton invalide"))?;
    if v["expires_at"].as_u64().map_or(false, |t| t < now_ms()) {
        return Err(denied("jeton expiré"));
    }
    let ips: Vec<String> = v["ips"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    if !ips.is_empty() {
        let set = ClientSet::parse(&ips);
        if !ip.parse::<std::net::IpAddr>().map_or(false, |a| set.contains(a)) {
            return Err(forbidden("adresse IP non autorisée pour ce jeton"));
        }
    }
    if token_denied(path, v["scope"].as_str() == Some("write")) {
        return Err(forbidden("cette route n'est pas accessible avec un jeton"));
    }
    let read_only_post = path == "/api/check" || path == "/api/resolve";
    if unsafe_method && !read_only_post && v["scope"].as_str() != Some("write") {
        return Err(forbidden("jeton en lecture seule"));
    }
    app.token_used.lock().insert(id, (now_ms(), ip.to_string()));
    Ok(v["name"].as_str().unwrap_or("sans nom").to_string())
}

#[derive(Deserialize)]
pub(super) struct LoginReq {
    username: String,
    password: String,
}

pub(super) async fn login(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    tls_ext: Option<Extension<crate::tls::IsTls>>,
    headers: HeaderMap,
    Json(r): Json<LoginReq>,
) -> Response {
    let ip = client_ip(&app, &peer, &headers);
    if let Some(w) = app.auth.locked(&ip) {
        return too_many(w);
    }
    let node = app.node.lock().clone();
    let pw = r.password.clone();
    // Deux accès : « admin » (tous les droits) et « lecture » (consultation seule, mot de passe distinct).
    let ro_login = r.username == "lecture";
    let pw_ok = tokio::task::spawn_blocking(move || if ro_login { auth::verify_ro(&node, &pw) } else { auth::verify_pw(&node, &pw) })
        .await
        .unwrap_or(false);
    if pw_ok && (r.username == "admin" || ro_login) {
        app.auth.success(&ip);
        // Migration de l'ancien format de hash.
        let migrate = !ro_login && app.node.lock().pw.is_none();
        if migrate {
            let pw = r.password.clone();
            if let Ok(h) = tokio::task::spawn_blocking(move || auth::hash_pw(&pw)).await {
                let mut n = app.node.lock();
                n.pw = Some(h);
                n.pw_hash.clear();
                n.pw_salt.clear();
                drop(n);
                app.save_node();
            }
        }
        let token = app.auth.create_session(&ip, ro_login);
        app.auth.event(&ip, "login_ok", if ro_login { "accès en lecture seule" } else { "" });
        let secure = tls_ext.is_some()
            || is_trusted_proxy(&app, &peer)
            && headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map_or(false, |v| v.eq_ignore_ascii_case("https"));
        let cookie = cookie_value(&token, auth::SESSION_MAX_AGE_S, secure);
        return ([(header::SET_COOKIE, cookie)], Json(json!({"ok": true}))).into_response();
    }
    // Échec : ralentissement, comptage, éventuel blocage.
    tokio::time::sleep(app.auth.tarpit()).await;
    let lock = app.auth.failure(&ip);
    app.auth.event(&ip, "login_fail", "");
    tracing::warn!("échec de connexion depuis {ip}");
    if let Some(d) = lock {
        app.auth.event(&ip, "locked", &format!("bloquée {} s", d.as_secs()));
        tracing::warn!("{ip} bloquée pendant {} s", d.as_secs());
        return too_many(d);
    }
    (StatusCode::UNAUTHORIZED, Json(json!({"error": "Identifiants incorrects"}))).into_response()
}

pub(super) async fn logout(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    if let Some(t) = session_token(&headers) {
        app.auth.revoke(&t);
        app.auth.event(&client_ip(&app, &peer, &headers), "logout", "");
    }
    ([(header::SET_COOKIE, cookie_value("", 0, false))], Json(json!({"ok": true}))).into_response()
}

pub(super) async fn me(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Res {
    let ingress = app.cfg.trusted_ip.as_deref() == Some(peer.ip().to_string().as_str());
    let tok = session_token(&headers);
    let session = tok.as_deref().map_or(false, |t| app.auth.validate(t));
    let ro = !ingress && session && tok.as_deref().map_or(false, |t| app.auth.is_ro(t));
    Ok(Json(json!({
        "authenticated": ingress || session,
        "ingress": ingress,
        "readonly": ro,
        "user": if ro { "lecture" } else { "admin" },
        "pw_locked": app.pw_locked,
    })))
}

#[derive(Deserialize)]
pub(super) struct PwReq {
    current: String,
    new: String,
}

pub(super) async fn change_password(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(r): Json<PwReq>,
) -> Result<Response, ApiErr> {
    if app.pw_locked {
        return Err(bad("le mot de passe est imposé par la configuration (ATOM_PASSWORD ou option de l'add-on)"));
    }
    let ip = client_ip(&app, &peer, &headers);
    if let Some(w) = app.auth.locked(&ip) {
        return Ok(too_many(w));
    }
    if r.new.chars().count() < 10 {
        return Err(bad("le nouveau mot de passe doit contenir au moins 10 caractères"));
    }
    let node = app.node.lock().clone();
    let cur = r.current.clone();
    let ok = tokio::task::spawn_blocking(move || auth::verify_pw(&node, &cur)).await.unwrap_or(false);
    if !ok {
        app.auth.failure(&ip);
        app.auth.event(&ip, "login_fail", "mot de passe actuel incorrect (changement de mot de passe)");
        return Err(bad("mot de passe actuel incorrect"));
    }
    let new = r.new.clone();
    let h = tokio::task::spawn_blocking(move || auth::hash_pw(&new)).await.map_err(|e| bad(e.to_string()))?;
    {
        let mut n = app.node.lock();
        n.pw = Some(h);
        n.pw_hash.clear();
        n.pw_salt.clear();
    }
    app.save_node();
    app.auth.revoke_others(session_token(&headers).as_deref());
    app.auth.event(&ip, "password_changed", "");
    Ok(Json(json!({"ok": true})).into_response())
}

pub(super) async fn revoke_others(State(app): State<Arc<App>>, headers: HeaderMap) -> Res {
    app.auth.revoke_others(session_token(&headers).as_deref());
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize, Default)]
pub(super) struct UnlockReq {
    /// Adresse à débloquer ; vide ou absente = toutes.
    ip: Option<String>,
}

pub(super) async fn auth_unlock(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>, Json(r): Json<UnlockReq>) -> Res {
    let ip = r.ip.unwrap_or_default();
    let n = app.auth.unlock(ip.trim());
    app.auth.event(if ip.is_empty() { "toutes" } else { ip.trim() }, "unlock", &format!("débloquée par {}", actor.0));
    Ok(Json(json!({"ok": true, "unlocked": n})))
}

#[derive(Deserialize)]
pub(super) struct RoReq {
    /// Nouveau mot de passe de l'accès en lecture seule ; vide = supprimer cet accès.
    password: String,
}

pub(super) async fn set_readonly(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>, Json(r): Json<RoReq>) -> Res {
    if r.password.is_empty() {
        app.node.lock().ro_pw = None;
    } else {
        if r.password.chars().count() < 8 {
            return Err(bad("le mot de passe de lecture seule doit contenir au moins 8 caractères"));
        }
        let pw = r.password.clone();
        let h = tokio::task::spawn_blocking(move || auth::hash_pw(&pw)).await.map_err(|e| bad(e.to_string()))?;
        app.node.lock().ro_pw = Some(h);
    }
    app.save_node();
    app.auth.revoke_ro();
    let what = if r.password.is_empty() { "accès en lecture seule supprimé" } else { "mot de passe de lecture seule défini" };
    app.auth.event("", "readonly", &format!("{what} par {}", actor.0));
    Ok(Json(json!({"ok": true})))
}

pub(super) async fn auth_events(State(app): State<Arc<App>>, headers: HeaderMap) -> Res {
    let cur = session_token(&headers);
    Ok(Json(json!({
        "readonly_enabled": app.node.lock().ro_pw.is_some(),
        "events": app.auth.events(),
        "locked": app.auth.locked_list().into_iter().map(|(ip, s)| json!({"ip": ip, "seconds": s})).collect::<Vec<_>>(),
        "sessions": app.auth.sessions(cur.as_deref()),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aucun_jeton_ne_lit_le_code_du_cluster() {
        for write in [false, true] {
            for path in ["/api/cluster", "/api/tls/status", "/api/tls/cluster/init-ca", "/api/tokens", "/api/auth/password"] {
                assert!(token_denied(path, write), "{path}");
            }
            for path in ["/api/info", "/api/health", "/api/stats", "/api/auth/me"] {
                assert!(!token_denied(path, write), "{path}");
            }
        }
        assert!(token_denied("/api/backup", false) && !token_denied("/api/backup", true));
    }
}
