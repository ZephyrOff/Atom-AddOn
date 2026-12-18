//! Cluster : appairage, retrait de nœuds et points d'entrée pour les pairs.

use super::*;

// ---------- cluster ----------

pub(super) async fn cluster(State(app): State<Arc<App>>) -> Res {
    let n = app.node.lock().clone();
    let st = app.peer_status.lock().clone();
    let peers: Vec<Value> = n
        .peers
        .iter()
        .map(|p| {
            let s = st.get(&p.id).cloned().unwrap_or_default();
            json!({"id": p.id, "name": if s.name.is_empty() { p.name.clone() } else { s.name.clone() }, "url": p.url,
                   "ok": s.ok, "last_ok": s.last_ok, "latency_ms": s.latency_ms, "error": s.last_error})
        })
        .collect();
    Ok(Json(json!({
        "node": {"id": n.node_id, "name": n.name, "advertise_url": n.advertise_url},
        "token": n.cluster_token,
        "pairing_code": crate::api_tls::pairing_code(&app),
        "cluster_mode": n.tls.cluster_mode,
        "peers": peers,
    })))
}

/// Une erreur réseau avec toutes ses causes (par exemple l'erreur TLS précise).
pub(super) fn err_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let m = c.to_string();
        if !s.contains(&m) {
            s.push_str(" → ");
            s.push_str(&m);
        }
        cur = c.source();
    }
    s
}

#[derive(Deserialize)]
pub(super) struct JoinReq {
    url: String,
    /// Code d'appairage : le jeton du cluster, éventuellement suivi de « . » et de l'empreinte de l'autorité.
    token: String,
    self_url: String,
}

pub(super) async fn cluster_join(State(app): State<Arc<App>>, Json(r): Json<JoinReq>) -> Res {
    use crate::tls;
    let url = r.url.trim().trim_end_matches('/').to_string();
    let self_url = r.self_url.trim().trim_end_matches('/').to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(bad("l'adresse de l'autre nœud doit commencer par http:// ou https://"));
    }
    if !(self_url.starts_with("http://") || self_url.starts_with("https://")) {
        return Err(bad("l'adresse de ce nœud doit commencer par http:// ou https://"));
    }
    let code = r.token.trim().to_string();
    let (token, code_fp) = match code.split_once('.') {
        Some((t, f)) => (t.to_string(), f.trim().to_ascii_lowercase()),
        None => (code.clone(), String::new()),
    };
    let (id, name) = {
        let n = app.node.lock();
        (n.node_id.clone(), n.name.clone())
    };
    // Le serveur est vérifié avant tout envoi du code : par l'empreinte que contient ce code, par la PKI
    // privée déjà importée, ou à défaut par les autorités publiques.
    let probe = if !url.starts_with("https://") {
        app.http.clone()
    } else if !code_fp.is_empty() {
        if code_fp.len() < 16 || !code_fp.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(bad("l'empreinte contenue dans le code d'appairage est incomplète"));
        }
        tls::pairing_client(&code_fp).map_err(|e| bad(e.to_string()))?
    } else if app.node.lock().tls.cluster_mode == "pki" {
        (**app.sync_client.load()).clone()
    } else {
        app.http.clone()
    };
    let info_resp = probe
        .get(format!("{url}/api/sync/tlsinfo"))
        .bearer_auth(&token)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| bad(format!("connexion impossible : {}", err_chain(&e))))?;
    if info_resp.status() == StatusCode::UNAUTHORIZED {
        return Err(bad("code d'appairage refusé"));
    }
    if !info_resp.status().is_success() {
        return Err(bad(format!("l'autre nœud a répondu {}", info_resp.status())));
    }
    let info: Value = info_resp.json().await.map_err(|e| bad(e.to_string()))?;
    let mode = info["mode"].as_str().unwrap_or("off").to_string();
    let remote_fp = info["ca_fingerprint"].as_str().unwrap_or("").to_string();
    let check_fp = |fp: &str| -> Result<(), ApiErr> {
        if code_fp.is_empty() {
            return Err(bad("ce cluster est chiffré : le code d'appairage doit contenir l'empreinte de l'autorité (« jeton.empreinte »), copie-le depuis la page Certificats ou Cluster de l'autre nœud"));
        }
        if fp.is_empty() || !fp.starts_with(&code_fp) {
            return Err(bad("l'empreinte de l'autorité ne correspond pas à celle du code : appairage interrompu"));
        }
        Ok(())
    };
    if mode != "off" && !url.starts_with("https://") {
        return Err(bad("ce cluster est chiffré : l'adresse de l'autre nœud doit commencer par https://"));
    }
    if mode != "off" && !self_url.starts_with("https://") {
        return Err(bad("ce cluster est chiffré : l'adresse de ce nœud doit commencer par https://"));
    }
    let remote_id;
    let remote_name;
    let mut remote_ca = String::new();
    match mode.as_str() {
        "off" => {
            let resp = probe
                .post(format!("{url}/api/sync/hello"))
                .bearer_auth(&token)
                .timeout(std::time::Duration::from_secs(10))
                .json(&json!({"id": id, "name": name, "url": self_url}))
                .send()
                .await
                .map_err(|e| bad(format!("connexion impossible : {}", err_chain(&e))))?;
            if !resp.status().is_success() {
                return Err(bad(format!("l'autre nœud a répondu {}", resp.status())));
            }
            let remote: Value = resp.json().await.map_err(|e| bad(e.to_string()))?;
            remote_id = remote["id"].as_str().unwrap_or("").to_string();
            remote_name = remote["name"].as_str().unwrap_or("").to_string();
            // Ce nœud quitte un éventuel chiffrement précédent.
            app.node.lock().tls.cluster_mode = "off".into();
        }
        "ca" => {
            check_fp(&remote_fp)?;
            let mut names = tls::node_names(&app);
            if let Some(h) = tls::url_host(&self_url) {
                names.push(h);
            }
            let (csr, key) = tls::gen_csr(&names, &id).map_err(|e| bad(e.to_string()))?;
            let resp: Value = probe
                .post(format!("{url}/api/sync/enroll"))
                .bearer_auth(&token)
                .timeout(std::time::Duration::from_secs(15))
                .json(&json!({"id": id, "name": name, "url": self_url, "kind": "csr", "csr_pem": csr}))
                .send()
                .await
                .map_err(|e| bad(format!("connexion impossible : {}", err_chain(&e))))?
                .json()
                .await
                .map_err(|e| bad(e.to_string()))?;
            let (Some(crt), Some(ca)) = (resp["cert_pem"].as_str(), resp["ca_pem"].as_str()) else {
                return Err(bad(resp["error"].as_str().unwrap_or("réponse d'appairage invalide").to_string()));
            };
            if !tls::fingerprint(ca).starts_with(&code_fp) {
                return Err(bad("l'autorité reçue ne correspond pas à l'empreinte du code : appairage interrompu"));
            }
            tls::certified_key(crt, &key).map_err(|e| bad(e.to_string()))?;
            tls::write(&app, "ca.crt", ca).map_err(|e| bad(e.to_string()))?;
            tls::remove(&app, "ca.key");
            tls::write(&app, "node.crt", crt).map_err(|e| bad(e.to_string()))?;
            tls::write(&app, "node.key", &key).map_err(|e| bad(e.to_string()))?;
            {
                let mut n = app.node.lock();
                n.tls.cluster_mode = "ca".into();
                n.ca_url = url.clone();
            }
            remote_id = resp["id"].as_str().unwrap_or("").to_string();
            remote_name = resp["name"].as_str().unwrap_or("").to_string();
        }
        "selfsigned" => {
            check_fp(&remote_fp)?;
            let mut names = tls::node_names(&app);
            if let Some(h) = tls::url_host(&self_url) {
                names.push(h);
            }
            crate::api_tls::ensure_own_ca(&app, &names).map_err(|e| bad(e.to_string()))?;
            let mine = tls::read(&app, "ca.crt").unwrap_or_default();
            let resp: Value = probe
                .post(format!("{url}/api/sync/enroll"))
                .bearer_auth(&token)
                .timeout(std::time::Duration::from_secs(15))
                .json(&json!({"id": id, "name": name, "url": self_url, "kind": "ca", "ca_pem": mine}))
                .send()
                .await
                .map_err(|e| bad(format!("connexion impossible : {}", err_chain(&e))))?
                .json()
                .await
                .map_err(|e| bad(e.to_string()))?;
            let Some(ca) = resp["ca_pem"].as_str() else {
                return Err(bad(resp["error"].as_str().unwrap_or("réponse d'appairage invalide").to_string()));
            };
            if !tls::fingerprint(ca).starts_with(&code_fp) {
                return Err(bad("l'autorité reçue ne correspond pas à l'empreinte du code : appairage interrompu"));
            }
            remote_id = resp["id"].as_str().unwrap_or("").to_string();
            remote_name = resp["name"].as_str().unwrap_or("").to_string();
            tls::write(&app, &format!("peers/{remote_id}.crt"), ca).map_err(|e| bad(e.to_string()))?;
            remote_ca = ca.to_string();
            app.node.lock().tls.cluster_mode = "selfsigned".into();
        }
        "pki" => {
            if app.node.lock().tls.cluster_mode != "pki" {
                return Err(bad("ce cluster utilise une PKI privée : importe d'abord le certificat de ce nœud dans la page Certificats"));
            }
            let client = app.sync_client.load_full();
            let resp = client
                .post(format!("{url}/api/sync/hello"))
                .bearer_auth(&token)
                .timeout(std::time::Duration::from_secs(10))
                .json(&json!({"id": id, "name": name, "url": self_url}))
                .send()
                .await
                .map_err(|e| bad(format!("connexion impossible : {}. Vérifie que l'autre nœud est en mode PKI privée avec son certificat importé, qu'il écoute sur ce port HTTPS, et que l'adresse saisie figure dans son certificat.", err_chain(&e))))?;
            if !resp.status().is_success() {
                return Err(bad(format!("l'autre nœud a répondu {}", resp.status())));
            }
            let remote: Value = resp.json().await.map_err(|e| bad(e.to_string()))?;
            remote_id = remote["id"].as_str().unwrap_or("").to_string();
            remote_name = remote["name"].as_str().unwrap_or("").to_string();
        }
        other => return Err(bad(format!("mode de chiffrement inconnu : {other}"))),
    }
    if remote_id.is_empty() || remote_id == id {
        return Err(bad("réponse invalide de l'autre nœud"));
    }
    {
        let mut n = app.node.lock();
        n.cluster_token = token;
        n.pending_rekey.clear();
        n.advertise_url = self_url;
        n.forgotten.retain(|f| f != &remote_id);
        n.peers.retain(|p| p.id != remote_id);
        n.peers.push(Peer { id: remote_id, name: remote_name, url, ca_pem: remote_ca });
    }
    app.save_node();
    tls::refresh_sync_client(&app);
    app.tls_reload.notify_one();
    app.sync_wake.notify_one();
    Ok(Json(json!({"ok": true})))
}

pub(super) async fn cluster_sync(State(app): State<Arc<App>>) -> Res {
    sync::sync_once(&app).await;
    Ok(Json(json!({"ok": true})))
}

/// Retirer un nœud change le code : sans cela, il continuerait à se synchroniser.
pub(super) async fn peer_remove(State(app): State<Arc<App>>, Path(id): Path<String>) -> Res {
    sync::rotate_token(&app, vec![id]).await;
    cluster_rekey_result(&app)
}

pub(super) async fn cluster_rekey(State(app): State<Arc<App>>) -> Res {
    sync::rotate_token(&app, Vec::new()).await;
    cluster_rekey_result(&app)
}

pub(super) fn cluster_rekey_result(app: &App) -> Res {
    let pending: Vec<String> = app.node.lock().pending_rekey.iter().map(|p| p.name.clone()).collect();
    Ok(Json(json!({"ok": true, "pending": pending})))
}

pub(super) async fn sync_rekey(State(app): State<Arc<App>>, Json(r): Json<sync::Rekey>) -> Res {
    if r.token.len() < 16 {
        return Err(bad("code invalide"));
    }
    app.node.lock().set_token(r.token);
    sync::forget(&app, &r.revoked);
    app.sync_wake.notify_one();
    Ok(Json(json!({"ok": true})))
}

// ---------- points d'entrée pour les pairs ----------

pub(super) async fn sync_pull(State(app): State<Arc<App>>, Json(r): Json<PullReq>) -> Res {
    Ok(Json(serde_json::to_value(sync::answer_pull(&app, r)).unwrap_or_default()))
}

#[derive(Deserialize)]
pub(super) struct Hello {
    id: String,
    name: String,
    url: String,
}

pub(super) async fn sync_hello(State(app): State<Arc<App>>, Json(h): Json<Hello>) -> Res {
    if h.id == app.node_id() {
        return Err(bad("ce nœud est déjà celui-ci"));
    }
    {
        let mut n = app.node.lock();
        n.forgotten.retain(|f| f != &h.id);
        n.peers.retain(|p| p.id != h.id);
        n.peers.push(Peer { id: h.id, name: h.name, url: h.url.trim_end_matches('/').to_string(), ca_pem: String::new() });
    }
    app.save_node();
    app.sync_wake.notify_one();
    Ok(Json(json!({"id": app.node_id(), "name": app.node_name()})))
}

pub(super) async fn sync_notify(State(app): State<Arc<App>>, _h: HeaderMap) -> Res {
    app.sync_wake.notify_one();
    Ok(Json(json!({"ok": true})))
}
