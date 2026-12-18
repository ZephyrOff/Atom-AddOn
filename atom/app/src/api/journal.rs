//! Test d'un domaine, journal, statistiques et cache.

use super::*;

// ---------- test d'un domaine ----------

#[derive(Deserialize)]
pub struct CheckReq {
    pub domain: String,
    pub client: Option<String>,
    #[serde(rename = "type")]
    pub qtype: Option<String>,
}

pub async fn check(State(app): State<Arc<App>>, Json(r): Json<CheckReq>) -> Res {
    let name = model::norm_domain(&r.domain);
    if name.is_empty() {
        return Err(bad("domaine vide"));
    }
    let eng = app.engine.load_full();
    let now = now_ms();
    let q = Query { id: 0, rd: true, name: name.clone(), qtype: dnswire::T_A, qclass: 1, qend: 0, edns_size: None };
    let client: Option<std::net::IpAddr> = r.client.as_deref().and_then(|c| c.trim().parse().ok());
    let ident: Identity = client.map(|ip| eng.identify(ip)).unwrap_or_default();
    let acc = eng.access(&ident, now);
    let denied = |what: &str| Ok(Json(json!({"result": "blocked", "detail": format!("accès {what} bloqué ({})", acc.who), "list": "Accès réseau"})));
    let allowed = |detail: String| Ok(Json(json!({"result": "allowed", "detail": detail})));
    if eng.settings.rewrites_enabled {
        if let Some(rw) = eng.rewrite_lookup(&name, now, &ident) {
            let lan = rw.iter().all(|e| matches!(&e.ans, RwAns::Ip(ip) if crate::clients::is_private(ip)));
            if lan && acc.lan {
                return denied("LAN");
            }
            if !lan && acc.internet {
                return denied("Internet");
            }
            let a = rw
                .iter()
                .map(|e| match &e.ans {
                    RwAns::Ip(ip) => ip.to_string(),
                    RwAns::Cname(c) => c.clone(),
                })
                .collect::<Vec<_>>()
                .join(", ");
            return Ok(Json(json!({"result": "rewritten", "detail": format!("réécriture DNS vers {a}")})));
        }
    }
    if let Some(z) = eng.zone_answer(&q, &ident) {
        if acc.lan {
            return denied("LAN");
        }
        let nx = z.rcode == dnswire::RC_NXDOMAIN;
        return Ok(Json(json!({"result": "zone", "detail": if nx { "NXDOMAIN (zone locale)" } else { "répondu par une zone locale" }})));
    }
    let paused = eng.settings.pause_until.is_some_and(|t| t > now);
    let mut hit = None;
    let mut why = String::from("aucune règle ne correspond");
    if !eng.settings.filtering_enabled {
        why = "le filtrage est désactivé".into();
    } else if paused {
        why = "le filtrage est en pause".into();
    } else if let Some(d) = eng.temp_allowed(&name, now) {
        why = format!("autorisation temporaire ({d})");
    } else if let Some(who) = eng.bypass(&ident, now) {
        why = format!("le filtrage est suspendu pour {who}");
    } else {
        let ip = client.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let qtype = r.qtype.as_deref().and_then(dnswire::type_from_name).unwrap_or(dnswire::T_A);
        let fctx = filter::Ctx { ip, client_name: eng.client_name(&ident), qtype };
        hit = filter::check(&eng.lists_for(&ident), &name, &fctx, &eng.disabled);
    }
    let verdict = hit.as_ref().map(|h| match &h.kind {
        HitKind::Block => "blocked",
        HitKind::Allow => "allowed",
        HitKind::Rewrite(_) => "rewritten",
    });
    // Le blocage d'Internet s'applique même à un domaine que les listes laissent passer.
    if acc.internet && matches!(verdict, None | Some("allowed")) {
        return denied("Internet");
    }
    match (hit, verdict) {
        (Some(h), Some(v)) => Ok(Json(json!({"result": v, "rule": h.rule, "list": h.list}))),
        _ => allowed(why),
    }
}

// ---------- journal et statistiques ----------

#[derive(Deserialize, Default)]
pub(super) struct LogParams {
    search: Option<String>,
    status: Option<String>,
    node: Option<String>,
    client: Option<String>,
    qtype: Option<String>,
    limit: Option<usize>,
    before: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    ids: Option<String>,
}

pub(super) fn ids_set(ids: &Option<String>) -> Option<ClientSet> {
    ids.as_ref()
        .filter(|s| !s.is_empty())
        .map(|s| ClientSet::parse(&s.split(',').map(str::to_string).collect::<Vec<_>>()))
}

/// Exécute une lecture du journal hors des tâches qui servent le DNS.
pub(super) async fn blocking<T: Send + 'static>(app: Arc<App>, f: impl FnOnce(&App) -> T + Send + 'static) -> Result<T, ApiErr> {
    tokio::task::spawn_blocking(move || f(&app)).await.map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

pub(super) async fn log_facets(State(app): State<Arc<App>>) -> Res {
    let facets = blocking(app, |a| a.qlog.facets()).await?;
    Ok(Json(serde_json::to_value(facets).unwrap_or_default()))
}

/// Vide le journal de tous les nœuds : l'ordre est répliqué comme un réglage.
pub(super) async fn log_clear(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>) -> Res {
    app.store.put_as("logctl", "main", json!({"cleared_before": now_ms()}), &actor.0);
    blocking(app, crate::maintain_log).await?;
    Ok(Json(json!({"ok": true})))
}

pub(super) async fn log(State(app): State<Arc<App>>, QS(p): QS<LogParams>) -> Res {
    let f = crate::qlog::LogFilter {
        search: p.search.unwrap_or_default(),
        status: p.status.unwrap_or_default(),
        node: p.node.unwrap_or_default(),
        client: p.client.unwrap_or_default(),
        qtype: p.qtype.unwrap_or_default(),
        limit: p.limit.unwrap_or(100),
        before: p.before,
        from: p.from,
        to: p.to,
        ids: ids_set(&p.ids),
    };
    let entries = blocking(app, move |a| a.qlog.query(&f)).await?;
    Ok(Json(serde_json::to_value(entries).unwrap_or_default()))
}

#[derive(Deserialize, Default)]
pub(super) struct StatsParams {
    node: Option<String>,
    ids: Option<String>,
}

pub(super) async fn stats(State(app): State<Arc<App>>, QS(p): QS<StatsParams>) -> Res {
    let set = ids_set(&p.ids);
    let s = app.qlog.stats(&p.node.unwrap_or_default(), set.as_ref());
    let mut v = serde_json::to_value(&s).unwrap_or_default();
    // noms lisibles des nœuds
    let mut names: HashMap<String, String> = HashMap::new();
    names.insert(app.node_id(), app.node_name());
    for (id, st) in app.peer_status.lock().iter() {
        names.insert(id.clone(), st.name.clone());
    }
    v["node_names"] = json!(names);
    Ok(Json(v))
}

pub(super) fn addr_string(t: u16, rd: &[u8]) -> Option<String> {
    if t == dnswire::T_A && rd.len() == 4 {
        Some(std::net::Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]).to_string())
    } else if t == dnswire::T_AAAA && rd.len() == 16 {
        let mut b = [0u8; 16];
        b.copy_from_slice(rd);
        Some(std::net::Ipv6Addr::from(b).to_string())
    } else {
        None
    }
}

#[derive(Deserialize, Default)]
pub(super) struct CacheParams {
    search: Option<String>,
    limit: Option<usize>,
}

pub(super) async fn cache_list(State(app): State<Arc<App>>, QS(p): QS<CacheParams>) -> Res {
    let now = std::time::Instant::now();
    let search = p.search.unwrap_or_default().to_lowercase();
    let limit = p.limit.unwrap_or(500).clamp(1, 5000);
    let c = app.cache.lock();
    let live: Vec<_> = c.iter().filter(|(_, e)| e.expires > now).collect();
    let total = live.len();
    let mut v: Vec<Value> = live
        .into_iter()
        .filter(|(k, _)| search.is_empty() || k.0.contains(&search))
        .map(|(k, e)| {
            let info = dnswire::response_info(&e.data).unwrap_or_default();
            let answers: Vec<String> = info.addrs.iter().filter_map(|(t, rd, _)| addr_string(*t, rd)).collect();
            json!({"name": k.0, "type": dnswire::type_name(k.1), "ttl": (e.expires - now).as_secs(), "size": e.data.len(), "rcode": info.rcode, "answers": answers})
        })
        .collect();
    drop(c);
    v.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()).then(a["type"].as_str().cmp(&b["type"].as_str())));
    v.truncate(limit);
    Ok(Json(json!({
        "entries": v,
        "total": total,
        "hits": app.cache_hits.load(std::sync::atomic::Ordering::Relaxed),
        "misses": app.cache_misses.load(std::sync::atomic::Ordering::Relaxed),
        "capacity": app.engine.load().settings.cache_size,
        "enabled": app.engine.load().settings.cache_enabled,
    })))
}

#[derive(Deserialize)]
pub(super) struct CacheKey {
    name: String,
    #[serde(rename = "type")]
    qtype: String,
}

#[derive(Deserialize)]
pub(super) struct CacheDelete {
    entries: Vec<CacheKey>,
}

pub(super) async fn cache_delete(State(app): State<Arc<App>>, Json(r): Json<CacheDelete>) -> Res {
    let set: std::collections::HashSet<(String, String)> =
        r.entries.into_iter().map(|k| (k.name.to_lowercase(), k.qtype.to_uppercase())).collect();
    let mut c = app.cache.lock();
    let before = c.len();
    c.retain(|k, _| !set.contains(&(k.0.clone(), dnswire::type_name(k.1))));
    Ok(Json(json!({"deleted": before - c.len()})))
}

pub(super) async fn cache_flush(State(app): State<Arc<App>>) -> Res {
    let mut c = app.cache.lock();
    let n = c.len();
    c.clear();
    Ok(Json(json!({"ok": true, "deleted": n})))
}
