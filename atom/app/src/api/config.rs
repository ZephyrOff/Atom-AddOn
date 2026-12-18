//! Configuration : collections d'objets, upstreams et listes.

use super::*;

// ---------- collections ----------

pub(super) fn check_col(col: &str) -> Result<(), ApiErr> {
    if model::COLLECTIONS.contains(&col) {
        Ok(())
    } else {
        Err(not_found("collection inconnue"))
    }
}

pub(super) async fn list_col(State(app): State<Arc<App>>, Path(col): Path<String>) -> Res {
    check_col(&col)?;
    let items: Vec<Value> = app
        .store
        .list(&col)
        .into_iter()
        .map(|(id, mut v, hlc)| {
            if let Some(o) = v.as_object_mut() {
                o.insert("id".into(), json!(id));
                o.insert("updated_at".into(), json!(hlc.wall));
            }
            v
        })
        .collect();
    Ok(Json(Value::Array(items)))
}

pub(super) async fn put_value(app: &Arc<App>, col: &str, id: &str, body: Value, actor: &str) -> Res {
    check_col(col)?;
    let mut body = body;
    if let Some(o) = body.as_object_mut() {
        o.remove("id");
        o.remove("updated_at");
    }
    let v = model::validate(col, body).map_err(bad)?;
    if col == "rewrites" || col == "records" || col == "lists" {
        for (field, target) in [("clients", "clients"), ("groups", "groups")] {
            for sid in v.get(field).and_then(|x| x.as_array()).into_iter().flatten().filter_map(|x| x.as_str()) {
                if app.store.get(target, sid).is_none() {
                    return Err(bad(format!("{} introuvable : {sid}", if field == "clients" { "client" } else { "groupe" })));
                }
            }
        }
    }
    if col == "clients" {
        if let Some(g) = v.get("group").and_then(|x| x.as_str()).filter(|g| !g.is_empty()) {
            if app.store.get("groups", g).is_none() {
                return Err(bad("groupe introuvable"));
            }
        }
    }
    app.store.put_as(col, id, v.clone(), actor);
    if col == "lists" {
        let (a, id) = (app.clone(), id.to_string());
        tokio::spawn(async move {
            let _ = crate::lists::refresh(&a, &id, true).await;
        });
    }
    Ok(Json(json!({"id": id, "value": v})))
}

pub(super) async fn create(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>, Path(col): Path<String>, Json(body): Json<Value>) -> Res {
    let id = state::random_hex(4);
    put_value(&app, &col, &id, body, &actor.0).await
}

pub(super) async fn update(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>, Path((col, id)): Path<(String, String)>, Json(body): Json<Value>) -> Res {
    put_value(&app, &col, &id, body, &actor.0).await
}

pub(super) async fn remove(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>, Path((col, id)): Path<(String, String)>) -> Res {
    check_col(&col)?;
    if col == "settings" {
        return Err(bad("les réglages ne peuvent pas être supprimés"));
    }
    if col == "clients" || col == "groups" {
        strip_scope(&app, &col, &id, &actor.0);
    }
    if col == "zones" {
        if let Some(z) = app.store.get("zones", &id) {
            let zname = z.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            for (rid, rv, _) in app.store.list("records") {
                if rv.get("zone").and_then(|v| v.as_str()) == Some(&zname) {
                    app.store.delete_as("records", &rid, &actor.0);
                }
            }
        }
    }
    app.store.delete_as(&col, &id, &actor.0);
    Ok(Json(json!({"ok": true})))
}

/// Retire un client ou un groupe supprimé des portées. Une configuration qui n'avait que lui
/// pour portée est supprimée, plutôt que de devenir générale par erreur.
pub(super) fn strip_scope(app: &Arc<App>, kind: &str, id: &str, actor: &str) {
    for col in ["rewrites", "records", "lists"] {
        for (oid, mut v, _) in app.store.list(col) {
            let Some(arr) = v.get_mut(kind).and_then(|x| x.as_array_mut()) else { continue };
            let before = arr.len();
            arr.retain(|x| x.as_str() != Some(id));
            if arr.len() == before {
                continue;
            }
            let empty = |f: &str| v.get(f).and_then(|x| x.as_array()).map_or(true, |a| a.is_empty());
            if empty("clients") && empty("groups") {
                if col == "lists" {
                    // Une liste qui n'avait que lui pour portée est désactivée, pas étendue à tout le monde.
                    v["enabled"] = json!(false);
                    app.store.put_as(col, &oid, v, actor);
                } else {
                    app.store.delete_as(col, &oid, actor);
                }
            } else {
                app.store.put_as(col, &oid, v, actor);
            }
        }
    }
    if kind == "groups" {
        for (cid, mut v, _) in app.store.list("clients") {
            if v.get("group").and_then(|x| x.as_str()) == Some(id) {
                v["group"] = json!("");
                app.store.put_as("clients", &cid, v, actor);
            }
        }
    }
}

// ---------- upstreams ----------

#[derive(Deserialize)]
pub(super) struct ReorderReq {
    ids: Vec<String>,
}

pub(super) async fn reorder(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>, Json(r): Json<ReorderReq>) -> Res {
    for (i, id) in r.ids.iter().enumerate() {
        let Some(v) = app.store.get("upstreams", id) else { continue };
        let Ok(mut u) = serde_json::from_value::<UpstreamCfg>(v) else { continue };
        let order = (i + 1) as f64;
        if (u.order - order).abs() > f64::EPSILON {
            u.order = order;
            app.store.put_as("upstreams", id, serde_json::to_value(&u).unwrap_or_default(), &actor.0);
        }
    }
    Ok(Json(json!({"ok": true})))
}

pub(super) async fn upstream_status(State(app): State<Arc<App>>) -> Res {
    let h = app.health.lock().clone();
    Ok(Json(serde_json::to_value(h).unwrap_or_default()))
}

pub(super) async fn run_probe(app: &Arc<App>, id: &str, cfg: &UpstreamCfg) -> Res {
    let u = upstream::Upstream::new(id, &cfg.name, &cfg.address, &cfg.bootstrap, cfg.domains.clone(), cfg.backup)
        .map_err(|e| bad(e.to_string()))?;
    let health = if id == "tmp" { Default::default() } else { app.health.clone() };
    match upstream::probe(&u, &health).await {
        Ok(ms) => Ok(Json(json!({"ok": true, "latency_ms": ms}))),
        Err(e) => Ok(Json(json!({"ok": false, "error": e}))),
    }
}

pub(super) async fn upstream_test(State(app): State<Arc<App>>, Path(id): Path<String>) -> Res {
    let cfg: UpstreamCfg = app
        .store
        .get("upstreams", &id)
        .and_then(|v| serde_json::from_value(v).ok())
        .ok_or_else(|| not_found("upstream introuvable"))?;
    run_probe(&app, &id, &cfg).await
}

pub(super) async fn upstream_test_new(State(app): State<Arc<App>>, Json(cfg): Json<UpstreamCfg>) -> Res {
    run_probe(&app, "tmp", &cfg).await
}

// ---------- listes ----------

pub(super) async fn lists_status(State(app): State<Arc<App>>) -> Res {
    let m = app.lists_meta.lock().clone();
    Ok(Json(serde_json::to_value(m).unwrap_or_default()))
}

pub(super) async fn list_refresh(State(app): State<Arc<App>>, Path(id): Path<String>) -> Res {
    match crate::lists::refresh(&app, &id, true).await {
        Ok(()) => Ok(Json(json!({"ok": true}))),
        Err(e) => Ok(Json(json!({"ok": false, "error": e.to_string()}))),
    }
}

pub(super) async fn lists_refresh_all(State(app): State<Arc<App>>) -> Res {
    let lists = app
        .store
        .list("lists")
        .into_iter()
        .filter_map(|(id, v, _)| serde_json::from_value::<ListCfg>(v).ok().filter(|l| l.kind == "url" && l.enabled).map(|l| (id, l.name)))
        .collect();
    let errors = crate::lists::refresh_many(&app, lists, true).await;
    Ok(Json(json!({"ok": errors.is_empty(), "errors": errors})))
}
