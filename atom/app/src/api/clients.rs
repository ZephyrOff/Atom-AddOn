//! Clients, groupes et pause du filtrage.

use super::*;

// ---------- clients ----------

pub(super) async fn clients_list(State(app): State<Arc<App>>) -> Res {
    let seen = app.qlog.clients_summary();
    let groups = app.store.list("groups");
    let cfgs: Vec<(String, ClientCfg)> = app
        .store
        .list("clients")
        .into_iter()
        .filter_map(|(id, v, _)| serde_json::from_value::<ClientCfg>(v).ok().map(|c| (id, c)))
        .collect();
    let sets: Vec<(String, ClientSet)> = cfgs.iter().map(|(id, c)| (id.clone(), ClientSet::parse(&c.ids))).collect();

    #[derive(Default)]
    struct Agg {
        queries: u64,
        blocked: u64,
        last: u64,
        ips: Vec<String>,
    }
    let mut agg: HashMap<String, Agg> = HashMap::new();
    let mut loose: Vec<(String, Agg)> = Vec::new();
    for (ip, n, b, last) in seen {
        let owner = ip
            .parse::<std::net::IpAddr>()
            .ok()
            .and_then(|addr| sets.iter().filter_map(|(id, s)| s.specificity(addr).map(|sp| (sp, id))).max_by_key(|(sp, _)| *sp))
            .map(|(_, id)| id.clone());
        match owner {
            Some(id) => {
                let a = agg.entry(id).or_default();
                a.queries += n;
                a.blocked += b;
                a.last = a.last.max(last);
                a.ips.push(ip);
            }
            None => loose.push((ip.clone(), Agg { queries: n, blocked: b, last, ips: vec![ip] })),
        }
    }
    let mut clients: Vec<Value> = Vec::new();
    for (id, c) in &cfgs {
        let a = agg.remove(id).unwrap_or_default();
        clients.push(json!({
            "id": id, "key": id, "name": c.name, "ids": c.ids, "group": c.group, "notes": c.notes,
            "block_internet": c.block_internet, "block_lan": c.block_lan, "block_until": c.block_until,
            "filter_bypass_until": c.filter_bypass_until,
            "queries": a.queries, "blocked": a.blocked, "last_seen": a.last, "ips": a.ips,
        }));
    }
    for (ip, a) in loose {
        clients.push(json!({
            "id": null, "key": ip, "name": "", "ids": [ip.clone()], "group": "", "notes": "",
            "block_internet": false, "block_lan": false, "block_until": null,
            "queries": a.queries, "blocked": a.blocked, "last_seen": a.last, "ips": a.ips,
        }));
    }
    clients.sort_by(|a, b| b["last_seen"].as_u64().cmp(&a["last_seen"].as_u64()));
    let group_rows: Vec<Value> = groups
        .into_iter()
        .map(|(id, v, _)| {
            let members: Vec<&Value> = clients.iter().filter(|c| c["group"].as_str() == Some(id.as_str())).collect();
            let q: u64 = members.iter().filter_map(|c| c["queries"].as_u64()).sum();
            let b: u64 = members.iter().filter_map(|c| c["blocked"].as_u64()).sum();
            let mut g = v;
            g["id"] = json!(id);
            g["members"] = json!(members.len());
            g["queries"] = json!(q);
            g["blocked"] = json!(b);
            g
        })
        .collect();
    Ok(Json(json!({"clients": clients, "groups": group_rows})))
}

#[derive(Deserialize)]
pub(super) struct PauseReq {
    minutes: Option<u64>,
}

pub(super) async fn pause(State(app): State<Arc<App>>, Extension(actor): Extension<Actor>, Json(r): Json<PauseReq>) -> Res {
    let mut s: Settings = app
        .store
        .get("settings", "main")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    s.pause_until = r.minutes.filter(|m| *m > 0).map(|m| now_ms() + m * 60_000);
    app.store.put_as("settings", "main", serde_json::to_value(&s).unwrap_or_default(), &actor.0);
    Ok(Json(json!({"ok": true, "pause_until": s.pause_until})))
}
