//! Journal des requêtes, répliqué entre les nœuds et conservé dans une base SQLite (`querylog.db`).
//! Chaque entrée appartient à un nœud d'origine et porte un numéro de séquence croissant.
//!
//! Le serveur DNS ne fait qu'ajouter en mémoire ; l'écriture sur disque se fait par lots, et avant
//! chaque lecture. Les compteurs des dernières 24 h sont tenus en mémoire et recalculés depuis la
//! base au démarrage.

use crate::clients::ClientSet;
use crate::store::now_ms;
use parking_lot::Mutex;
use rusqlite::{params, Connection, Row};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LogEntry {
    pub node: String,
    pub seq: u64,
    pub ts: u64,
    pub client: String,
    pub name: String,
    pub qtype: String,
    /// allowed | blocked | rewritten | zone | error
    pub result: String,
    pub reason: String,
    pub list: String,
    pub upstream: String,
    pub cached: bool,
    pub ms: u32,
    pub rcode: u8,
    /// Réponse authentifiée par DNSSEC (bit AD de l'upstream).
    #[serde(default)]
    pub ad: bool,
}

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
/// Entrées en attente d'écriture au-delà desquelles les plus anciennes sont abandonnées (disque en panne).
const MAX_PENDING: usize = 100_000;
/// Domaines distincts comptés par heure et par nœud : au-delà, les nouveaux ne sont plus classés.
const MAX_DOMAINS: usize = 5000;
/// Clients distincts par heure et par nœud : au-delà, ils sont regroupés sous une clé vide.
const MAX_CLIENTS: usize = 2000;

#[derive(Default)]
struct Counts {
    total: u64,
    blocked: u64,
    rewritten: u64,
    cached: u64,
    /// Somme et nombre des latences des réponses autorisées hors cache.
    ms_sum: u64,
    ms_n: u64,
    last: u64,
}

#[derive(Default)]
struct Bucket {
    clients: HashMap<String, Counts>,
    domains: HashMap<String, u64>,
    blocked: HashMap<String, u64>,
}

/// Compteurs des dernières 24 h, par nœud d'origine et par heure. Les parcourir évite de relire
/// tout le journal à chaque affichage du tableau de bord.
#[derive(Default)]
struct Tally {
    per: HashMap<String, BTreeMap<u64, Bucket>>,
}

/// Première heure de la fenêtre de 24 h (l'heure en cours comprise).
fn first_hour(now: u64) -> u64 {
    (now / HOUR_MS).saturating_sub(23)
}

fn bump(m: &mut HashMap<String, u64>, key: &str) {
    if let Some(n) = m.get_mut(key) {
        *n += 1;
    } else if m.len() < MAX_DOMAINS {
        m.insert(key.to_string(), 1);
    }
}

impl Tally {
    fn add(&mut self, e: &LogEntry, now: u64) {
        let first = first_hour(now);
        let hours = self.per.entry(e.node.clone()).or_default();
        while hours.first_key_value().is_some_and(|(h, _)| *h < first) {
            hours.pop_first();
        }
        // Une horloge en avance ne doit pas créer d'heure future.
        let hour = (e.ts / HOUR_MS).min(now / HOUR_MS);
        if hour < first {
            return;
        }
        let b = hours.entry(hour).or_default();
        let key = if b.clients.len() >= MAX_CLIENTS && !b.clients.contains_key(&e.client) { "" } else { e.client.as_str() };
        let c = b.clients.entry(key.to_string()).or_default();
        c.total += 1;
        c.last = c.last.max(e.ts);
        match e.result.as_str() {
            "blocked" => c.blocked += 1,
            "rewritten" => c.rewritten += 1,
            _ => {}
        }
        if e.cached {
            c.cached += 1;
        } else if e.result == "allowed" {
            c.ms_sum += e.ms as u64;
            c.ms_n += 1;
        }
        bump(&mut b.domains, &e.name);
        if e.result == "blocked" {
            bump(&mut b.blocked, &e.name);
        }
    }
}

struct Mem {
    /// Entrées pas encore écrites dans la base.
    pending: Vec<LogEntry>,
    tally: Tally,
    seq: u64,
}

pub struct QLog {
    node: String,
    /// Plafond de lignes conservées par nœud, en plus de la durée de conservation.
    cap: usize,
    dir: PathBuf,
    mem: Mutex<Mem>,
    /// Toujours verrouillée avant `mem`, jamais l'inverse.
    db: Mutex<Connection>,
    /// Date avant laquelle les entrées ne sont plus acceptées (conservation ou journal vidé).
    floor: AtomicU64,
    cleared: AtomicU64,
}

const SCHEMA: &str = "
    PRAGMA auto_vacuum = INCREMENTAL;
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA secure_delete = ON;
    CREATE TABLE IF NOT EXISTS log (
        node TEXT NOT NULL, seq INTEGER NOT NULL, ts INTEGER NOT NULL, client TEXT NOT NULL, name TEXT NOT NULL,
        qtype TEXT NOT NULL, result TEXT NOT NULL, reason TEXT NOT NULL, list TEXT NOT NULL, upstream TEXT NOT NULL,
        cached INTEGER NOT NULL, ms INTEGER NOT NULL, rcode INTEGER NOT NULL, ad INTEGER NOT NULL,
        PRIMARY KEY (node, seq)
    );
    CREATE INDEX IF NOT EXISTS log_ts ON log (ts);
    CREATE INDEX IF NOT EXISTS log_client ON log (client);
    CREATE INDEX IF NOT EXISTS log_qtype ON log (qtype);
    -- dernier numéro connu par nœud : il survit à la suppression des lignes
    CREATE TABLE IF NOT EXISTS seqs (node TEXT PRIMARY KEY, last INTEGER NOT NULL);
";

const COLUMNS: &str = "node, seq, ts, client, name, qtype, result, reason, list, upstream, cached, ms, rcode, ad";

fn entry_of(r: &Row) -> rusqlite::Result<LogEntry> {
    Ok(LogEntry {
        node: r.get(0)?,
        seq: r.get::<_, i64>(1)? as u64,
        ts: r.get::<_, i64>(2)? as u64,
        client: r.get(3)?,
        name: r.get(4)?,
        qtype: r.get(5)?,
        result: r.get(6)?,
        reason: r.get(7)?,
        list: r.get(8)?,
        upstream: r.get(9)?,
        cached: r.get(10)?,
        ms: r.get(11)?,
        rcode: r.get(12)?,
        ad: r.get(13)?,
    })
}

/// Écrit des entrées dans une transaction. Retourne celles qui étaient nouvelles.
fn insert<'a>(db: &mut Connection, entries: &'a [LogEntry]) -> rusqlite::Result<Vec<&'a LogEntry>> {
    let tx = db.transaction()?;
    let mut new = Vec::new();
    {
        let mut row = tx.prepare_cached(&format!("INSERT OR IGNORE INTO log ({COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)"))?;
        let mut last = tx.prepare_cached("INSERT INTO seqs (node, last) VALUES (?1, ?2) ON CONFLICT (node) DO UPDATE SET last = max(last, excluded.last)")?;
        let mut max: HashMap<&str, u64> = HashMap::new();
        for e in entries {
            let n = row.execute(params![e.node, e.seq as i64, e.ts as i64, e.client, e.name, e.qtype, e.result, e.reason, e.list, e.upstream, e.cached, e.ms, e.rcode, e.ad])?;
            if n == 1 {
                new.push(e);
            }
            let m = max.entry(&e.node).or_default();
            *m = (*m).max(e.seq);
        }
        for (node, seq) in max {
            last.execute(params![node, seq as i64])?;
        }
    }
    tx.commit()?;
    Ok(new)
}

fn last_seqs(db: &Connection) -> rusqlite::Result<HashMap<String, u64>> {
    let mut q = db.prepare_cached("SELECT node, last FROM seqs")?;
    let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))?;
    rows.collect()
}

/// Appelle `f` sur les entrées qui vérifient `condition`, jusqu'à ce qu'elle retourne `false`.
fn scan(db: &Connection, condition: &str, args: &[&dyn rusqlite::ToSql], mut f: impl FnMut(LogEntry) -> bool) -> rusqlite::Result<()> {
    let mut q = db.prepare(&format!("SELECT {COLUMNS} FROM log WHERE {condition}"))?;
    let mut rows = q.query(args)?;
    while let Some(r) = rows.next()? {
        if !f(entry_of(r)?) {
            break;
        }
    }
    Ok(())
}

fn load_tally(db: &Connection, now: u64) -> rusqlite::Result<Tally> {
    let mut tally = Tally::default();
    let since = (first_hour(now) * HOUR_MS) as i64;
    scan(db, "ts >= ?1", &[&since], |e| {
        tally.add(&e, now);
        true
    })?;
    Ok(tally)
}

/// Reprend l'ancien journal JSON (versions 0.4 et antérieures), puis le met de côté.
fn import_legacy(db: &mut Connection, dir: &Path) {
    let old = dir.join("querylog.json");
    let Ok(data) = std::fs::read(&old) else { return };
    let imported = serde_json::from_slice::<Vec<LogEntry>>(&data).map_err(|e| e.to_string()).and_then(|list| insert(db, &list).map(|v| v.len()).map_err(|e| e.to_string()));
    match imported {
        Ok(n) => {
            tracing::info!("ancien journal importé dans la base : {n} requête(s)");
            let _ = std::fs::rename(&old, dir.join("querylog.json.bak"));
            let _ = std::fs::remove_file(dir.join("querystats.json"));
        }
        Err(e) => tracing::error!("import de l'ancien journal impossible : {e}"),
    }
}

/// Une erreur de la base est journalisée ; la lecture retourne alors un résultat vide.
fn checked<T: Default>(what: &str, r: rusqlite::Result<T>) -> T {
    r.unwrap_or_else(|e| {
        tracing::error!("journal des requêtes, {what} : {e}");
        T::default()
    })
}

#[derive(Default, Debug)]
pub struct LogFilter {
    pub search: String,
    pub status: String,
    pub node: String,
    pub client: String,
    pub qtype: String,
    pub limit: usize,
    pub before: Option<u64>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    /// Restreint aux clients (adresses ou plages) d'un client ou d'un groupe.
    pub ids: Option<ClientSet>,
}

#[derive(Serialize, Default)]
pub struct Facets {
    pub clients: Vec<String>,
    pub qtypes: Vec<String>,
}

#[derive(Serialize, Default)]
pub struct Stats {
    pub total: u64,
    pub blocked: u64,
    pub rewritten: u64,
    pub cached: u64,
    pub avg_ms: f64,
    pub hours: Vec<[u64; 2]>,
    /// Réponses venues du cache, par heure (24 valeurs, la dernière = heure en cours).
    pub hours_cached: Vec<u64>,
    /// Latence moyenne hors cache, par heure, en ms (0 s'il n'y a pas de mesure).
    pub hours_ms: Vec<f64>,
    pub top_domains: Vec<(String, u64)>,
    pub top_blocked: Vec<(String, u64)>,
    pub top_clients: Vec<(String, u64)>,
    pub per_node: HashMap<String, u64>,
}

impl QLog {
    pub fn open(dir: &Path, node: &str, cap: usize) -> anyhow::Result<Self> {
        let path = dir.join("querylog.db");
        // Le journal est un historique de navigation : lisible par le seul propriétaire.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(&path);
        }
        let mut db = Connection::open(&path)?;
        db.execute_batch(SCHEMA)?;
        import_legacy(&mut db, dir);
        let tally = load_tally(&db, now_ms())?;
        let seq = last_seqs(&db)?.get(node).copied().unwrap_or(0);
        Ok(Self {
            node: node.to_string(),
            cap,
            dir: dir.to_path_buf(),
            mem: Mutex::new(Mem { pending: Vec::new(), tally, seq }),
            db: Mutex::new(db),
            floor: AtomicU64::new(0),
            cleared: AtomicU64::new(0),
        })
    }

    pub fn append(&self, mut e: LogEntry) {
        let mut g = self.mem.lock();
        g.seq += 1;
        e.seq = g.seq;
        e.node = self.node.clone();
        e.ts = now_ms();
        g.tally.add(&e, e.ts);
        if g.pending.len() >= MAX_PENDING {
            g.pending.drain(..MAX_PENDING / 10);
        }
        g.pending.push(e);
    }

    /// Écrit les entrées en attente.
    pub fn flush(&self) {
        self.flush_into(&mut self.db.lock());
    }

    fn flush_into(&self, db: &mut Connection) {
        let batch = std::mem::take(&mut self.mem.lock().pending);
        if batch.is_empty() {
            return;
        }
        if let Err(e) = insert(db, &batch) {
            tracing::error!("écriture du journal impossible : {e}");
            let mut g = self.mem.lock();
            let newer = std::mem::replace(&mut g.pending, batch);
            g.pending.extend(newer);
        }
    }

    /// La base, à jour des dernières requêtes.
    fn reader(&self) -> parking_lot::MutexGuard<'_, Connection> {
        let mut db = self.db.lock();
        self.flush_into(&mut db);
        db
    }

    pub fn apply_remote(&self, entries: Vec<LogEntry>) {
        let floor = self.floor.load(Ordering::Relaxed);
        let (entries, old): (Vec<_>, Vec<_>) = entries.into_iter().filter(|e| e.node != self.node).partition(|e| e.ts > floor);
        let mut db = self.db.lock();
        match insert(&mut db, &entries) {
            Ok(new) => {
                let now = now_ms();
                let mut g = self.mem.lock();
                for e in new {
                    g.tally.add(e, now);
                }
            }
            Err(e) => {
                tracing::error!("écriture du journal impossible : {e}");
                return;
            }
        }
        // Les entrées trop anciennes ne sont pas gardées, mais ne doivent pas être redemandées.
        for e in &old {
            let _ = db.execute("INSERT INTO seqs (node, last) VALUES (?1, ?2) ON CONFLICT (node) DO UPDATE SET last = max(last, excluded.last)", params![e.node, e.seq as i64]);
        }
    }

    /// Applique la durée de conservation et le dernier « vider le journal ».
    pub fn maintain(&self, days: u32, cleared_before: u64) {
        let floor = now_ms().saturating_sub(days.max(1) as u64 * DAY_MS).max(cleared_before);
        self.floor.store(floor, Ordering::Relaxed);
        let cleared = cleared_before > self.cleared.swap(cleared_before, Ordering::Relaxed);
        let mut db = self.reader();
        let mut removed = checked("purge", db.execute("DELETE FROM log WHERE ts <= ?1", params![floor as i64]));
        for node in checked("purge", last_seqs(&db)).keys() {
            let over = "DELETE FROM log WHERE node = ?1 AND seq <= (SELECT seq FROM log WHERE node = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2)";
            removed += checked("plafond", db.execute(over, params![node, self.cap as i64]));
        }
        if cleared {
            // La copie de l'ancien journal contient le même historique.
            let _ = std::fs::remove_file(self.dir.join("querylog.json.bak"));
            let mut g = self.mem.lock();
            let pending = std::mem::take(&mut g.pending);
            let kept: Vec<LogEntry> = pending.into_iter().filter(|e| e.ts > floor).collect();
            let _ = checked("écriture", insert(&mut db, &kept).map(|v| v.len()));
            g.tally = checked("statistiques", load_tally(&db, now_ms()));
        }
        if removed > 0 {
            checked("compactage", db.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);"));
        }
    }

    pub fn vv(&self) -> HashMap<String, u64> {
        checked("versions", last_seqs(&self.reader()))
    }

    pub fn pull(&self, vv: &HashMap<String, u64>, limit: usize) -> Vec<LogEntry> {
        let db = self.reader();
        let mut out = Vec::new();
        for origin in checked("synchro", last_seqs(&db)).keys() {
            let from = vv.get(origin).copied().unwrap_or(0) as i64;
            let limit = limit as i64;
            let condition = "node = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3";
            checked("synchro", scan(&db, condition, &[origin, &from, &limit], |e| {
                out.push(e);
                true
            }));
        }
        out
    }

    pub fn query(&self, f: &LogFilter) -> Vec<LogEntry> {
        let search = f.search.to_lowercase();
        let client = f.client.to_lowercase();
        let limit = f.limit.clamp(1, 1000);
        let mut condition = vec!["1".to_string()];
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        let mut add = |sql: &str, value: Box<dyn rusqlite::ToSql>| {
            args.push(value);
            condition.push(format!("{sql} ?{}", args.len()));
        };
        if !f.node.is_empty() {
            add("node =", Box::new(f.node.clone()));
        }
        if let Some(b) = f.before {
            add("ts <", Box::new(b.min(i64::MAX as u64) as i64));
        }
        if let Some(t) = f.to {
            add("ts <=", Box::new(t.min(i64::MAX as u64) as i64));
        }
        if let Some(t) = f.from {
            add("ts >=", Box::new(t.min(i64::MAX as u64) as i64));
        }
        if !f.qtype.is_empty() {
            add("qtype =", Box::new(f.qtype.to_uppercase()));
        }
        if f.status == "cached" {
            condition.push("cached = 1".into());
        } else if !f.status.is_empty() && f.status != "all" {
            args.push(Box::new(f.status.clone()));
            condition.push(format!("result = ?{}", args.len()));
        }
        let condition = format!("{} ORDER BY ts DESC, seq DESC", condition.join(" AND "));
        let args: Vec<&dyn rusqlite::ToSql> = args.iter().map(|a| a.as_ref()).collect();
        let mut out = Vec::new();
        // Les adresses et la recherche de texte sont filtrées ici, ligne par ligne, jusqu'à la limite.
        checked("recherche", scan(&self.reader(), &condition, &args, |e| {
            let wanted = f.ids.as_ref().is_none_or(|m| m.contains_str(&e.client))
                && (client.is_empty() || e.client.to_lowercase().contains(&client))
                && (search.is_empty() || format!("{} {} {} {} {}", e.name, e.client, e.reason, e.list, e.upstream).to_lowercase().contains(&search));
            if wanted {
                out.push(e);
            }
            out.len() < limit
        }));
        out
    }

    /// Activité par adresse sur les dernières 24 h : (adresse, requêtes, bloquées, dernière requête).
    pub fn clients_summary(&self) -> Vec<(String, u64, u64, u64)> {
        let g = self.mem.lock();
        let first = first_hour(now_ms());
        let mut map: HashMap<String, (u64, u64, u64)> = HashMap::new();
        for hours in g.tally.per.values() {
            for (ip, c) in hours.range(first..).flat_map(|(_, b)| b.clients.iter()) {
                if ip.is_empty() {
                    continue;
                }
                let r = map.entry(ip.clone()).or_default();
                r.0 += c.total;
                r.1 += c.blocked;
                r.2 = r.2.max(c.last);
            }
        }
        map.into_iter().map(|(k, v)| (k, v.0, v.1, v.2)).collect()
    }

    pub fn facets(&self) -> Facets {
        let db = self.reader();
        let distinct = |sql: &str| -> rusqlite::Result<Vec<String>> { db.prepare(sql)?.query_map([], |r| r.get(0))?.collect() };
        Facets {
            clients: checked("filtres", distinct("SELECT DISTINCT client FROM log ORDER BY client LIMIT 500")),
            qtypes: checked("filtres", distinct("SELECT DISTINCT qtype FROM log ORDER BY qtype")),
        }
    }

    pub fn stats(&self, node_filter: &str, ids: Option<&ClientSet>) -> Stats {
        // Pour un client ou un groupe, les domaines viennent du journal (lu avant de verrouiller la mémoire).
        let mut by_client: Vec<LogEntry> = Vec::new();
        if let Some(set) = ids {
            let since = (first_hour(now_ms()) * HOUR_MS) as i64;
            checked("statistiques", scan(&self.reader(), "ts >= ?1", &[&since], |e| {
                if (node_filter.is_empty() || node_filter == e.node) && set.contains_str(&e.client) {
                    by_client.push(e);
                }
                true
            }));
        }
        let g = self.mem.lock();
        let now = now_ms();
        let first = first_hour(now);
        let mut s = Stats { hours: vec![[0, 0]; 24], hours_cached: vec![0; 24], hours_ms: vec![0.0; 24], ..Default::default() };
        let mut h_sum = [0u64; 24];
        let mut h_n = [0u64; 24];
        let mut dom: HashMap<String, u64> = HashMap::new();
        let mut blk: HashMap<String, u64> = HashMap::new();
        let mut cli: HashMap<String, u64> = HashMap::new();
        for (origin, hours) in g.tally.per.iter() {
            if !node_filter.is_empty() && node_filter != origin {
                continue;
            }
            for (hour, b) in hours.range(first..) {
                let idx = ((hour - first) as usize).min(23);
                for (ip, c) in &b.clients {
                    if ids.is_some_and(|set| !set.contains_str(ip)) {
                        continue;
                    }
                    s.total += c.total;
                    s.blocked += c.blocked;
                    s.rewritten += c.rewritten;
                    s.cached += c.cached;
                    s.hours[idx][0] += c.total;
                    s.hours[idx][1] += c.blocked;
                    s.hours_cached[idx] += c.cached;
                    h_sum[idx] += c.ms_sum;
                    h_n[idx] += c.ms_n;
                    *s.per_node.entry(origin.clone()).or_default() += c.total;
                    if !ip.is_empty() {
                        *cli.entry(ip.clone()).or_default() += c.total;
                    }
                }
                if ids.is_none() {
                    for (name, n) in &b.domains {
                        *dom.entry(name.clone()).or_default() += n;
                    }
                    for (name, n) in &b.blocked {
                        *blk.entry(name.clone()).or_default() += n;
                    }
                }
            }
        }
        for e in &by_client {
            *dom.entry(e.name.clone()).or_default() += 1;
            if e.result == "blocked" {
                *blk.entry(e.name.clone()).or_default() += 1;
            }
        }
        for i in 0..24 {
            s.hours_ms[i] = if h_n[i] > 0 { h_sum[i] as f64 / h_n[i] as f64 } else { 0.0 };
        }
        let (ms_sum, ms_n) = (h_sum.iter().sum::<u64>(), h_n.iter().sum::<u64>());
        s.avg_ms = if ms_n > 0 { ms_sum as f64 / ms_n as f64 } else { 0.0 };
        s.top_domains = top(dom);
        s.top_blocked = top(blk);
        s.top_clients = top(cli);
        s
    }

    /// Nombre d'entrées du journal conservées (tous nœuds).
    pub fn count(&self) -> usize {
        let db = self.reader();
        checked("comptage", db.query_row("SELECT count(*) FROM log", [], |r| r.get::<_, i64>(0))) as usize
    }
}

fn top(m: HashMap<String, u64>) -> Vec<(String, u64)> {
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(10);
    v
}

#[cfg(test)]
mod tally_tests {
    use super::*;

    fn entry(client: &str, name: &str, result: &str) -> LogEntry {
        LogEntry { client: client.into(), name: name.into(), qtype: "A".into(), result: result.into(), ms: 10, ..Default::default() }
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("atom-tally-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn les_statistiques_depassent_le_plafond_du_journal() {
        let path = dir("cap");
        let q = QLog::open(&path, "a", 10).unwrap();
        for _ in 0..40 {
            q.append(entry("10.0.0.1", "ok.lan", "allowed"));
        }
        for _ in 0..10 {
            q.append(entry("10.0.0.2", "pub.lan", "blocked"));
        }
        q.maintain(7, 0);
        assert_eq!(q.count(), 10);
        let s = q.stats("", None);
        assert_eq!((s.total, s.blocked, s.per_node["a"]), (50, 10, 50));
        assert_eq!(s.top_domains[0], ("ok.lan".to_string(), 40));
        assert_eq!(s.avg_ms, 10.0);
        assert_eq!(q.stats("", Some(&ClientSet::parse(&["10.0.0.2"]))).total, 10);
        assert_eq!(q.clients_summary().iter().map(|c| c.1).sum::<u64>(), 50);
    }

    #[test]
    fn le_journal_survit_au_redemarrage_et_la_numerotation_au_vidage() {
        let path = dir("restart");
        let q = QLog::open(&path, "a", 100).unwrap();
        for _ in 0..3 {
            q.append(entry("10.0.0.1", "ok.lan", "allowed"));
        }
        q.flush();
        drop(q);
        let q = QLog::open(&path, "a", 100).unwrap();
        assert_eq!((q.count(), q.stats("", None).total, q.vv()["a"]), (3, 3, 3));
        std::thread::sleep(std::time::Duration::from_millis(5));
        q.maintain(7, now_ms());
        assert_eq!((q.count(), q.stats("", None).total, q.vv()["a"]), (0, 0, 3));
        std::thread::sleep(std::time::Duration::from_millis(5));
        q.append(entry("10.0.0.1", "ok.lan", "allowed"));
        assert_eq!(q.vv()["a"], 4);
    }

    #[test]
    fn les_entrees_recues_sont_comptees_une_seule_fois() {
        let a = QLog::open(&dir("src"), "a", 100).unwrap();
        for _ in 0..5 {
            a.append(entry("10.0.0.1", "ok.lan", "allowed"));
        }
        let b = QLog::open(&dir("dst"), "b", 100).unwrap();
        let batch = a.pull(&HashMap::new(), 100);
        b.apply_remote(batch.clone());
        b.apply_remote(batch);
        assert_eq!(b.stats("", None).total, 5);
        assert_eq!(b.stats("a", None).total, 5);
        assert_eq!(b.vv()["a"], 5);
    }

    #[test]
    fn la_recherche_filtre_par_texte_statut_et_client() {
        let q = QLog::open(&dir("query"), "a", 100).unwrap();
        q.append(entry("10.0.0.1", "ok.lan", "allowed"));
        q.append(entry("10.0.0.2", "pub.lan", "blocked"));
        let find = |f: LogFilter| q.query(&LogFilter { limit: 10, ..f }).into_iter().map(|e| e.name).collect::<Vec<_>>();
        assert_eq!(find(LogFilter { search: "PUB".into(), ..Default::default() }), ["pub.lan"]);
        assert_eq!(find(LogFilter { status: "allowed".into(), ..Default::default() }), ["ok.lan"]);
        assert_eq!(find(LogFilter { client: "0.2".into(), qtype: "a".into(), ..Default::default() }), ["pub.lan"]);
        assert_eq!(q.facets().clients.len(), 2);
    }

    #[test]
    fn l_ancien_journal_json_est_importe() {
        let path = dir("legacy");
        let mut old = entry("10.0.0.1", "ancien.lan", "allowed");
        (old.node, old.seq, old.ts) = ("a".into(), 7, now_ms());
        std::fs::write(path.join("querylog.json"), serde_json::to_vec(&vec![old]).unwrap()).unwrap();
        let q = QLog::open(&path, "a", 100).unwrap();
        assert_eq!((q.count(), q.vv()["a"]), (1, 7));
        assert!(!path.join("querylog.json").exists() && path.join("querylog.json.bak").exists());
    }
}
