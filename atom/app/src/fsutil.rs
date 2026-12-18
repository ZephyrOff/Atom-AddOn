//! Écritures de fichiers sûres : fichier temporaire, synchronisation sur disque puis renommage,
//! droits réservés au propriétaire, et erreurs signalées au lieu d'être ignorées.

use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Fichiers dont la dernière écriture a échoué, avec la raison (affiché dans la page Santé).
static ERRORS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

pub fn errors() -> Vec<(String, String)> {
    ERRORS.lock().iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn backup_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".bak");
    s.into()
}

fn atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let tmp = PathBuf::from(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = options.open(&tmp).and_then(|mut f| {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Remplace le contenu de `path` sans jamais le laisser à moitié écrit.
pub fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let result = atomic(path, data);
    let file = path.display().to_string();
    match &result {
        Ok(()) => {
            ERRORS.lock().remove(&file);
        }
        Err(e) => {
            tracing::error!("écriture de {file} impossible : {e}");
            ERRORS.lock().insert(file, e.to_string());
        }
    }
    result
}

/// Comme `write`, en conservant la version précédente dans `<fichier>.bak`.
pub fn write_keep(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Ok(old) = std::fs::read(path) {
        if old != data && serde_json::from_slice::<serde_json::Value>(&old).is_ok() {
            write(&backup_path(path), &old)?;
        }
    }
    write(path, data)
}

/// Lit un fichier JSON ; s'il est abîmé, reprend la version précédente. `None` s'il n'existe pas.
pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> anyhow::Result<Option<T>> {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("lecture de {} impossible : {e}", path.display())),
    };
    match serde_json::from_slice(&data) {
        Ok(v) => Ok(Some(v)),
        Err(e) => {
            let previous = std::fs::read(backup_path(path)).ok().and_then(|d| serde_json::from_slice(&d).ok());
            match previous {
                Some(v) => {
                    tracing::error!("{} est illisible ({e}) : reprise de la version précédente", path.display());
                    Ok(Some(v))
                }
                None => Err(anyhow::anyhow!("{} est illisible : {e}", path.display())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_fichier_abime_est_repris_de_la_version_precedente() {
        let d = std::env::temp_dir().join(format!("atom-fsutil-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("node.json");
        write_keep(&p, b"[1]").unwrap();
        write_keep(&p, b"[2]").unwrap();
        assert_eq!(read_json::<Vec<u8>>(&p).unwrap(), Some(vec![2]));
        std::fs::write(&p, b"[2").unwrap();
        assert_eq!(read_json::<Vec<u8>>(&p).unwrap(), Some(vec![1]));
        assert_eq!(read_json::<Vec<u8>>(&d.join("absent")).unwrap(), None);
    }
}
