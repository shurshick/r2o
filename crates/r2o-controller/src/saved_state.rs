use super::CatalogLock;
use r2o_controller::catalog::Catalog;
use r2o_controller::discovery::outcomes::Persistence;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn sidecar(catalog: &Path, suffix: &str) -> io::Result<PathBuf> {
    let mut name = catalog
        .file_name()
        .ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "в пути каталога отсутствует имя файла",
            )
        })?
        .to_os_string();
    name.push(suffix);
    Ok(catalog.with_file_name(name))
}

pub(super) fn lock_for_service(catalog: &Path) -> Result<CatalogLock, Box<dyn Error>> {
    let lock = sidecar(catalog, ".serve.lock")?;
    let pending = sidecar(catalog, ".clear-pending")?;
    loop {
        let serving = CatalogLock::acquire_file(&lock, libc::LOCK_SH)?;
        if !regular_file_exists(&pending)? {
            return Ok(serving);
        }
        // Оба семейства могут запускаться одновременно. Освобождаем общую
        // блокировку перед ожиданием исключительной.
        drop(serving);
        let _clearing = match CatalogLock::acquire_file(&lock, libc::LOCK_EX | libc::LOCK_NB) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                std::thread::yield_now();
                continue;
            }
            result => result?,
        };
        if regular_file_exists(&pending)? {
            finish_clear(catalog, &pending)?;
        }
    }
}

pub(super) fn prune_excluded(catalog: &Path) -> Result<(), Box<dyn Error>> {
    let _serving = CatalogLock::acquire_file(
        &sidecar(catalog, ".serve.lock")?,
        libc::LOCK_EX | libc::LOCK_NB,
    )?;
    let _writer = CatalogLock::acquire(catalog)?;
    if regular_file_exists(catalog)? {
        let mut current = Catalog::load(catalog)?;
        if super::prune_excluded(&mut current)? != 0 {
            let now = super::r2o_wall_now_unix().unwrap_or(1);
            current.save_atomic(catalog, now)?;
            super::r2o_write_http_plans(catalog, &current, now);
        }
    }
    Ok(())
}

pub(super) fn clear(catalog: &Path) -> Result<(), Box<dyn Error>> {
    let lock = sidecar(catalog, ".serve.lock")?;
    let _clearing = match CatalogLock::acquire_file(&lock, libc::LOCK_EX | libc::LOCK_NB) {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {
            return Err("перед очисткой дождитесь остановки контроллеров Discovery".into());
        }
        result => result?,
    };
    finish_clear(catalog, &sidecar(catalog, ".clear-pending")?)?;
    println!("подобранные данные очищены: {}", catalog.display());
    Ok(())
}

fn finish_clear(catalog: &Path, pending: &Path) -> Result<(), Box<dyn Error>> {
    let _writer = CatalogLock::acquire(catalog)?;
    regular_file_exists(catalog)?;
    let state = catalog
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = File::open(state)?;
    if !regular_file_exists(pending)? {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(pending)?
            .sync_all()?;
    }
    // После сбоя запуск повторяет очистку до загрузки любого снимка.
    dir.sync_all()?;

    for family in [None, Some(false), Some(true)] {
        remove_file(&Persistence::snapshot_path(catalog, family))?;
    }
    for name in [
        "https-cache.json",
        "https-cache.txt",
        "http-plans.txt",
        "live.json",
    ] {
        remove_file(&state.join(name))?;
    }
    let measurements = state.join("measurements");
    match fs::symlink_metadata(&measurements) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(&measurements)?,
        Ok(_) => remove_file(&measurements)?,
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    clear_report(&state.join("diagnostics"))?;
    Catalog::default().save_atomic(
        catalog,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64,
    )?;
    fs::remove_file(pending)?;
    dir.sync_all()?;
    Ok(())
}

fn clear_report(path: &Path) -> io::Result<()> {
    let dir = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(dir) => dir,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    // Панель использует ту же блокировку при изменении настроек диагностики.
    dir.lock()?;
    for name in ["report.json", "report.new"] {
        remove_file(&path.join(name))?;
    }
    dir.sync_all()
}

fn regular_file_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("ожидался обычный файл: {}", path.display()),
        )),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

fn remove_file(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("не удалось удалить {}: {error}", path.display()),
        )),
        Ok(()) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r2o_controller::catalog::{Binding, BoxRecord};
    use r2o_controller::discovery::outcomes::{
        Completion, Evidence, Observation, Outcomes, ProbeScope, ResultKind,
    };
    use std::sync::{Barrier, Mutex};
    use std::time::{Duration, Instant};

    #[test]
    fn clear_waits_for_both_families_and_preserves_settings_after_restart() {
        let state = std::env::temp_dir().join(format!("r2o-clear-saved-{}", std::process::id()));
        let catalog = state.join("catalog.json");
        fs::create_dir_all(&state).unwrap();
        Catalog {
            boxes: vec![BoxRecord {
                id: "measured".into(),
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "measured.example".into(),
                    plan_id: "p".into(),
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        }
        .save_atomic(&catalog, 100)
        .unwrap();
        for family in [None, Some(false), Some(true)] {
            let now = Instant::now();
            let (mut persistence, _) = Persistence::load(&catalog, family, now);
            let mut outcomes = Outcomes::default();
            Completion::new(Observation {
                scope: Some(ProbeScope {
                    path: [1; 16],
                    port: 443,
                    family: if family == Some(true) { 6 } else { 4 },
                    shape: 1,
                    profile: 1,
                }),
                plan: 1,
                program: 2,
                target: 3,
                evidence: Evidence::new(ResultKind::Application, true, true),
                probes: 1,
                elapsed: Duration::from_millis(10),
            })
            .with_recipe(Some(
                serde_json::from_str(r#"{"pace":1,"offset":0,"anchor":"middle","order":"mixed"}"#)
                    .unwrap(),
            ))
            .commit(&mut outcomes, 100);
            persistence
                .save(&Mutex::new(outcomes), now, 101, true)
                .unwrap();
            let (_, restored) = Persistence::load(&catalog, family, now);
            assert!(restored.has_recipes());
        }
        let diagnostics = state.join("diagnostics");
        fs::create_dir_all(&diagnostics).unwrap();
        fs::write(diagnostics.join("enabled"), b"").unwrap();
        fs::write(diagnostics.join("paused"), b"").unwrap();
        fs::write(diagnostics.join("report.json"), b"saved statistics").unwrap();
        fs::write(state.join("user.conf"), b"settings").unwrap();

        let ipv4 = lock_for_service(&catalog).unwrap();
        let ipv6 = lock_for_service(&catalog).unwrap();
        assert!(
            clear(&catalog)
                .unwrap_err()
                .to_string()
                .contains("остановки")
        );
        drop(ipv4);
        assert!(clear(&catalog).is_err());
        assert_eq!(Catalog::load(&catalog).unwrap().boxes.len(), 1);
        drop(ipv6);
        clear(&catalog).unwrap();
        let service = lock_for_service(&catalog).unwrap();
        assert!(Catalog::load(&catalog).unwrap().boxes.is_empty());
        for family in [None, Some(false), Some(true)] {
            let (_, restored) = Persistence::load(&catalog, family, Instant::now());
            assert_eq!(restored.diagnostics().records, 0);
            assert_eq!(restored.diagnostics().recipe.lookups, 0);
            assert!(!restored.has_recipes());
        }
        assert!(!diagnostics.join("report.json").exists());
        assert!(diagnostics.join("enabled").is_file());
        assert!(diagnostics.join("paused").is_file());
        assert_eq!(fs::read(state.join("user.conf")).unwrap(), b"settings");
        drop(service);
        fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn concurrent_start_finishes_incomplete_clear_before_loading() {
        let state = std::env::temp_dir().join(format!("r2o-clear-recovery-{}", std::process::id()));
        let catalog = state.join("catalog.json");
        let blocked = state.join("live.json");
        fs::create_dir_all(&blocked).unwrap();
        Catalog {
            boxes: vec![BoxRecord {
                id: "old".into(),
                bindings: vec![Binding {
                    kind: "name".into(),
                    target: "old.example".into(),
                    plan_id: "p".into(),
                    transport: 6,
                    family: 4,
                    shape: 1,
                    ..Binding::default()
                }],
                ..BoxRecord::default()
            }],
            ..Catalog::default()
        }
        .save_atomic(&catalog, 100)
        .unwrap();
        assert!(clear(&catalog).is_err());
        let pending = sidecar(&catalog, ".clear-pending").unwrap();
        assert!(pending.is_file());
        assert_eq!(Catalog::load(&catalog).unwrap().boxes.len(), 1);
        fs::remove_dir(&blocked).unwrap();
        fs::write(state.join("http-plans.txt"), b"old plans").unwrap();
        let ready = Barrier::new(2);
        std::thread::scope(|threads| {
            for _ in 0..2 {
                threads.spawn(|| {
                    let _serving = lock_for_service(&catalog).unwrap();
                    assert!(Catalog::load(&catalog).unwrap().boxes.is_empty());
                    assert!(!state.join("http-plans.txt").exists());
                    ready.wait();
                });
            }
        });
        assert!(!pending.exists());
        clear(&catalog).unwrap();
        fs::remove_dir_all(state).unwrap();
    }
}
