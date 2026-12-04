use std::fs::{self, DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct BackupConfig {
    pub level: u8,
    pub cache_kb: i64,
    pub threads: u8,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            level: 3,
            cache_kb: 32_768,
            threads: 1,
        }
    }
}

pub fn paths_refer_to_same_file(src: &Path, dest: &Path) -> bool {
    let Ok(src_canon) = fs::canonicalize(src) else {
        return false;
    };
    let dest_resolved = resolve_dest_path(dest);
    let Some(dest_canon) = dest_resolved else {
        return false;
    };
    if src_canon == dest_canon {
        return true;
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        if append_suffix(&src_canon, suffix) == dest_canon {
            return true;
        }
    }
    false
}

fn resolve_dest_path(dest: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(dest) {
        return Some(canon);
    }
    let parent = dest.parent()?;
    let fname = dest.file_name()?;
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    fs::canonicalize(parent_dir).ok().map(|p| p.join(fname))
}

pub fn run_sqlite_backup(src: &Path, dest: &Path, cfg: &BackupConfig) -> i32 {
    if !src.exists() {
        eprintln!(
            "agent-hook sqlite-backup: source DB not found: {}",
            src.display()
        );
        return 1;
    }

    if paths_refer_to_same_file(src, dest) {
        eprintln!(
            "agent-hook sqlite-backup: destination '{}' resolves to source database '{}'; refusing to overwrite live DB",
            dest.display(),
            src.display()
        );
        return 2;
    }

    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!("agent-hook sqlite-backup: failed to create dest dir: {e}");
        return 1;
    }

    let t0 = Instant::now();
    let src_meta = fs::metadata(src).ok();
    let src_bytes = src_meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let src_mode = src_meta.as_ref().map(|m| m.mode() & 0o666).unwrap_or(0o600);
    let existing_dest_mode = fs::metadata(dest).ok().map(|m| m.mode() & 0o666);
    let final_mode = existing_dest_mode
        .map(|existing| src_mode & existing)
        .unwrap_or(src_mode);

    if let Ok(out) = Command::new("sqlite3")
        .arg(src)
        .arg("PRAGMA journal_mode;")
        .output()
        && out.status.success()
    {
        let mode = String::from_utf8_lossy(&out.stdout)
            .trim()
            .to_ascii_lowercase();
        if mode != "wal" {
            eprintln!(
                "agent-hook sqlite-backup: warning: {} journal_mode is '{}' (not 'wal'); writers may block during VACUUM INTO",
                src.display(),
                mode
            );
        }
    }

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dest_parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staging_dir = dest_parent.join(format!(".agent-hook-backup-{pid}-{nanos}"));
    if let Err(e) = DirBuilder::new().mode(0o700).create(&staging_dir) {
        eprintln!("agent-hook sqlite-backup: failed to create private staging dir: {e}");
        return 1;
    }
    let umask_mode = 0o666 & !read_process_umask();
    let final_mode = final_mode & umask_mode;
    let tmp_db = staging_dir.join("compact.db");
    let tmp_zst = staging_dir.join("compact.db.zst");

    let escaped_tmp = tmp_db.to_string_lossy().replace('\'', "''");
    let sql = format!(
        "PRAGMA busy_timeout=5000; PRAGMA cache_size=-{}; VACUUM INTO '{}';",
        cfg.cache_kb.max(1024),
        escaped_tmp
    );

    let vac = Command::new("sqlite3").arg(src).arg(&sql).output();
    match vac {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let _ = fs::remove_dir_all(&staging_dir);
            eprintln!(
                "agent-hook sqlite-backup: VACUUM INTO failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return 1;
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_dir);
            eprintln!("agent-hook sqlite-backup: failed to invoke sqlite3: {e}");
            return 127;
        }
    }

    let _ = fs::set_permissions(&tmp_db, Permissions::from_mode(0o600));
    let compacted_bytes = fs::metadata(&tmp_db).map(|m| m.len()).unwrap_or(0);

    let zstd = Command::new("zstd")
        .arg("-q")
        .arg("-f")
        .arg(format!("-{}", cfg.level.clamp(1, 19)))
        .arg(format!("-T{}", cfg.threads.max(1)))
        .arg(&tmp_db)
        .arg("-o")
        .arg(&tmp_zst)
        .output();

    let _ = fs::remove_file(&tmp_db);

    match zstd {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let _ = fs::remove_dir_all(&staging_dir);
            eprintln!(
                "agent-hook sqlite-backup: zstd failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return 1;
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_dir);
            eprintln!("agent-hook sqlite-backup: failed to invoke zstd: {e}");
            return 127;
        }
    }

    if let Err(e) = fs::set_permissions(&tmp_zst, Permissions::from_mode(final_mode)) {
        let _ = fs::remove_dir_all(&staging_dir);
        eprintln!("agent-hook sqlite-backup: failed to set archive permissions: {e}");
        return 1;
    }

    if let Err(e) = fs::rename(&tmp_zst, dest) {
        let _ = fs::remove_dir_all(&staging_dir);
        eprintln!("agent-hook sqlite-backup: atomic rename failed: {e}");
        return 1;
    }
    let _ = fs::remove_dir_all(&staging_dir);

    let final_bytes = fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let pct = if src_bytes > 0 {
        (final_bytes as f64 / src_bytes as f64) * 100.0
    } else {
        0.0
    };
    println!(
        "sqlite-backup ok: {} -> {} ({:.2} MB -> {:.2} MB compacted -> {:.2} MB zst, {:.1}%, {:.1} ms)",
        src.display(),
        dest.display(),
        src_bytes as f64 / 1_048_576.0,
        compacted_bytes as f64 / 1_048_576.0,
        final_bytes as f64 / 1_048_576.0,
        pct,
        elapsed_ms
    );
    0
}

fn read_process_umask() -> u32 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Umask:")
                && let Ok(val) = u32::from_str_radix(rest.trim(), 8)
            {
                return val & 0o777;
            }
        }
    }
    0o077
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_destination_matching_source_db() {
        let dir = std::env::temp_dir().join(format!("agent-hook-sqlbak-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("live.db");
        fs::write(&db, b"dummy").unwrap();

        assert!(paths_refer_to_same_file(&db, &db));
        assert!(paths_refer_to_same_file(&db, &dir.join("live.db-wal")));
        assert!(paths_refer_to_same_file(&db, &dir.join("live.db-shm")));
        assert_eq!(run_sqlite_backup(&db, &db, &BackupConfig::default()), 2);
        assert_eq!(fs::read(&db).unwrap(), b"dummy");
        let _ = fs::remove_dir_all(&dir);
    }
}
