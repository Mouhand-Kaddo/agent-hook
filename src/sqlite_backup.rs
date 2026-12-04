use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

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
            cache_kb: 32_768, // 32 MiB SQLite page cache cap
            threads: 1,       // 1 thread keeps zstd memory bounded
        }
    }
}

pub fn run_sqlite_backup(src: &Path, dest: &Path, cfg: &BackupConfig) -> i32 {
    if !src.exists() {
        eprintln!("agent-hook sqlite-backup: source DB not found: {}", src.display());
        return 1;
    }

    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!("agent-hook sqlite-backup: failed to create dest dir: {e}");
        return 1;
    }

    let t0 = Instant::now();
    let src_bytes = fs::metadata(src).map(|m| m.len()).unwrap_or(0);

    // Warn if source DB is not in WAL mode (rollback journal mode blocks writers during VACUUM INTO)
    if let Ok(out) = Command::new("sqlite3")
        .arg(src)
        .arg("PRAGMA journal_mode;")
        .output()
        && out.status.success()
    {
        let mode = String::from_utf8_lossy(&out.stdout).trim().to_ascii_lowercase();
        if mode != "wal" {
            eprintln!(
                "agent-hook sqlite-backup: warning: {} journal_mode is '{}' (not 'wal'); writers may block during VACUUM INTO",
                src.display(),
                mode
            );
        }
    }

    let pid = std::process::id();
    let tmp_db = dest.with_extension(format!("{pid}.tmp.db"));
    let tmp_zst = dest.with_extension(format!("{pid}.tmp.zst"));
    let _ = fs::remove_file(&tmp_db);
    let _ = fs::remove_file(&tmp_zst);

    let escaped_tmp = tmp_db.to_string_lossy().replace('\'', "''");
    // Negative cache_size sets kibibytes in SQLite
    let sql = format!(
        "PRAGMA busy_timeout=5000; PRAGMA cache_size=-{}; VACUUM INTO '{}';",
        cfg.cache_kb.max(1024),
        escaped_tmp
    );

    let vac = Command::new("sqlite3").arg(src).arg(&sql).output();
    match vac {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let _ = fs::remove_file(&tmp_db);
            eprintln!(
                "agent-hook sqlite-backup: VACUUM INTO failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return 1;
        }
        Err(e) => {
            eprintln!("agent-hook sqlite-backup: failed to invoke sqlite3: {e}");
            return 127;
        }
    }

    let compacted_bytes = fs::metadata(&tmp_db).map(|m| m.len()).unwrap_or(0);

    // Compress with zstd under bounded thread/level settings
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
            let _ = fs::remove_file(&tmp_zst);
            eprintln!(
                "agent-hook sqlite-backup: zstd failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return 1;
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_zst);
            eprintln!("agent-hook sqlite-backup: failed to invoke zstd: {e}");
            return 127;
        }
    }

    if let Err(e) = fs::rename(&tmp_zst, dest) {
        let _ = fs::remove_file(&tmp_zst);
        eprintln!("agent-hook sqlite-backup: atomic rename failed: {e}");
        return 1;
    }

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
