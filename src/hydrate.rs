use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_DIRS: &[&str] = &["node_modules", "target", ".venv", ".next", ".turbo"];

#[derive(Debug, Clone)]
pub struct HydrateConfig {
    pub allow_copy: bool,
    pub dirs: Vec<String>,
}

impl Default for HydrateConfig {
    fn default() -> Self {
        Self {
            allow_copy: false,
            dirs: DEFAULT_DIRS.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

pub fn run_hydrate(src: Option<&Path>, dest: Option<&Path>, cfg: &HydrateConfig) -> i32 {
    let dest_dir = dest
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let src_dir = match src {
        Some(p) => p.to_path_buf(),
        None => match infer_main_worktree(&dest_dir) {
            Some(main) => main,
            None => {
                eprintln!(
                    "agent-hook hydrate: could not infer main worktree from {}; pass <src-repo> explicitly",
                    dest_dir.display()
                );
                return 2;
            }
        },
    };

    let Ok(src_canon) = fs::canonicalize(&src_dir) else {
        eprintln!(
            "agent-hook hydrate: source directory not found: {}",
            src_dir.display()
        );
        return 1;
    };
    let Ok(dest_canon) = fs::canonicalize(&dest_dir) else {
        eprintln!(
            "agent-hook hydrate: destination directory not found: {}",
            dest_dir.display()
        );
        return 1;
    };
    if src_canon == dest_canon {
        eprintln!("agent-hook hydrate: source and destination are the same directory");
        return 0;
    }

    let reflink_arg = if cfg.allow_copy {
        "--reflink=auto"
    } else {
        "--reflink=always"
    };

    let pid = std::process::id();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hydrated = Vec::new();
    let t_total = Instant::now();

    for name in &cfg.dirs {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            continue;
        }
        let from = src_canon.join(name);
        let to = dest_canon.join(name);
        if fs::symlink_metadata(&from).is_err() || fs::symlink_metadata(&to).is_ok() {
            continue;
        }

        let staging = dest_canon.join(format!(".agent-hook-hydrate.{pid}.{nonce}.{name}.tmp"));
        if fs::symlink_metadata(&staging).is_ok() {
            continue;
        }

        let t0 = Instant::now();
        let out = Command::new("cp")
            .args([reflink_arg, "-a", "--"])
            .arg(&from)
            .arg(&staging)
            .output();

        match out {
            Ok(o) if o.status.success() => match publish_noreplace(&staging, &to) {
                Ok(true) => {
                    hydrated.push(format!(
                        "{name} ({:.1}ms)",
                        t0.elapsed().as_secs_f64() * 1000.0
                    ));
                }
                Ok(false) => {
                    remove_path_any(&staging);
                }
                Err(e) => {
                    remove_path_any(&staging);
                    eprintln!("agent-hook hydrate: failed publishing '{name}': {e}");
                    return 1;
                }
            },
            Ok(o) => {
                remove_path_any(&staging);
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if !cfg.allow_copy && is_reflink_unsupported_error(&err) {
                    eprintln!(
                        "agent-hook hydrate: skipped '{name}' (CoW reflink unsupported on this filesystem; pass --allow-copy to fall back to regular copy): {err}"
                    );
                    return 0;
                }
                eprintln!("agent-hook hydrate: failed copying '{name}': {err}");
                return 1;
            }
            Err(e) => {
                remove_path_any(&staging);
                eprintln!("agent-hook hydrate: failed to run cp: {e}");
                return 127;
            }
        }
    }

    if hydrated.is_empty() {
        println!(
            "hydrate: nothing to hydrate from {} -> {}",
            src_canon.display(),
            dest_canon.display()
        );
    } else {
        println!(
            "hydrate ok ({:.1}ms total): {} [{} -> {}]",
            t_total.elapsed().as_secs_f64() * 1000.0,
            hydrated.join(", "),
            src_canon.display(),
            dest_canon.display()
        );
    }
    0
}

/// Atomically rename `src` to `dst` using Linux `renameat2(..., RENAME_NOREPLACE)`.
/// Returns `Ok(true)` if published, `Ok(false)` if `dst` already existed (including an empty dir or dangling symlink).
fn publish_noreplace(src: &Path, dst: &Path) -> Result<bool, std::io::Error> {
    let c_src = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in src path"))?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in dst path"))?;

    const RENAME_NOREPLACE: libc::c_uint = 1;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_src.as_ptr(),
            libc::AT_FDCWD,
            c_dst.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EEXIST) {
        return Ok(false);
    }
    Err(err)
}

fn remove_path_any(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_dir() {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn is_reflink_unsupported_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("operation not supported")
        || lower.contains("not supported")
        || lower.contains("invalid cross-device link")
        || lower.contains("function not implemented")
}

pub fn infer_main_worktree(worktree_dir: &Path) -> Option<PathBuf> {
    let dot_git = worktree_dir.join(".git");
    if !dot_git.is_file() {
        return None;
    }
    let content = fs::read_to_string(&dot_git).ok()?;
    let rel = content.trim().strip_prefix("gitdir:")?.trim();
    let gitdir = if Path::new(rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        worktree_dir.join(rel)
    };
    let parent = gitdir.parent()?;
    if parent.file_name().and_then(|s| s.to_str()) != Some("worktrees") {
        return None;
    }
    let main_dot_git = parent.parent()?;
    if main_dot_git.file_name().and_then(|s| s.to_str()) != Some(".git") {
        return None;
    }
    main_dot_git.parent().map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_main_worktree_and_rejects_bare_repo() {
        let base =
            std::env::temp_dir().join(format!("agent-hook-hydrate-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let main_repo = base.join("repo");
        let wt = base.join("wt-feat");
        fs::create_dir_all(main_repo.join(".git/worktrees/wt-feat")).unwrap();
        fs::create_dir_all(&wt).unwrap();
        fs::write(
            wt.join(".git"),
            format!(
                "gitdir: {}\n",
                main_repo.join(".git/worktrees/wt-feat").display()
            ),
        )
        .unwrap();
        assert_eq!(infer_main_worktree(&wt), Some(main_repo));

        let bare_repo = base.join("repo.git");
        let bare_wt = base.join("wt-bare");
        fs::create_dir_all(bare_repo.join("worktrees/wt-bare")).unwrap();
        fs::create_dir_all(&bare_wt).unwrap();
        fs::write(
            bare_wt.join(".git"),
            format!(
                "gitdir: {}\n",
                bare_repo.join("worktrees/wt-bare").display()
            ),
        )
        .unwrap();
        assert_eq!(infer_main_worktree(&bare_wt), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn distinguishes_reflink_unsupported_from_disk_errors() {
        assert!(is_reflink_unsupported_error(
            "cp: failed to clone '/tmp/x' from '/tmp/y': Operation not supported"
        ));
        assert!(is_reflink_unsupported_error(
            "cp: failed to clone '/tmp/x': Invalid cross-device link"
        ));
        assert!(!is_reflink_unsupported_error(
            "cp: failed to clone '/tmp/x' from '/tmp/y': No space left on device"
        ));
        assert!(!is_reflink_unsupported_error(
            "cp: failed to clone '/tmp/x' from '/tmp/y': Input/output error"
        ));
    }

    #[test]
    fn publish_noreplace_never_overwrites_existing_empty_dir() {
        let base = std::env::temp_dir().join(format!("agent-hook-norep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let staging = base.join("staging");
        let existing = base.join("existing");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&existing).unwrap();
        assert!(!publish_noreplace(&staging, &existing).unwrap());
        assert!(staging.exists());
        assert!(existing.exists());
        let _ = fs::remove_dir_all(&base);
    }
}
