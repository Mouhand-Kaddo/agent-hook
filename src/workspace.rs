use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn abbreviate_oid(head_ref: &str, max_len: usize) -> Option<&str> {
    let trimmed = head_ref.trim();
    if trimmed.len() < 7 || trimmed.len() > 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(&trimmed[..trimmed.len().min(max_len)])
}

pub(crate) fn inspect_git_fast(start: &Path) -> (PathBuf, String, u64) {
    let mut dir = start.to_path_buf();
    loop {
        let dot_git = dir.join(".git");
        if dot_git.exists() {
            let git_dir = resolve_git_dir(&dot_git).unwrap_or(dot_git);
            let head = fs::read_to_string(git_dir.join("HEAD"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let index_mtime = fs::metadata(git_dir.join("index"))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            return (dir, head, index_mtime);
        }
        if !dir.pop() {
            return (start.to_path_buf(), "none".into(), 0);
        }
    }
}

fn resolve_git_dir(dot_git: &Path) -> Option<PathBuf> {
    if dot_git.is_dir() {
        return Some(dot_git.to_path_buf());
    }
    let content = fs::read_to_string(dot_git).ok()?;
    let rel = content.trim().strip_prefix("gitdir:")?.trim();
    let p = PathBuf::from(rel);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(dot_git.parent()?.join(p))
    }
}

pub fn ensure_private_dir(dir: &Path) -> bool {
    if fs::symlink_metadata(dir).is_err()
        && let Err(e) = DirBuilder::new().recursive(true).mode(0o700).create(dir)
        && e.kind() != std::io::ErrorKind::AlreadyExists
    {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    let euid = unsafe { libc::geteuid() };
    !meta.file_type().is_symlink()
        && meta.is_dir()
        && meta.uid() == euid
        && (meta.mode() & 0o022) == 0
}

pub fn is_private_owned_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    let euid = unsafe { libc::geteuid() };
    !meta.file_type().is_symlink()
        && meta.file_type().is_file()
        && meta.uid() == euid
        && (meta.mode() & 0o022) == 0
}

pub fn write_private_file_atomic(dir: &Path, target: &Path, content: &[u8]) -> bool {
    if !ensure_private_dir(dir) {
        return false;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".tmp-{}-{seq}-{nanos}", std::process::id()));
    let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
    else {
        return false;
    };
    let ok = f.write_all(content).is_ok()
        && f.set_permissions(Permissions::from_mode(0o600)).is_ok()
        && fs::rename(&tmp, target).is_ok();
    if !ok {
        let _ = fs::remove_file(&tmp);
    }
    ok
}

pub fn append_private_file(path: &Path, lines: &[&str]) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if !parent.as_os_str().is_empty() && !ensure_private_dir(parent) {
        return false;
    }
    let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    let euid = unsafe { libc::geteuid() };
    if !meta.file_type().is_file() || meta.uid() != euid || (meta.mode() & 0o022) != 0 {
        return false;
    }
    let _ = f.set_permissions(Permissions::from_mode(0o600));
    let mut buf = String::new();
    for line in lines {
        buf.push_str(line);
        buf.push('\n');
    }
    let locked = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0;
    let res = f.write_all(buf.as_bytes()).is_ok();
    if locked {
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
    }
    res
}

pub fn default_cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("agent-hook");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".cache").join("agent-hook");
    }
    let uid = unsafe { libc::geteuid() };
    std::env::temp_dir().join(format!("agent-hook-cache-{uid}"))
}
