use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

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

    let mut hydrated = Vec::new();
    let t_total = Instant::now();

    for name in &cfg.dirs {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            continue;
        }
        let from = src_canon.join(name);
        let to = dest_canon.join(name);
        if !from.exists() || to.exists() {
            continue;
        }

        let t0 = Instant::now();
        let out = Command::new("cp")
            .args([reflink_arg, "-a", "--"])
            .arg(&from)
            .arg(&to)
            .output();

        match out {
            Ok(o) if o.status.success() => {
                hydrated.push(format!(
                    "{name} ({:.1}ms)",
                    t0.elapsed().as_secs_f64() * 1000.0
                ));
            }
            Ok(o) => {
                let _ = fs::remove_dir_all(&to);
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if !cfg.allow_copy {
                    eprintln!(
                        "agent-hook hydrate: skipped '{name}' (CoW reflink unsupported on this filesystem; pass --allow-copy to fall back to regular copy): {err}"
                    );
                    return 0;
                }
                eprintln!("agent-hook hydrate: failed copying '{name}': {err}");
                return 1;
            }
            Err(e) => {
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
    main_dot_git.parent().map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_main_worktree_from_git_pointer_file() {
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
        let _ = fs::remove_dir_all(&base);
    }
}
