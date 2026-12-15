use super::Changes;
use crate::shell::fnv1a_update;
use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) struct Check {
    pub name: &'static str,
    pub(super) bin: Option<PathBuf>,
    args: Vec<&'static str>,
    files: Vec<String>,
}

impl Check {
    fn new(root: &Path, name: &'static str, args: &[&'static str], files: &[String]) -> Self {
        let exe = name.split_whitespace().next().unwrap();
        Self {
            name,
            bin: resolve_bin(root, exe, !matches!(exe, "go" | "gofmt" | "rustfmt")),
            args: args.to_vec(),
            files: files.to_vec(),
        }
    }

    pub fn run(&self, root: &Path, fix: bool) -> Result<(), String> {
        let bin = self
            .bin
            .as_ref()
            .ok_or_else(|| format!("{} unavailable", self.name))?;
        if self.name == "rustfmt" {
            let errors = self
                .files
                .iter()
                .filter_map(|path| format_rust_file(bin, root, path, fix).err())
                .collect::<Vec<_>>();
            return if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("\n"))
            };
        }
        let out = Command::new(bin)
            .args(&self.args)
            .args(&self.files)
            .current_dir(root)
            .output()
            .map_err(|e| format!("{}: {e}", self.name))?;
        let output = combined_output(&out);
        if !out.status.success() {
            return Err(if output.is_empty() {
                format!("{} failed ({})", self.name, out.status)
            } else {
                output
            });
        }
        if self.name == "gofmt" && !fix && !output.is_empty() {
            return Err(format!("Needs formatting:\n{output}"));
        }
        Ok(())
    }
}

pub(super) enum Language {
    Python,
    JavaScript,
    Go,
    Rust,
}

pub(super) fn language(path: &str) -> Option<Language> {
    match Path::new(path).extension()?.to_str()? {
        "py" | "pyi" => Some(Language::Python),
        "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" => Some(Language::JavaScript),
        "go" => Some(Language::Go),
        "rs" => Some(Language::Rust),
        _ => None,
    }
}

pub(super) fn plan(root: &Path, files: &[String], fix: bool) -> Vec<Check> {
    let (mut py, mut js, mut go, mut rs) = (vec![], vec![], vec![], vec![]);
    for file in files {
        let group = match language(file) {
            Some(Language::Python) => &mut py,
            Some(Language::JavaScript) => &mut js,
            Some(Language::Go) => &mut go,
            Some(Language::Rust) if has_cargo_manifest_for_file(root, Path::new(file)) => &mut rs,
            _ => continue,
        };
        group.push(file.clone());
    }
    let mut checks = vec![];
    let mut add = |name, args: &[&'static str], files: &[String]| {
        checks.push(Check::new(root, name, args, files))
    };
    if !py.is_empty()
        && (root.join("ruff.toml").exists()
            || root.join(".ruff.toml").exists()
            || file_contains(&root.join("pyproject.toml"), "[tool.ruff"))
    {
        add(
            "ruff format",
            if fix {
                &["format", "--"]
            } else {
                &["format", "--no-cache", "--check", "--"]
            },
            &py,
        );
        add(
            "ruff check",
            if fix {
                &["check", "--fix", "--output-format", "concise", "--"]
            } else {
                &[
                    "check",
                    "--no-cache",
                    "--no-fix",
                    "--output-format",
                    "concise",
                    "--",
                ]
            },
            &py,
        );
    }
    if !js.is_empty() {
        if root.join("biome.json").exists() || root.join("biome.jsonc").exists() {
            add(
                "biome",
                if fix {
                    &["check", "--write", "--diagnostic-level=error", "--"]
                } else {
                    &["check", "--diagnostic-level=error", "--"]
                },
                &js,
            );
        } else {
            if has_file_prefix(root, ".prettierrc")
                || has_file_prefix(root, "prettier.config.")
                || file_contains(&root.join("package.json"), "\"prettier\"")
            {
                add(
                    "prettier",
                    &[
                        if fix { "--write" } else { "--check" },
                        "--ignore-unknown",
                        "--",
                    ],
                    &js,
                );
            }
            if has_file_prefix(root, "eslint.config.")
                || has_file_prefix(root, ".eslintrc")
                || file_contains(&root.join("package.json"), "\"eslintConfig\"")
            {
                add(
                    "eslint",
                    if fix {
                        &["--fix", "--quiet", "--"]
                    } else {
                        &["--quiet", "--"]
                    },
                    &js,
                );
            }
        }
    }
    if !go.is_empty() && root.join("go.mod").exists() {
        add("gofmt", &[if fix { "-w" } else { "-l" }, "--"], &go);
        let pkgs = go
            .iter()
            .map(|file| {
                let parent = Path::new(file)
                    .parent()
                    .and_then(Path::to_str)
                    .unwrap_or("");
                format!("./{parent}")
            })
            .collect::<BTreeSet<_>>();
        add("go vet", &["vet"], &pkgs.into_iter().collect::<Vec<_>>());
    }
    if !rs.is_empty() {
        add("rustfmt", &[], &rs);
    }
    checks
}

pub(super) fn fingerprint(
    root: &Path,
    changes: &Changes,
    plan: &[Check],
    fix: bool,
) -> Option<String> {
    let mut h = 0xcbf29ce484222325;
    fnv1a_update(
        &mut h,
        format!("v2:{fix}:{:?}:{:?}", changes.head, changes.deleted).as_bytes(),
    );
    let mut paths = BTreeSet::new();
    for file in &changes.files {
        fnv1a_update(&mut h, &[changes.untracked.contains(file) as u8]);
        paths.insert(root.join(file));
    }
    for check in plan {
        fnv1a_update(&mut h, check.name.as_bytes());
        paths.insert(check.bin.clone()?);
    }
    for entry in fs::read_dir(root).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".toml")
            || name.starts_with(".eslint")
            || name.starts_with("eslint.config.")
            || name.starts_with(".prettier")
            || name.starts_with("prettier.config.")
            || name.starts_with("biome.json")
            || matches!(
                name.as_ref(),
                "package.json" | "go.mod" | "go.sum" | ".editorconfig"
            )
        {
            paths.insert(entry.path());
        }
    }
    for path in paths {
        let m = fs::metadata(&path).ok()?;
        fnv1a_update(&mut h, path.as_os_str().as_encoded_bytes());
        for field in [m.ino(), m.len(), m.ctime() as u64, m.ctime_nsec() as u64] {
            fnv1a_update(&mut h, &field.to_le_bytes());
        }
    }
    Some(format!("{h:016x}"))
}

fn format_rust_file(
    rustfmt: &Path,
    repo_root: &Path,
    rel_file: &str,
    fix: bool,
) -> Result<(), String> {
    let full_path = repo_root.join(rel_file);
    let is_regular_file = fs::symlink_metadata(&full_path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    if !is_regular_file {
        return Err(format!("{rel_file}: no longer a regular file"));
    }
    let original = fs::read(&full_path).map_err(|e| format!("{rel_file}: {e}"))?;

    let mut cmd = Command::new(rustfmt);
    if let Some(edition) = detect_cargo_edition_for_file(repo_root, Path::new(rel_file)) {
        cmd.args(["--edition", &edition]);
    }
    let mut child = cmd
        .current_dir(full_path.parent().unwrap_or(repo_root))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{rel_file}: failed to launch rustfmt: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&original)
            .map_err(|e| format!("{rel_file}: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{rel_file}: rustfmt wait failed: {e}"))?;
    if !out.status.success() {
        let msg = combined_output(&out).replace("<stdin>", rel_file);
        return Err(if msg.is_empty() {
            format!("{rel_file}: rustfmt failed")
        } else {
            msg
        });
    }
    if out.stdout.is_empty() && original.iter().any(|b| !b.is_ascii_whitespace()) {
        return Err(format!("{rel_file}: rustfmt produced no output"));
    }
    if out.stdout != original {
        if !fix {
            return Err(format!("{rel_file}: rustfmt would reformat this file"));
        }
        if fs::read(&full_path).ok().as_ref() != Some(&original) {
            return Err(format!("{rel_file}: changed during formatting"));
        }
        fs::write(&full_path, &out.stdout)
            .map_err(|e| format!("{rel_file}: failed to save formatted file: {e}"))?;
    }
    Ok(())
}

fn has_cargo_manifest_for_file(repo_root: &Path, rel_file: &Path) -> bool {
    let mut dir = repo_root.join(rel_file);
    dir.pop();
    loop {
        if dir.join("Cargo.toml").is_file() {
            return true;
        }
        if dir == repo_root || !dir.pop() {
            break;
        }
    }
    repo_root.join("Cargo.toml").is_file()
}

fn detect_cargo_edition_for_file(repo_root: &Path, rel_file: &Path) -> Option<String> {
    let mut dir = repo_root.join(rel_file);
    dir.pop();
    loop {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file()
            && let Some(ed) = parse_cargo_edition(&candidate)
        {
            return Some(ed);
        }
        if dir == repo_root || !dir.pop() {
            break;
        }
    }
    parse_cargo_edition(&repo_root.join("Cargo.toml"))
}

fn parse_cargo_edition(cargo_toml: &Path) -> Option<String> {
    let raw = fs::read_to_string(cargo_toml).ok()?;
    for line in raw.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        let Some((key, val)) = no_comment.split_once('=') else {
            continue;
        };
        if key.trim() != "edition" {
            continue;
        }
        let unquoted = val.trim().trim_matches('"').trim_matches('\'');
        if matches!(unquoted, "2015" | "2018" | "2021" | "2024") {
            return Some(unquoted.to_string());
        }
    }
    None
}

fn resolve_bin(repo_root: &Path, name: &str, allow_repo_local: bool) -> Option<PathBuf> {
    if allow_repo_local {
        for rel in [".venv/bin", "node_modules/.bin"] {
            let candidate = repo_root.join(rel).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn has_file_prefix(dir: &Path, prefix: &str) -> bool {
    fs::read_dir(dir)
        .ok()
        .map(|entries| {
            entries.flatten().any(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| n.starts_with(prefix))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn file_contains(path: &Path, needle: &str) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

fn combined_output(out: &std::process::Output) -> String {
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.is_empty() {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&err);
    }
    s.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_edition_with_comments_and_other_edition_keys() {
        let dir = std::env::temp_dir().join(format!("agent-hook-ed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let toml = dir.join("Cargo.toml");
        fs::write(
            &toml,
            "[package]\n# edition-notes\nedition-notes = \"foo\"\nedition = \"2024\" # latest\n",
        )
        .unwrap();
        assert_eq!(parse_cargo_edition(&toml), Some("2024".into()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_nested_cargo_manifest_without_root_manifest() {
        let dir = std::env::temp_dir().join(format!("agent-hook-nested-rs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("services/api/src")).unwrap();
        fs::create_dir_all(dir.join("misc")).unwrap();
        fs::write(
            dir.join("services/api/Cargo.toml"),
            "[package]\nname = \"api\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(dir.join("services/api/src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(dir.join("misc/stray.rs"), "fn stray() {}\n").unwrap();

        assert!(has_cargo_manifest_for_file(
            &dir,
            Path::new("services/api/src/main.rs")
        ));
        assert_eq!(
            detect_cargo_edition_for_file(&dir, Path::new("services/api/src/main.rs")),
            Some("2024".into())
        );
        assert!(!has_cargo_manifest_for_file(
            &dir,
            Path::new("misc/stray.rs")
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
