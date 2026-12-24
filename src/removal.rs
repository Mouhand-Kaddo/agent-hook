//! Decides which recursive deletions are too broad to run.

use crate::adapter::Decision;
use crate::safety::{Place, UserRules, expand_tilde};
use std::path::{Component, Path, PathBuf};

const SYSTEM_DIRS: [&str; 22] = [
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/usr",
    "/var",
    "/Applications",
    "/Library",
    "/System",
    "/Users",
];
/// Directories whose direct children are as important as the directory itself.
const SYSTEM_PARENTS: [&str; 9] = [
    "/boot",
    "/etc",
    "/home",
    "/usr",
    "/var",
    "/Applications",
    "/Library",
    "/System",
    "/Users",
];
const PRIVATE_HOME_DIRS: [&str; 6] = [".aws", ".config", ".gnupg", ".kube", ".local", ".ssh"];
/// `find` tests that narrow a search enough that its starting folder is not itself the target.
const FIND_FILTERS: [&str; 25] = [
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-wholename",
    "-iwholename",
    "-regex",
    "-iregex",
    "-lname",
    "-ilname",
    "-empty",
    "-size",
    "-newer",
    "-mtime",
    "-mmin",
    "-atime",
    "-amin",
    "-ctime",
    "-cmin",
    "-user",
    "-group",
    "-perm",
    "-inum",
    "-samefile",
    "-links",
];

pub(crate) fn check_rm(args: &[String], place: Place, rules: &UserRules) -> Option<Decision> {
    let mut recursive = false;
    let mut after_dashdash = false;
    let mut targets = Vec::new();
    for arg in args {
        if after_dashdash || !arg.starts_with('-') || arg == "-" {
            targets.push(arg.as_str());
        } else if arg == "--" {
            after_dashdash = true;
        } else if arg == "--recursive" || (!arg.starts_with("--") && arg.contains(['r', 'R'])) {
            recursive = true;
        }
    }
    if !recursive {
        return None;
    }
    strictest(targets.iter().filter_map(|t| check_target(t, place, rules)))
}

/// What a `find` command searches and does with the results.
pub(crate) struct Find<'a> {
    roots: Vec<&'a str>,
    filtered: bool,
    deletes: bool,
    /// The commands run by `-exec` and its variants, with `{}` replaced by the `-name` pattern.
    pub(crate) commands: Vec<Vec<String>>,
}

impl<'a> Find<'a> {
    pub(crate) fn parse(args: &'a [String]) -> Self {
        let first_root = args
            .iter()
            .position(|a| !matches!(a.as_str(), "-H" | "-L" | "-P"))
            .unwrap_or(args.len());
        let (roots, expression) = args[first_root..].split_at(
            args[first_root..]
                .iter()
                .position(|a| a.starts_with('-') || a == "!" || a == "(")
                .unwrap_or(args.len() - first_root),
        );
        let mut find = Find {
            roots: roots.iter().map(String::as_str).collect(),
            filtered: false,
            deletes: false,
            commands: Vec::new(),
        };
        if find.roots.is_empty() {
            find.roots.push(".");
        }
        let mut name = None;
        let mut words = expression.iter();
        while let Some(word) = words.next() {
            match word.as_str() {
                "-delete" => find.deletes = true,
                "-exec" | "-execdir" | "-ok" | "-okdir" => {
                    let command: Vec<String> = words
                        .by_ref()
                        .take_while(|w| !matches!(w.as_str(), ";" | "+"))
                        .cloned()
                        .collect();
                    find.deletes |= command.first().is_some_and(|c| basename_is_rm(c));
                    find.commands.push(command);
                }
                test if FIND_FILTERS.contains(&test) => {
                    let value = if test == "-empty" { None } else { words.next() };
                    if value.is_some_and(|v| matches!(v.as_str(), "*" | ".*")) {
                        continue;
                    }
                    find.filtered = true;
                    if test == "-name" {
                        name = value;
                    }
                }
                _ => {}
            }
        }
        if let Some(name) = name {
            for word in find.commands.iter_mut().flatten() {
                if word == "{}" {
                    word.clone_from(name);
                }
            }
        }
        find
    }

    pub(crate) fn check_deletion(&self, place: Place, rules: &UserRules) -> Option<Decision> {
        if !self.deletes || self.filtered {
            return None;
        }
        strictest(
            self.roots
                .iter()
                .filter_map(|root| check_target(root, place, rules)),
        )
    }
}

fn basename_is_rm(command: &str) -> bool {
    command.rsplit('/').next() == Some("rm")
}

fn strictest(decisions: impl Iterator<Item = Decision>) -> Option<Decision> {
    let mut found = None;
    for decision in decisions {
        if matches!(decision, Decision::Deny(_)) {
            return Some(decision);
        }
        found.get_or_insert(decision);
    }
    found
}

fn check_target(target: &str, place: Place, rules: &UserRules) -> Option<Decision> {
    let deny = |what: &str| {
        Some(Decision::Deny(format!(
            "Catastrophic recursive rm blocked on target: {target} ({what})"
        )))
    };
    // `rm` refuses these two, but the agent should hear why before it tries something broader.
    if matches!(target.trim_end_matches('/'), "." | "..") {
        return deny("the working directory or its parent");
    }

    let path = absolute_target(target, place.dir)?;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let is_system = |p: &Path, dirs: &[&str]| dirs.iter().any(|d| p == Path::new(d));

    if path == Path::new("/")
        || is_system(&path, &SYSTEM_DIRS)
        || path
            .parent()
            .is_some_and(|parent| is_system(parent, &SYSTEM_PARENTS))
    {
        return deny("a system directory");
    }
    if home.as_deref().is_some_and(|home| home.starts_with(&path)) {
        return deny("the home directory");
    }
    if place.session.is_some_and(|dir| dir.starts_with(&path)) {
        return deny("the whole working directory; name what to delete inside it instead");
    }
    if rules
        .trusted_roots
        .iter()
        .any(|root| !root.is_empty() && expand_tilde(root).starts_with(&path))
    {
        return deny("a project folder listed in trusted_roots");
    }
    if home.is_some() && path.parent() == home.as_deref() {
        let name = path.file_name()?.to_string_lossy();
        if PRIVATE_HOME_DIRS.contains(&&*name) {
            return deny("settings or credentials in the home directory");
        }
        if !name.starts_with('.') {
            return Some(Decision::Ask(format!(
                "recursive rm of a top-level folder in the home directory requires confirmation: {target}"
            )));
        }
    }
    None
}

/// The directory a target empties or removes. `dir/*` counts as `dir`.
fn absolute_target(target: &str, dir: Option<&Path>) -> Option<PathBuf> {
    let mut path = PathBuf::new();
    let expanded = expand_place(target, dir)?;
    for part in expanded.components() {
        match part {
            Component::ParentDir => {
                path.pop();
            }
            Component::CurDir => {}
            other => path.push(other),
        }
    }
    while path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(matches_everything)
    {
        path.pop();
    }
    Some(path)
}

fn matches_everything(name: &str) -> bool {
    name.contains('*') && name.bytes().all(|b| b"*.?[]!^{},".contains(&b))
}

/// Resolve `~`, `$HOME`, `$PWD` and relative paths to an absolute path.
pub(crate) fn expand_place(text: &str, dir: Option<&Path>) -> Option<PathBuf> {
    for (prefix, is_home) in [
        ("~", true),
        ("$HOME", true),
        ("${HOME}", true),
        ("$PWD", false),
        ("${PWD}", false),
    ] {
        if let Some(rest) = text.strip_prefix(prefix)
            && (rest.is_empty() || rest.starts_with('/'))
        {
            let base = if is_home {
                PathBuf::from(std::env::var_os("HOME")?)
            } else {
                dir?.to_path_buf()
            };
            return Some(base.join(rest.trim_start_matches('/')));
        }
    }
    let path = Path::new(text);
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    Some(dir?.join(path))
}
