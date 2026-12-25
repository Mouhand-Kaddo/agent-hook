use crate::safety::detect_secret_in_text;
use crate::workspace::{ensure_private_dir, is_private_owned_file, write_private_file_atomic};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
USAGE:
  agent-hook issue add <<'EOF'      file an issue about the current repo
  title: one line naming the problem
  happened: what went wrong
  reproduce: commands or steps that show it again
  cost: time, retries or rework it caused
  EOF
  agent-hook issue list [--all]     open issues from every repo (--all adds closed ones)
  agent-hook issue show ID          one issue in full
  agent-hook issue close ID fixed|wontfix WHY
                                    close an issue and say why";

const FIELDS: [&str; 4] = ["title", "happened", "reproduce", "cost"];

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CloseReason {
    Fixed,
    Wontfix,
}

impl CloseReason {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "fixed" => Some(Self::Fixed),
            "wontfix" => Some(Self::Wontfix),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Fixed => "fixed",
            Self::Wontfix => "wontfix",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Issue {
    id: u32,
    title: String,
    happened: String,
    reproduce: String,
    cost: String,
    repo: String,
    commit: Option<String>,
    created_at: u64,
    closed_at: Option<u64>,
    close_reason: Option<CloseReason>,
    close_note: Option<String>,
}

#[derive(Debug, PartialEq)]
struct Report {
    title: String,
    happened: String,
    reproduce: String,
    cost: String,
}

impl Report {
    fn parse(text: &str) -> Result<Self, String> {
        let mut values: [Option<String>; 4] = [const { None }; 4];
        let mut current: Option<usize> = None;
        for line in text.lines() {
            if let Some((index, rest)) = field_start(line) {
                if values[index].is_some() {
                    return Err(format!("`{}:` appears twice", FIELDS[index]));
                }
                values[index] = Some(rest.trim_start().to_string());
                current = Some(index);
            } else if let Some(value) = current.and_then(|index| values[index].as_mut()) {
                value.push('\n');
                value.push_str(line);
            } else if !line.trim().is_empty() {
                return Err("the report must start with a field such as `title:`".into());
            }
        }

        let filled = values.map(|value| value.unwrap_or_default().trim().to_string());
        let missing: Vec<&str> = FIELDS
            .into_iter()
            .zip(&filled)
            .filter(|(_, value)| value.is_empty())
            .map(|(name, _)| name)
            .collect();
        if !missing.is_empty() {
            return Err(format!("missing or empty: {}", missing.join(", ")));
        }
        let [title, happened, reproduce, cost] = filled;
        if title.contains('\n') {
            return Err("`title:` must be one line".into());
        }
        Ok(Self {
            title,
            happened,
            reproduce,
            cost,
        })
    }
}

fn field_start(line: &str) -> Option<(usize, &str)> {
    FIELDS.iter().enumerate().find_map(|(index, name)| {
        let rest = line.strip_prefix(name)?.strip_prefix(':')?;
        Some((index, rest))
    })
}

struct Store {
    dir: PathBuf,
}

impl Store {
    fn open_default() -> Result<Self, String> {
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            })
            .ok_or("neither XDG_DATA_HOME nor HOME is set")?;
        Ok(Self {
            dir: data_home.join("agent-hook/issues"),
        })
    }

    fn path(&self, id: u32) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn ids(&self) -> Result<Vec<u32>, String> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("cannot read {}: {e}", self.dir.display())),
        };
        let mut ids: Vec<u32> = entries
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()?
                    .strip_suffix(".json")?
                    .parse()
                    .ok()
            })
            .collect();
        ids.sort_unstable();
        Ok(ids)
    }

    fn load(&self, id: u32) -> Result<Issue, String> {
        let path = self.path(id);
        if !path.exists() {
            return Err(format!("no issue #{id}"));
        }
        if !is_private_owned_file(&path) {
            return Err(format!("{} is not a private file", path.display()));
        }
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn create(&self, mut issue: Issue) -> Result<u32, String> {
        if !ensure_private_dir(&self.dir) {
            return Err(self.write_error());
        }
        let staged = self.dir.join(format!(".new-{}", std::process::id()));
        issue.id = self.ids()?.last().map_or(1, |last| last + 1);
        loop {
            self.write(&staged, &issue)?;
            let claimed = fs::hard_link(&staged, self.path(issue.id));
            let _ = fs::remove_file(&staged);
            match claimed {
                Ok(()) => return Ok(issue.id),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => issue.id += 1,
                Err(e) => return Err(format!("{}: {e}", self.write_error())),
            }
        }
    }

    fn write(&self, target: &Path, issue: &Issue) -> Result<(), String> {
        let json = serde_json::to_string_pretty(issue).map_err(|e| e.to_string())?;
        if write_private_file_atomic(&self.dir, target, json.as_bytes()) {
            Ok(())
        } else {
            Err(self.write_error())
        }
    }

    fn write_error(&self) -> String {
        format!("cannot write to {}", self.dir.display())
    }
}

pub fn run_issue(args: &[String]) -> i32 {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["add"] => add(),
        ["list"] => list(false),
        ["list", "--all"] => list(true),
        ["show", id] => show(id),
        ["close", id, reason, why @ ..] => close(id, reason, &why.join(" ")),
        [] | ["-h" | "--help" | "help"] => Ok(USAGE.to_string()),
        _ => Err(USAGE.to_string()),
    };
    match result {
        Ok(output) => {
            println!("{output}");
            0
        }
        Err(message) => {
            eprintln!("agent-hook issue: {message}");
            2
        }
    }
}

fn add() -> Result<String, String> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read the report: {e}"))?;
    let report = Report::parse(&text).map_err(|e| format!("{e}\n{USAGE}"))?;
    if let Some(reason) = detect_secret_in_text(&text) {
        return Err(format!("not filed, remove the secret first: {reason}"));
    }
    let title = report.title.clone();
    let id = Store::open_default()?.create(Issue {
        id: 0,
        title: report.title,
        happened: report.happened,
        reproduce: report.reproduce,
        cost: report.cost,
        repo: current_repo(),
        commit: git_output(&["rev-parse", "--short", "HEAD"]),
        created_at: now(),
        closed_at: None,
        close_reason: None,
        close_note: None,
    })?;
    Ok(format!("Filed #{id}: {title}"))
}

fn list(include_closed: bool) -> Result<String, String> {
    let store = Store::open_default()?;
    let now = now();
    let mut rows = Vec::new();
    for id in store.ids()? {
        match store.load(id) {
            Ok(issue) if include_closed || issue.closed_at.is_none() => {
                rows.push(summary(&issue, now));
            }
            Ok(_) => {}
            Err(e) => eprintln!("agent-hook issue: skipped #{id}: {e}"),
        }
    }
    if rows.is_empty() {
        return Ok("No issues.".into());
    }
    Ok(rows.join("\n"))
}

fn summary(issue: &Issue, now: u64) -> String {
    let repo = Path::new(&issue.repo)
        .file_name()
        .map_or(issue.repo.as_str().into(), |name| name.to_string_lossy());
    let state = match (issue.closed_at, issue.close_reason) {
        (None, _) => String::new(),
        (Some(_), None) => " [closed]".into(),
        (Some(_), Some(reason)) => format!(" [{}]", reason.name()),
    };
    format!(
        "#{}  {}  {repo}  {}{state}",
        issue.id,
        age(issue.created_at, now),
        issue.title
    )
}

fn show(id: &str) -> Result<String, String> {
    let issue = Store::open_default()?.load(parse_id(id)?)?;
    let now = now();
    let commit = issue
        .commit
        .as_deref()
        .map(|commit| format!(" at {commit}"))
        .unwrap_or_default();
    let mut output = format!(
        "#{} {}\n{}{commit}, filed {} ago\n\nWhat happened\n{}\n\nReproduce\n{}\n\nCost\n{}",
        issue.id,
        issue.title,
        issue.repo,
        age(issue.created_at, now),
        issue.happened,
        issue.reproduce,
        issue.cost
    );
    if let Some(closed_at) = issue.closed_at {
        output.push_str(&format!("\n\nClosed {} ago", age(closed_at, now)));
        if let Some(reason) = issue.close_reason {
            output.push_str(&format!(" as {}", reason.name()));
        }
        if let Some(note) = &issue.close_note {
            output.push_str(&format!(": {note}"));
        }
    }
    Ok(output)
}

fn close(id: &str, reason: &str, why: &str) -> Result<String, String> {
    let Some(reason) = CloseReason::parse(reason) else {
        return Err(format!("'{reason}' is not fixed or wontfix\n{USAGE}"));
    };
    let why = why.trim();
    if why.is_empty() {
        return Err(format!("say why it is {}\n{USAGE}", reason.name()));
    }
    let store = Store::open_default()?;
    let mut issue = store.load(parse_id(id)?)?;
    if issue.closed_at.is_some() {
        return Err(format!("#{} is already closed", issue.id));
    }
    issue.closed_at = Some(now());
    issue.close_reason = Some(reason);
    issue.close_note = Some(why.to_string());
    store.write(&store.path(issue.id), &issue)?;
    Ok(format!(
        "Closed #{} as {}: {}",
        issue.id,
        reason.name(),
        issue.title
    ))
}

fn parse_id(id: &str) -> Result<u32, String> {
    id.trim_start_matches('#')
        .parse()
        .map_err(|_| format!("'{id}' is not an issue number"))
}

fn current_repo() -> String {
    main_checkout()
        .or_else(|| std::env::current_dir().ok())
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn main_checkout() -> Option<PathBuf> {
    let shared_git_dir = PathBuf::from(git_output(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-common-dir",
    ])?);
    if shared_git_dir.file_name()? == ".git" {
        return shared_git_dir.parent().map(Path::to_path_buf);
    }
    Some(shared_git_dir)
}

fn git_output(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8(output.stdout).ok()?.trim().to_string();
    (output.status.success() && !text.is_empty()).then_some(text)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn age(since: u64, now: u64) -> String {
    match now.saturating_sub(since) {
        seconds @ 0..3600 => format!("{}m", seconds / 60),
        seconds @ 3600..86400 => format!("{}h", seconds / 3600),
        seconds => format!("{}d", seconds / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_keeps_multiline_fields_and_names_what_is_missing() {
        let report = Report::parse(
            "title: Flaky login test\nhappened: Failed twice\n  then: passed\nreproduce:\nrun `make test`\n\nrepeat\ncost: 10 minutes\n",
        )
        .unwrap();
        assert_eq!(report.happened, "Failed twice\n  then: passed");
        assert_eq!(report.reproduce, "run `make test`\n\nrepeat");

        assert_eq!(
            Report::parse("title: x\nhappened: y\ncost:\n"),
            Err("missing or empty: reproduce, cost".into())
        );
        assert!(Report::parse("title: x\ntitle: y").is_err());
        assert!(Report::parse("no field\ntitle: x").is_err());
    }
}
