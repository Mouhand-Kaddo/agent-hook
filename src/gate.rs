use std::fs::{self, File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct GateConfig {
    pub max_psi: f64,
    pub slots: usize,
    pub timeout_secs: u64,
    pub strict: bool,
    pub psi_path: PathBuf,
    pub lock_dir: PathBuf,
}

impl Default for GateConfig {
    fn default() -> Self {
        let lock_dir = std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|r| PathBuf::from(r).join("agent-hook-gate"))
            .unwrap_or_else(|| std::env::temp_dir().join("agent-hook-gate"));
        Self {
            max_psi: 40.0,
            slots: 2,
            timeout_secs: 120,
            strict: false,
            psi_path: PathBuf::from("/proc/pressure/cpu"),
            lock_dir,
        }
    }
}

/// Parse `/proc/pressure/cpu` and return the `some avg10` percentage.
/// Explicitly reads `some` (never `full`, which is always 0.00 system-wide).
pub fn parse_cpu_psi_some_avg10(content: &str) -> Option<f64> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("some ") {
            for field in rest.split_whitespace() {
                if let Some(val) = field.strip_prefix("avg10=") {
                    return val.parse::<f64>().ok();
                }
            }
        }
    }
    None
}

pub fn read_cpu_psi_some_avg10(path: &Path) -> Option<f64> {
    let raw = fs::read_to_string(path).ok()?;
    parse_cpu_psi_some_avg10(&raw)
}

/// Try to acquire one of `slots` non-blocking flock files to prevent thundering herd
/// across parallel agent worktrees during PSI's 10-second averaging lag.
fn try_acquire_slot(lock_dir: &Path, slots: usize) -> Option<File> {
    if fs::create_dir_all(lock_dir).is_err() {
        return None;
    }
    for i in 0..slots.max(1) {
        let p = lock_dir.join(format!("slot-{i}.lock"));
        let Ok(file) = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&p)
        else {
            continue;
        };
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Some(file);
        }
    }
    None
}

pub fn run_gate(cfg: &GateConfig, cmd: &[String]) -> i32 {
    if cmd.is_empty() {
        eprintln!("agent-hook gate: missing command after '--'");
        return 2;
    }

    let deadline = Instant::now() + Duration::from_secs(cfg.timeout_secs);
    let mut held_slot: Option<File> = None;
    let mut waited = false;

    loop {
        let psi = read_cpu_psi_some_avg10(&cfg.psi_path);
        let psi_ok = psi.map(|v| v <= cfg.max_psi).unwrap_or(true);

        if psi_ok {
            if held_slot.is_none() {
                held_slot = try_acquire_slot(&cfg.lock_dir, cfg.slots);
            }
            if held_slot.is_some() {
                break;
            }
        } else if let Some(slot) = held_slot.take() {
            drop(slot);
        }

        if Instant::now() >= deadline {
            if cfg.strict {
                eprintln!(
                    "agent-hook gate: timed out after {}s (cpu psi some avg10={:?}, limit={:.1}%)",
                    cfg.timeout_secs, psi, cfg.max_psi
                );
                return 75;
            }
            eprintln!(
                "agent-hook gate: proceeding after {}s timeout (cpu psi some avg10={:?})",
                cfg.timeout_secs, psi
            );
            break;
        }

        if !waited {
            waited = true;
            eprintln!(
                "agent-hook gate: waiting (cpu psi some avg10={:.2}% / max {:.1}%, slots={})",
                psi.unwrap_or(0.0),
                cfg.max_psi,
                cfg.slots
            );
        }

        // Small deterministic jitter based on PID to avoid synchronized wakeups
        let jitter_ms = 250 + ((std::process::id() as u64 * 37) % 250);
        thread::sleep(Duration::from_millis(jitter_ms));
    }

    let status = Command::new(&cmd[0]).args(&cmd[1..]).status();
    // Explicitly release lock slot after child completes
    drop(held_slot);

    match status {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("agent-hook gate: failed to spawn '{}': {e}", cmd[0]);
            127
        }
    }
}
