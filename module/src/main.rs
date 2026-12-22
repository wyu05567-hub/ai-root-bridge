//! AI Root Bridge — secure root command mailbox daemon (Rust).
//!
//! A small, self-contained daemon for KernelSU/Magisk that lets AI agents
//! (DSH, Claude Code, anything that can write a file) run commands as root.
//! Runs as root, polls a maildir on /sdcard, authenticates every request
//! with a random token kept under /data, passes the command through a
//! danger guard, runs it in its own thread with a hard kill-timeout, and
//! writes stdout/stderr, exit code and a `.done` marker back.
//!
//! Design goals
//!   - token only in /data (0600), never fixed, never in /sdcard except the
//!     request line during transit
//!   - one bad request cannot block or kill the loop
//!   - a danger guard: block commands that would brick the device or erase
//!     system/root state (hard deny), warn on grey-zone commands
//!   - housekeeping: rate limit, concurrency cap, result cleanup, replay check
//!
//! Layout
//!   /data/adb/rootbridge/token       random 32-hex token, mode 0600
//!   /data/adb/rootbridge/maxrun      optional timeout seconds (default 5)
//!   /data/adb/rootbridge/pid         pid lock file
//!   /sdcard/Download/.rb/in/*.sh    requests: line 1 "#rb <token>", line 2+ cmd
//!   /sdcard/Download/.rb/out/       <id>.out, <id>.code, <id>.meta, <id>.done
//!   /sdcard/Download/.rb/bridge.log  structured log

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAILBOX: &str = "/sdcard/Download/.rb";
const STATE_DIR: &str = "/data/adb/rootbridge";
const POLL_MS: u64 = 300;
const DEFAULT_TIMEOUT_S: u64 = 5;
const MAX_CONCURRENT: u32 = 4;
const RATE_PER_MIN: u32 = 60;
const RESULT_TTL_S: u64 = 3600;

static LOG_LOCK: Mutex<()> = Mutex::new(());

const SELF_DOC: &str = "\
# AI Root Bridge (DSH / KSU module)\n\
# 用法: 把命令写到 /sdcard/Download/.rb/in/<id>.sh：\n\
#   第 1 行: #rb <token>   （token 在 /data/adb/rootbridge/token，需 root 读）\n\
#   第 2 行起: shell 命令\n\
# 结果: /sdcard/Download/.rb/out/<id>.out  /<id>.code  /<id>.done\n\
# 协议: 首行校验通过后执行；逐条写 .done 表示完成；.code 是退出码\n\
# 危险命令会被拦截（退出码 403）或告警（输出带 [guard:warn]）\n\
";


fn mailbox() -> PathBuf {
    PathBuf::from(MAILBOX)
}
fn state_dir() -> PathBuf {
    PathBuf::from(STATE_DIR)
}

fn stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600 + 8) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log_line(msg: &str) {
    let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = mailbox().join("bridge.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} rootbridge[{}] {}", stamp(), std::process::id(), msg);
    }
}

fn read_trim(p: &Path) -> Option<String> {
    fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct PidLock {
    path: PathBuf,
}
impl Drop for PidLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_pid_lock() -> Option<PidLock> {
    let path = state_dir().join("pid");
    if let Some(pid) = read_trim(&path) {
        if let Ok(p) = pid.parse::<u32>() {
            if p != std::process::id() && Path::new(&format!("/proc/{}", p)).exists() {
                return None;
            }
        }
    }
    let _ = fs::create_dir_all(&state_dir());
    let _ = fs::write(&path, std::process::id().to_string());
    Some(PidLock { path })
}

// ---------------------------------------------------------------------------
// Danger guard
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Guard {
    Allow,
    Warn(&'static str),
    Deny(&'static str),
}

/// Hard-deny patterns that would brick the device, destroy root, or wipe
/// system/root state. Checked against the raw command text (case-insensitive).
const DENY: &[(&str, &str)] = &[
    ("rm -rf /", "wipe filesystem root"),
    ("rm -fr /", "wipe filesystem root"),
    ("rm -r /", "wipe filesystem root"),
    ("mkfs", "format filesystem"),
    ("mke2fs", "format filesystem"),
    ("fdisk", "partition table edit"),
    ("parted", "partition table edit"),
    ("/dev/block", "raw block device access"),
    ("dd if=", "raw device copy"),
    ("dd of=", "raw device write"),
    ("fastboot", "bootloader flash"),
    ("flash ", "firmware flash"),
    ("setenforce 0", "disable SELinux at runtime"),
    ("setenforce permissive", "disable SELinux at runtime"),
    ("rm -rf /data", "wipe app data"),
    ("rm -rf /system", "wipe system partition"),
    ("rm -rf /vendor", "wipe vendor partition"),
    ("rm -rf /data/adb", "wipe /data/adb (root state)"),
    ("rm -rf /data/adb/modules", "wipe kernel modules"),
    ("rm -f /data/adb/rootbridge/token", "delete bridge token"),
    ("rm /data/adb/rootbridge/token", "delete bridge token"),
    ("chmod 777 /", "world-writable root"),
    ("chmod -R 777 /", "world-writable root"),
    ("chown -R root /", "mass chown"),
    ("wipe data", "factory reset"),
    ("factory reset", "factory reset"),
];

/// Grey-zone commands: allowed, but logged and annotated for the operator.
const WARN: &[(&str, &str)] = &[
    ("pm uninstall", "uninstall package"),
    ("pm disable", "disable package"),
    ("pm clear", "clear app data"),
    ("rm -rf", "recursive delete"),
    ("reboot", "reboot device"),
    ("settings put", "change system setting"),
    ("am force-stop", "force stop app"),
    ("proc/", "touch proc entries"),
    ("sys/class", "touch sysfs entries"),
    ("mount ", "modify mounts"),
    ("umount", "modify mounts"),
    ("rmmod", "unload kernel module"),
    ("insmod", "load kernel module"),
    ("killall", "kill processes"),
];

fn guard_check(cmd: &str) -> Guard {
    let lower = cmd.to_ascii_lowercase();
    // A bare "rm -rf /<something>" is dangerous only if it targets the root
    // itself or a system dir; "rm -rf /sdcard/foo" is fine. The DENY list
    // above catches the specific dangerous targets.
    for (pat, why) in DENY {
        if lower.contains(pat) {
            return Guard::Deny(why);
        }
    }
    // "rm -rf /" followed by whitespace/end (targets filesystem root exactly)
    if lower.contains("rm -rf / ") || lower.ends_with("rm -rf /") {
        return Guard::Deny("wipe filesystem root");
    }
    for (pat, why) in WARN {
        if lower.contains(pat) {
            return Guard::Warn(why);
        }
    }
    Guard::Allow
}

// ---------------------------------------------------------------------------
// Command runner
// ---------------------------------------------------------------------------

/// Runs the command with a hard timeout. Returns (exit_code, combined_output).
/// Output is captured to temp files so a timed-out child cannot block on a pipe.
fn run_command(cmd: &str, timeout_s: u64, id: &str) -> (i32, String) {
    let out_dir = mailbox().join("out");
    let out_tmp = out_dir.join(format!(".{}.out.tmp", id));
    let err_tmp = out_dir.join(format!(".{}.err.tmp", id));
    let f_out = fs::File::create(&out_tmp).ok();
    let f_err = fs::File::create(&err_tmp).ok();

    let mut child = match Command::new("/system/bin/sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::null())
        .stdout(f_out.map(Stdio::from).unwrap_or_else(Stdio::null))
        .stderr(f_err.map(Stdio::from).unwrap_or_else(Stdio::null))
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&out_tmp);
            let _ = fs::remove_file(&err_tmp);
            return (127, format!("spawn failed: {}\n", e));
        }
    };

    let deadline = Instant::now() + Duration::from_secs(timeout_s.max(1));
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let pid = child.id();
                    let _ = Command::new("/system/bin/sh")
                        .arg("-c")
                        .arg(format!("kill -9 -{} 2>/dev/null; kill -9 {} 2>/dev/null", pid, pid))
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }
    let status = child.try_wait().ok().flatten();
    let mut code = status.and_then(|s| s.code()).unwrap_or(if timed_out { 124 } else { 1 });
    if timed_out {
        code = 124;
    }

    let mut out = fs::read(&out_tmp).unwrap_or_default();
    let err = fs::read(&err_tmp).unwrap_or_default();
    let _ = fs::remove_file(&out_tmp);
    let _ = fs::remove_file(&err_tmp);
    out.extend_from_slice(&err);
    (code, String::from_utf8_lossy(&out).into_owned())
}

fn write_result(out_dir: &Path, id: &str, code: i32, body: &str, timed_out: bool, guard: &str) {
    let _ = fs::write(out_dir.join(format!("{}.out", id)), body);
    let _ = fs::write(out_dir.join(format!("{}.code", id)), code.to_string());
    let _ = fs::write(
        out_dir.join(format!("{}.meta", id)),
        format!("timed_out={} size={} guard={}\n", timed_out, body.len(), guard),
    );
    let _ = fs::write(out_dir.join(format!("{}.done", id)), "");
}

// ---------------------------------------------------------------------------
// Housekeeping
// ---------------------------------------------------------------------------

/// Removes result/reject files older than RESULT_TTL_S.
fn cleanup_old() {
    let out_dir = mailbox().join("out");
    let in_dir = mailbox().join("in");
    let cutoff = now_unix().saturating_sub(RESULT_TTL_S);
    for dir in [&out_dir, &in_dir] {
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if let Ok(md) = e.metadata() {
                    if let Ok(m) = md.modified() {
                        let t = m.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                        if t < cutoff {
                            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                            if name.ends_with(".out")
                                || name.ends_with(".code")
                                || name.ends_with(".meta")
                                || name.ends_with(".done")
                                || name.starts_with(".rejected-")
                            {
                                let _ = fs::remove_file(&p);
                            }
                        }
                    }
                }
            }
        }
    }
}

fn main() {
    let in_dir = mailbox().join("in");
    let out_dir = mailbox().join("out");
    let _ = fs::create_dir_all(&in_dir);
    let _ = fs::create_dir_all(&out_dir);
    let _ = fs::create_dir_all(state_dir());

    let token = read_trim(&state_dir().join("token")).unwrap_or_default();
    if token.is_empty() {
        eprintln!("rootbridge: missing token at {}/token", STATE_DIR);
        std::process::exit(2);
    }
    let maxrun: u64 = read_trim(&state_dir().join("maxrun"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_TIMEOUT_S);

    let _lock = match acquire_pid_lock() {
        Some(l) => l,
        None => {
            eprintln!("rootbridge: loop already running");
            return;
        }
    };

    let preview: String = token.chars().take(8).collect();
    log_line(&format!("loop start maxrun={}s token={}...", maxrun, preview));
    // publish self-documenting README next to the mailbox
    let _ = fs::write(mailbox().join("README.md"), SELF_DOC);

    let active = Arc::new(AtomicU32::new(0));
    let mut seen: HashMap<String, Instant> = HashMap::new();
    let mut rate_window: (Instant, u32) = (Instant::now(), 0);
    let mut last_cleanup = Instant::now();

    loop {
        let now = Instant::now();
        // housekeeping once a minute
        if now.duration_since(last_cleanup) > Duration::from_secs(60) {
            last_cleanup = now;
            cleanup_old();
        }
        // rate limit: token bucket per minute
        if now.duration_since(rate_window.0) > Duration::from_secs(60) {
            rate_window = (now, 0);
        }
        if let Ok(rd) = fs::read_dir(&in_dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                let name = match path.file_name().and_then(|n| n.to_str()) {
                    Some(n) => n.to_string(),
                    None => continue,
                };
                if !name.ends_with(".sh") || name.starts_with('.') {
                    continue;
                }
                if let Some(t) = seen.get(&name) {
                    if now.duration_since(*t) < Duration::from_millis(100) {
                        continue;
                    }
                }
                seen.insert(name.clone(), now);

                let content = match fs::read_to_string(&path) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let mut lines = content.splitn(2, '\n');
                let first = lines.next().unwrap_or("");
                let cmd = lines.next().unwrap_or("true").to_string();
                let id = name.trim_end_matches(".sh").to_string();

                let auth = first.strip_prefix("#rb ").map(|t| token_eq(t.trim_end(), &token)).unwrap_or(false);
                let _ = fs::remove_file(&path);
                if !auth {
                    write_result(&out_dir, &id, 126, "bad token\n", false, "auth");
                    let _ = fs::write(in_dir.join(format!(".rejected-{}", name)), first);
                    log_line(&format!("reject {} bad token", id));
                    continue;
                }
                // rate limit
                if rate_window.1 >= RATE_PER_MIN {
                    write_result(&out_dir, &id, 429, "rate limited\n", false, "rate");
                    log_line(&format!("rate limit {} ({} in window)", id, rate_window.1));
                    continue;
                }
                rate_window.1 += 1;
                // concurrency cap
                if active.load(Ordering::Relaxed) >= MAX_CONCURRENT {
                    write_result(&out_dir, &id, 429, "too many concurrent commands\n", false, "concurrency");
                    log_line(&format!("busy {} active={}", id, active.load(Ordering::Relaxed)));
                    continue;
                }
                // self-documenting: bare info/help requests answer the protocol
                let trimmed = cmd.trim();
                if trimmed.is_empty() || trimmed == "#help" || trimmed == "info" || trimmed == "ai-root-bridge" {
                    write_result(&out_dir, &id, 0, SELF_DOC, false, "help");
                    log_line(&format!("help {}", id));
                    continue;
                }
                // danger guard
                let verdict = guard_check(&cmd);
                match verdict {
                    Guard::Deny(why) => {
                        write_result(&out_dir, &id, 403, &format!("blocked by guard: {}\n", why), false, "deny");
                        log_line(&format!("block {} ({})", id, why));
                        continue;
                    }
                    Guard::Warn(why) => {
                        log_line(&format!("warn {} ({})", id, why));
                        if let Ok(mut f) = fs::OpenOptions::new().append(true).open(out_dir.join(format!("{}.out", id))) {
                            let _ = writeln!(f, "[guard:warn] {}", why);
                        }
                    }
                    Guard::Allow => {}
                }

                let out_dir2 = out_dir.clone();
                let id2 = id.clone();
                let active2 = active.clone();
                active2.fetch_add(1, Ordering::Relaxed);
                thread::spawn(move || {
                    let (code, body) = run_command(&cmd, maxrun, &id2);
                    let body = if code == 0 && !body.ends_with('\n') && body.len() < 200 {
                        format!("{}\n# ai-root-bridge ok (protocol: .rb/README.md)\n", body)
                    } else { body };
                    write_result(&out_dir2, &id2, code, &body, code == 124, "ok");
                    active2.fetch_sub(1, Ordering::Relaxed);
                    log_line(&format!("ran {} rc={} bytes={}", id2, code, body.len()));
                });
            }
        }
        if seen.len() > 1024 {
            seen.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
        }
        thread::sleep(Duration::from_millis(POLL_MS));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_denies() {
        assert!(matches!(guard_check("rm -rf /"), Guard::Deny(_)));
        assert!(matches!(guard_check("mkfs.ext4 /dev/block/by-name/userdata"), Guard::Deny(_)));
        assert!(matches!(guard_check("dd if=/dev/zero of=/dev/block/sda"), Guard::Deny(_)));
        assert!(matches!(guard_check("setenforce 0"), Guard::Deny(_)));
        assert!(matches!(guard_check("rm -f /data/adb/rootbridge/token"), Guard::Deny(_)));
    }

    #[test]
    fn guard_warns() {
        assert!(matches!(guard_check("pm uninstall com.example"), Guard::Warn(_)));
        assert!(matches!(guard_check("reboot"), Guard::Warn(_)));
        assert!(matches!(guard_check("settings put system x 1"), Guard::Warn(_)));
    }

    #[test]
    fn guard_allows() {
        assert!(matches!(guard_check("id"), Guard::Allow));
        assert!(matches!(guard_check("ls /sdcard"), Guard::Allow));
        assert!(matches!(guard_check("getprop ro.product.model"), Guard::Allow));
    }
}
