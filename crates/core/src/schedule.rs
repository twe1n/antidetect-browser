//! Tiny launch/stop scheduler. One JSON file `<root>/schedule.json`; entries
//! hold an action, a list of profile ids and the next unix time to fire.
//! Firing is deliberately pull-based (`due`) so tests and the GUI tick use the
//! same code and nothing fires twice: an entry that runs is removed (one-shot)
//! or advanced by `repeat_secs` (at least 60 s, so a misconfigured 1 s cycle
//! cannot spin the engine).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Upper bound for `repeat_secs`: a year. Longer intervals are a typo or an
/// attack, not a schedule; the API/CLI accepted u64::MAX before.
pub const MAX_REPEAT_SECS: u64 = 366 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Task {
    pub id: String,
    /// launch | stop
    pub action: String,
    #[serde(default)]
    pub profiles: Vec<String>,
    /// Next epoch seconds to fire.
    pub at: u64,
    /// 0 = once; otherwise the interval between runs.
    #[serde(default)]
    pub repeat_secs: u64,
}

fn file(root: &Path) -> PathBuf {
    root.join("schedule.json")
}

/// Serialises read-modify-write of schedule.json in this process. Without it a
/// tick, `POST /schedule/run` and a CLI `schedule run` could all read the same
/// due list and launch the same profiles twice. (Cross-process exclusion is not
/// attempted; the GUI tick and API share one process, which is the hot path.)
static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn list(root: &Path) -> Vec<Task> {
    crate::store::load_list(&file(root))
}

pub fn save_all(root: &Path, tasks: &[Task]) -> Result<(), String> {
    crate::store::save_list(root, &file(root), tasks)
}

/// Add an entry. Validates the action and that at least one profile is named;
/// ids are not checked against the store here so a scheduled launch survives an
/// import that creates the profile first (firing reports missing ids).
pub fn add(root: &Path, action: &str, profiles: Vec<String>, at: u64, repeat_secs: u64) -> Result<Task, String> {
    let _g = lock();
    let action = action.trim().to_ascii_lowercase();
    if action != "launch" && action != "stop" {
        return Err("action must be launch or stop".into());
    }
    let profiles: Vec<String> = profiles
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if profiles.is_empty() {
        return Err("schedule needs at least one profile id".into());
    }
    let mut tasks = list(root);
    let id = format!("sch-{}", crate::proxies::now() as u32 ^ (tasks.len() as u32) << 8);
    let mut id = id;
    while tasks.iter().any(|t| t.id == id) {
        id.push('x');
    }
    let task = Task {
        id,
        action,
        profiles,
        at,
        repeat_secs: if repeat_secs > 0 {
            repeat_secs.clamp(60, MAX_REPEAT_SECS)
        } else {
            0
        },
    };
    tasks.push(task.clone());
    save_all(root, &tasks)?;
    Ok(task)
}

pub fn remove(root: &Path, id: &str) -> Result<(), String> {
    let _g = lock();
    let mut tasks = list(root);
    tasks.retain(|t| t.id != id);
    save_all(root, &tasks)
}

/// Fire every due entry: take them, launch/stop their profiles, audit each
/// profile, and return `(results, launched_pids)`. `results` is one JSON object
/// per profile: `{task, action, profile, status, detail}` where status is
/// `"ok"` or `"error"` (audit writes `ok`/`fail`). The caller's runtime drives it.
pub async fn run_due(root: &Path, live: &crate::sessions::Manager, allow_dead_proxy: bool) -> (Vec<Value>, Vec<u32>) {
    let now = crate::proxies::now();
    let due = take_due(root, now);
    let headless = crate::settings::load(root).headless_default;
    let mut results = Vec::new();
    let mut pids = Vec::new();
    for task in due {
        for id in &task.profiles {
            let outcome: Result<String, String> = if task.action == "stop" {
                crate::sessions::stop_any(root, Some(live), id).await.map(|_| "stopped".to_string())
            } else if live.is_running(id) || crate::sessions::live_port_of(root, id).is_some() {
                Err(format!("{id} is already running"))
            } else {
                let mut opts = crate::launch_opts(root, headless);
                if let Ok(o) = &mut opts {
                    o.allow_dead_proxy = allow_dead_proxy;
                }
                match opts.and_then(|o| crate::store::load(root, id).map(|p| (p, o))) {
                    Ok((p, o)) => match live.launch(&p, o).await {
                        Ok(l) => {
                            pids.push(l.pid);
                            Ok(format!("pid {} port {} ready {}ms", l.pid, l.port, l.ready_ms))
                        }
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                }
            };
            let (status, detail, audit_status) = match &outcome {
                Ok(d) => ("ok", d.clone(), "ok"),
                Err(e) => ("error", e.clone(), "fail"),
            };
            crate::audit::record(root, &format!("schedule-{}", task.action), id, audit_status, &detail);
            results.push(json!({ "task": task.id, "action": task.action, "profile": id, "status": status, "detail": detail }));
        }
    }
    (results, pids)
}

/// Entries whose time has come. Fires them by advancing/removing them in the
/// file first, so two callers cannot both launch the same task. Returns what
/// was due (caller performs the launches and reports failures).
pub fn take_due(root: &Path, unix: u64) -> Vec<Task> {
    let _g = lock();
    let mut tasks = list(root);
    let mut due = Vec::new();
    let mut changed = false;
    for t in &mut tasks {
        if t.at <= unix {
            due.push(t.clone());
            if t.repeat_secs > 0 {
                // Skip missed slots instead of firing a burst after downtime.
                // Division, not a loop: a huge stride or a weeks-long outage
                // must not walk millions of slots under the lock, and the
                // arithmetic must not overflow/wrap on `u64`.
                let steps = (unix - t.at) / t.repeat_secs + 1;
                t.at = t.at.saturating_add(steps.saturating_mul(t.repeat_secs));
                changed = true;
            } else {
                changed = true;
            }
        }
    }
    if changed {
        let mut kept = Vec::new();
        for t in tasks {
            if t.at <= unix && t.repeat_secs == 0 {
                continue;
            }
            kept.push(t);
        }
        if let Err(e) = save_all(root, &kept) {
            // The caller is about to act on `due`; failing to advance the file
            // would mean every tick launches the same one-shot again. Surface
            // it by returning nothing this tick rather than firing twice.
            eprintln!("schedule: save failed, not firing: {e}");
            return Vec::new();
        }
    }
    due
}

pub fn to_json(root: &Path, unix: u64) -> Value {
    let tasks: Vec<Value> = list(root)
        .into_iter()
        .map(|t| {
            let mut v = serde_json::to_value(&t).unwrap_or(Value::Null);
            v["due"] = json!(t.at <= unix);
            v
        })
        .collect();
    json!({ "tasks": tasks, "now": unix })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_validates_and_advances_repeat() {
        let root = crate::test_dir("schedule");
        let _ = std::fs::remove_dir_all(&root);
        assert!(add(&root, "explode", vec!["a".into()], 100, 0).is_err());
        assert!(add(&root, "launch", vec![], 100, 0).is_err());
        let once = add(&root, "launch", vec!["a".into()], 100, 0).unwrap();
        let rep = add(&root, "stop", vec!["a".into(), "b".into()], 100, 5).unwrap();
        assert_eq!(rep.repeat_secs, 60, "repeats below 60 s are clamped");
        assert_eq!(list(&root).len(), 2);
        // Nothing due before the time.
        assert!(take_due(&root, 99).is_empty());
        // At 100 both fire; the one-shot is gone, the repeat moves to 160.
        let due = take_due(&root, 100);
        assert_eq!(due.len(), 2);
        let left = list(&root);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, rep.id);
        assert_eq!(left[0].at, 160);
        // A long outage skips slots instead of bursting: 1000 → next > 1000.
        let due2 = take_due(&root, 1000);
        assert_eq!(due2.len(), 1);
        assert!(list(&root)[0].at > 1000);
        remove(&root, &rep.id).unwrap();
        assert!(list(&root).is_empty());
        assert!(list(&root).iter().all(|t| t.id != once.id));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A huge interval must neither hang the lock in a walk over slots nor
    /// overflow `at + stride`; it is clamped on add and advanced by division.
    #[test]
    fn huge_repeat_is_clamped_and_does_not_hang_or_overflow() {
        let root = crate::test_dir("schedule_huge");
        let _ = std::fs::remove_dir_all(&root);
        let t = add(&root, "launch", vec!["a".into()], 100, u64::MAX).unwrap();
        assert_eq!(t.repeat_secs, MAX_REPEAT_SECS);
        // Long outage (decades) with the maximal stride: one call, still sane.
        let t0 = std::time::Instant::now();
        let due = take_due(&root, 100 + 100 * 365 * 24 * 3600);
        assert_eq!(due.len(), 1);
        assert!(t0.elapsed().as_secs() < 1);
        let at = list(&root)[0].at;
        assert!(at > 100 + 100 * 365 * 24 * 3600);
        // A hand-edited schedule.json with a stride from u64::MAX must not loop.
        let mut tasks = list(&root);
        tasks[0].at = 100;
        tasks[0].repeat_secs = u64::MAX;
        save_all(&root, &tasks).unwrap();
        let t0 = std::time::Instant::now();
        assert_eq!(take_due(&root, 1000).len(), 1);
        assert!(t0.elapsed().as_secs() < 1);
        assert!(list(&root)[0].at > 1000);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A GUI tick and an API trigger can call take_due at the same instant; a
    /// one-shot must be handed out exactly once or the profile launches twice.
    #[test]
    fn concurrent_take_due_hands_a_task_out_once() {
        let root = crate::test_dir("schedule_concurrent");
        let _ = std::fs::remove_dir_all(&root);
        add(&root, "launch", vec!["a".into()], 100, 0).unwrap();
        let mut hs = Vec::new();
        for _ in 0..8 {
            let r = root.clone();
            hs.push(std::thread::spawn(move || take_due(&r, 100).len()));
        }
        let total: usize = hs.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, 1, "the due task must be claimed by exactly one caller");
        assert!(list(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
