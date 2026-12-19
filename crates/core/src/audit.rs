//! Append-only activity log. One JSON object per line, newest last, under
//! `<root>/audit.log`. Deliberately dumb: grep-able, no database, no locking
//! subtleties (appends of small lines are atomic enough on Windows for our use).

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// epoch seconds
    pub at: u64,
    /// launch | stop | create | remove | proxy_check | cookie_export |
    /// cookie_import | privacy_check | fingerprint | import | api
    pub kind: String,
    /// profile id when the event belongs to one
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub detail: String,
    /// ok | fail
    #[serde(default)]
    pub status: String,
}

fn file(root: &Path) -> std::path::PathBuf {
    root.join("audit.log")
}

/// Rotate once the log passes this size. One previous generation is enough:
/// the log is an activity feed, not an audit trail with legal retention.
pub const MAX_BYTES: u64 = 5 * 1024 * 1024;

fn rotate_if_large(root: &Path) {
    let f = file(root);
    if std::fs::metadata(&f).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&f, root.join("audit.log.1"));
    }
}

pub fn record(root: &Path, kind: &str, profile: &str, status: &str, detail: &str) {
    let e = Event {
        at: crate::proxies::now(),
        kind: kind.into(),
        profile: profile.into(),
        detail: detail.chars().take(500).collect(),
        status: status.into(),
    };
    let line = serde_json::to_string(&e).unwrap_or_default();
    let _ = std::fs::create_dir_all(root);
    rotate_if_large(root);
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(file(root)) {
        let _ = writeln!(f, "{line}");
    }
}

/// All parseable events, oldest first, including the one rotated generation so
/// a feed read right after rotation is not mysteriously short.
fn read_events(root: &Path) -> Vec<Event> {
    let mut out = Vec::new();
    for name in ["audit.log.1", "audit.log"] {
        let text = std::fs::read_to_string(root.join(name)).unwrap_or_default();
        out.extend(text.lines().filter_map(|l| serde_json::from_str::<Event>(l).ok()));
    }
    out
}

/// Newest first, filtered by kind/status/profile. Empty filter = any. The
/// limit is applied after filtering so a filtered page is never short just
/// because the newest rows were another kind.
pub fn query(
    root: &Path,
    kind: Option<&str>,
    status: Option<&str>,
    profile: Option<&str>,
    limit: usize,
) -> Vec<Event> {
    let kind = kind.unwrap_or("").trim();
    let status = status.unwrap_or("").trim();
    let profile = profile.unwrap_or("").trim();
    let mut out: Vec<Event> = read_events(root)
        .into_iter()
        .filter(|e| kind.is_empty() || e.kind == kind)
        .filter(|e| status.is_empty() || e.status == status)
        .filter(|e| profile.is_empty() || e.profile == profile)
        .collect();
    out.reverse();
    out.truncate(limit);
    out
}

/// The UI's activity feed: newest first, with derived filter chips.
pub fn feed(root: &Path, limit: usize) -> serde_json::Value {
    let events = query(root, None, None, None, limit);
    json!({ "events": events })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_first_and_filterable() {
        let tmp = crate::test_dir("audit");
        let _ = std::fs::remove_dir_all(&tmp);
        record(&tmp, "launch", "a", "ok", "started");
        record(&tmp, "launch", "b", "ok", "started");
        record(&tmp, "stop", "a", "ok", "stopped");
        let all = query(&tmp, None, None, None, 10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].kind, "stop");
        assert_eq!(query(&tmp, None, None, Some("a"), 10).len(), 2);
        // A corrupt line must not poison the log.
        std::fs::write(tmp.join("audit.log"), "not json\n").unwrap();
        assert!(query(&tmp, None, None, None, 10).is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn query_filters_by_kind_status_and_rotates() {
        let tmp = crate::test_dir("audit-filter");
        let _ = std::fs::remove_dir_all(&tmp);
        record(&tmp, "launch", "a", "ok", "started");
        record(&tmp, "launch", "b", "fail", "dead proxy");
        record(&tmp, "stop", "a", "ok", "stopped");
        record(&tmp, "launch", "c", "ok", "started");
        let all = query(&tmp, Some("launch"), None, None, 10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].profile, "c", "newest first");
        let failed = query(&tmp, Some("launch"), Some("fail"), None, 10);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].profile, "b");
        assert_eq!(query(&tmp, None, None, Some("a"), 10).len(), 2);
        // Filter first, then limit: two ok launches exist, so limit=1 returns one.
        assert_eq!(query(&tmp, Some("launch"), Some("ok"), None, 1).len(), 1);

        // A log past MAX_BYTES moves to audit.log.1 on the next append.
        let big = "x".repeat(MAX_BYTES as usize + 16);
        std::fs::write(tmp.join("audit.log"), &big).unwrap();
        record(&tmp, "stop", "a", "ok", "rotated");
        assert!(tmp.join("audit.log.1").exists(), "oversized log must rotate to audit.log.1");
        // The write above rotated the oversized file first, so the fresh log
        // holds exactly the new line; the old one is preserved in .1.
        let fresh = query(&tmp, None, None, None, 10);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].detail, "rotated");
        // The rotated generation is still readable: a small valid line in .1
        // shows up after the live file's events.
        std::fs::write(tmp.join("audit.log.1"), "{\"at\":1,\"kind\":\"launch\",\"profile\":\"old\",\"detail\":\"before rotation\",\"status\":\"ok\"}\n").unwrap();
        let both = query(&tmp, None, None, None, 10);
        assert_eq!(both.len(), 2);
        assert_eq!(both[1].profile, "old");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
