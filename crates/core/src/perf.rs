//! Performance probes. Numbers an operator can act on: how long a cold and a
//! warm start take, how expensive one CDP round-trip is, and how much RAM an
//! idle profile holds. No synthetic microbenchmarks — these run the real
//! browser through the real launch path.

use crate::launch::{self, LaunchOptions};
use crate::profile::Profile;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Bench {
    /// Launch until CDP answers, ms.
    pub cold_ms: u128,
    /// Second launch of the same profile (cache warm), ms.
    pub warm_ms: u128,
    /// One `Runtime.evaluate` round-trip, ms (median of `samples`).
    pub eval_ms: f64,
    pub samples: usize,
    /// Working set of the browser process tree, MB.
    pub rss_mb: f64,
    /// Page target creation cost, ms.
    pub new_tab_ms: u128,
    pub ok: bool,
    pub note: String,
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Working set of a pid + its children, via `tasklist` on Windows and `ps` on
/// Unix. Returns MB; 0 when the tool is missing rather than failing the bench.
pub fn tree_rss_mb(pid: u32) -> f64 {
    #[cfg(windows)]
    {
        let mut cmd = std::process::Command::new("wmic");
        crate::proc::hidden(&mut cmd);
        let out = cmd
            .args([
                "process",
                "where",
                &format!("ParentProcessId={pid} or ProcessId={pid}"),
                "get",
                "WorkingSetSize",
                "/value",
            ])
            .output();
        match out {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                let bytes: f64 = text
                    .lines()
                    .filter_map(|l| l.strip_prefix("WorkingSetSize="))
                    .filter_map(|v| v.trim().parse::<f64>().ok())
                    .sum();
                bytes / (1024.0 * 1024.0)
            }
            Err(_) => 0.0,
        }
    }
    #[cfg(not(windows))]
    {
        let mut cmd = std::process::Command::new("ps");
        crate::proc::hidden(&mut cmd);
        let out = cmd.args(["-o", "rss=", "-g", &pid.to_string()]).output();
        match out {
            Ok(o) => {
                let kb: f64 = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|l| l.trim().parse::<f64>().ok())
                    .sum();
                kb / 1024.0
            }
            Err(_) => 0.0,
        }
    }
}

/// One acceptance check against measured numbers. A perf run an operator cannot
/// judge ("cold 9.4s — good?") is a number dump, not a benchmark.
pub struct Verdict {
    pub metric: &'static str,
    pub value: f64,
    pub limit: f64,
    pub ok: bool,
}

/// Thresholds are deliberately generous desktop baselines: they catch a
/// regression (a 60s cold launch, a 1ms eval loop, GBs of RSS), not machine
/// noise. Raise them in one place here when a real host proves them wrong.
pub fn verdict(b: &Bench) -> Vec<Verdict> {
    if !b.ok {
        return vec![Verdict { metric: "launch", value: 0.0, limit: 0.0, ok: false }];
    }
    let rows = [
        ("cold_ms", b.cold_ms as f64, 15_000.0),
        ("warm_ms", b.warm_ms as f64, 8_000.0),
        ("eval_ms", b.eval_ms, 200.0),
        ("new_tab_ms", b.new_tab_ms as f64, 2_000.0),
        ("rss_mb", b.rss_mb, 2_048.0),
    ];
    rows.into_iter()
        .map(|(metric, value, limit)| Verdict { metric, value, limit, ok: value <= limit })
        .collect()
}

fn median(mut v: Vec<f64>) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let m = v.len() / 2;
    if v.len() % 2 == 0 {
        (v[m - 1] + v[m]) / 2.0
    } else {
        v[m]
    }
}

/// Launch twice and time the phases. The caller owns the profile and its data
/// dir; this only reads.
pub async fn run(p: &Profile, opts: &LaunchOptions, samples: usize) -> Bench {
    let mut b = Bench { samples, ..Default::default() };
    let samples = samples.clamp(3, 50);

    let t = now_ms();
    let mut s = match launch::launch(p, opts).await {
        Ok(s) => s,
        Err(e) => {
            b.note = e;
            return b;
        }
    };
    b.cold_ms = now_ms() - t;

    // eval latency: the steady-state cost the UI feels on every action.
    let mut lat = Vec::with_capacity(samples);
    for _ in 0..samples {
        let t = now_ms();
        let r = s.cdp.eval(Some(&s.page_session), "1+1").await;
        lat.push((now_ms() - t) as f64);
        if r.is_err() {
            b.note = "eval failed".into();
            break;
        }
    }
    b.eval_ms = median(lat);

    let t = now_ms();
    let _ = s
        .cdp
        .call(Some(&s.page_session), "Target.createTarget", serde_json::json!({ "url": "about:blank" }))
        .await;
    b.new_tab_ms = now_ms() - t;

    b.rss_mb = tree_rss_mb(s.child.id());
    crate::sessions::kill_tree(s.child.id());
    let _ = s.child.wait();
    // Drop the first handle before relaunching: the process-wide owner map
    // still holds this user-data dir, and launch would refuse "already running".
    drop(s);

    let t = now_ms();
    match launch::launch(p, opts).await {
        Ok(mut s2) => {
            b.warm_ms = now_ms() - t;
            crate::sessions::kill_tree(s2.child.id());
            let _ = s2.child.wait();
            drop(s2);
            b.ok = true;
        }
        Err(e) => b.note = e,
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Median is what the UI shows; an even count must not pick one side.
    #[test]
    fn median_handles_odd_and_even_counts() {
        assert_eq!(median(vec![5.0, 1.0, 3.0]), 3.0);
        assert_eq!(median(vec![4.0, 1.0, 3.0, 2.0]), 2.5);
        assert_eq!(median(vec![]), 0.0);
    }

    /// Every metric is judged; one over its limit fails only itself, and an
    /// unsuccessful run is one failed launch rather than "everything passed".
    #[test]
    fn verdict_judges_each_metric_against_its_limit() {
        let good = Bench {
            cold_ms: 4_000, warm_ms: 1_500, eval_ms: 12.0, new_tab_ms: 300, rss_mb: 420.0,
            samples: 5, ok: true, note: String::new(),
        };
        assert!(verdict(&good).iter().all(|v| v.ok), "{:?}", verdict(&good).iter().map(|v| v.metric).collect::<Vec<_>>());
        let slow = Bench { cold_ms: 60_000, ..good };
        let v = verdict(&slow);
        assert_eq!(v.iter().filter(|x| !x.ok).map(|x| x.metric).collect::<Vec<_>>(), vec!["cold_ms"]);
        let failed = Bench { ok: false, ..Bench::default() };
        assert_eq!(verdict(&failed).iter().filter(|x| !x.ok).count(), 1);
    }
}
