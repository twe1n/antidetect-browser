//! Smoke tests for the CLI parity commands on a throwaway data root. Nothing
//! here launches Chrome: template/schedule/totp run entirely on files.

use std::path::PathBuf;
use std::process::Command;

fn root(tag: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("test-tmp")
        .join(format!("cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn run(root: &PathBuf, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_antidetect"))
        .args(args)
        .env("ANTIDETECT_HOME", root)
        .output()
        .expect("spawn antidetect")
}

fn ok(root: &PathBuf, args: &[&str]) -> String {
    let out = run(root, args);
    assert!(
        out.status.success(),
        "{args:?} failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn template_cli_roundtrip() {
    let root = root("templates");
    ok(&root, &["template", "create", "-", "Shop", "--group", "G1", "--url", "https://example.com", "--tags", "a,b", "--field", "hw=6", "--field", "noise=none"]);
    let list = ok(&root, &["template", "list"]);
    assert!(list.contains("Shop") && list.contains("tpl-shop"), "{list}");

    // update in place keeps one template
    ok(&root, &["template", "create", "tpl-shop", "Shop 2", "--group=G2", "--field", "hw=6", "--field", "noise=none"]);
    let list = ok(&root, &["template", "list"]);
    assert!(list.contains("Shop 2") && list.matches("tpl-shop").count() == 1, "{list}");

    // profile from template gets the template fields (hw=6, noise off)
    let id = ok(&root, &["template", "from", "tpl-shop", "Buyer One"]);
    let id = id.trim();
    assert_eq!(id, "buyer-one", "created id: {id}");
    let show = ok(&root, &["show", id]);
    assert!(show.contains("\"hardware_concurrency\": 6"), "{show}");
    assert!(show.contains("\"name\": \"Buyer One\""), "{show}");

    // duplicate name is refused
    let dup = run(&root, &["template", "from", "tpl-shop", "Buyer One"]);
    assert!(!dup.status.success());
    assert!(String::from_utf8_lossy(&dup.stderr).contains("already exists"));

    ok(&root, &["template", "remove", "tpl-shop"]);
    let list = ok(&root, &["template", "list"]);
    assert!(list.contains("no templates"), "{list}");

    // bad field is rejected at save time
    let bad = run(&root, &["template", "create", "-", "Bad", "--field", "hw=0"]);
    assert!(!bad.status.success());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn schedule_cli_roundtrip() {
    let root = root("schedule");
    let out = ok(&root, &["schedule", "add", "launch", "p1", "p2", "--at", "+3600", "--repeat", "10"]);
    let task: serde_json::Value = serde_json::from_str(&out).unwrap();
    let id = task["id"].as_str().unwrap().to_string();
    // repeat below 60 s is clamped up, not rejected
    assert_eq!(task["repeat_secs"], 60, "{out}");
    assert_eq!(task["profiles"], serde_json::json!(["p1", "p2"]));

    let list = ok(&root, &["schedule", "list"]);
    assert!(list.contains(&id) && list.contains("p1,p2"), "{list}");

    // a due task with no browser profiles reports errors, is not silently lost:
    // one-shot is removed by take_due even when the launch fails.
    let due = ok(&root, &["schedule", "add", "launch", "ghost", "--at", "1"]);
    let due_id = serde_json::from_str::<serde_json::Value>(&due).unwrap()["id"].as_str().unwrap().to_string();
    let run_out = run(&root, &["schedule", "run"]);
    assert!(!run_out.status.success(), "missing profile should exit non-zero");
    let results: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(results[0]["profile"], "ghost");
    assert_eq!(results[0]["status"], "error");
    let list = ok(&root, &["schedule", "list"]);
    assert!(!list.contains(&due_id) && list.contains(&id), "{list}");

    // stop on a non-running profile with no DevToolsActivePort is an error
    let stop = ok(&root, &["schedule", "add", "stop", "ghost", "--at", "1"]);
    assert!(stop.contains("stop"));
    let run_out = run(&root, &["schedule", "run"]);
    assert!(!run_out.status.success());

    ok(&root, &["schedule", "remove", &id]);
    let list = ok(&root, &["schedule", "list"]);
    assert!(!list.contains(&id), "{list}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn totp_and_cookies_cli() {
    let root = root("totp");
    let created: serde_json::Value = serde_json::from_str(&ok(&root, &["create", "Totp User"])).unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    ok(&root, &["set", &id, "totp", "JBSWY3DPEHPK3PXP"]);
    let id = id.as_str();
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let code = ok(&root, &["totp", id]);
    let after = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let digits = code.split_whitespace().next().unwrap();
    assert_eq!(digits.len(), 6);
    assert!(digits.chars().all(|c| c.is_ascii_digit()), "{code}");
    assert!(code.contains("s left"), "{code}");
    // Must be the real TOTP for this secret at this moment, not just any 6 digits.
    let expected: Vec<String> = (before..=after)
        .filter_map(|t| antidetect_core::totp::code_at("JBSWY3DPEHPK3PXP", t, 6).ok())
        .collect();
    assert!(expected.iter().any(|e| e == digits), "code {digits}, expected one of {expected:?}");

    // profile without a secret: explicit error
    let plain: serde_json::Value = serde_json::from_str(&ok(&root, &["create", "No Totp"])).unwrap();
    let plain = plain["id"].as_str().unwrap().to_string();
    let out = run(&root, &["totp", &plain]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no TOTP secret"));

    // cookies need a running browser: a stopped profile fails with the reason
    let out = run(&root, &["cookies", "export", id, "nope.json"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not running"), "{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&root);
}
