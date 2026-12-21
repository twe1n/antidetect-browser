//! `antidetect` — create profiles offline, launch them with a spoofed
//! fingerprint, and dump what the page actually sees.

use antidetect_core::{engine_updater, fingerprint, launch, perf, privacy, profile, proxies, sessions, store};
use serde_json::json;
use std::path::PathBuf;

const USAGE: &str = "\
antidetect <command> [args]

Commands:
  template list                       list saved templates
  template create <id|-> <name> [--group G] [--url U] [--proxy-id P]
          [--tags a,b] [--note N] [--field k=v]...   save/update a template
  template from <id> <name>           create a profile from a template
  template remove <id>                delete a template
  schedule list                       list scheduled launch/stop tasks (with due flag)
  schedule add <launch|stop> <id...> --at <unix|+secs> [--repeat N]
                                      add a task (repeat 0 = once, min 60 s)
  schedule remove <id>                delete a task
  schedule run                        fire due tasks (launch waits for its browsers)
  totp <id>                           current 6-digit TOTP code + seconds_left
  cookies export <id> <file>          dump the running profile's cookies to JSON
  cookies import <id> <file>          load cookies JSON into the running profile
  create <name> [--proxy URL]         create a deterministic profile
  list                                list profiles
  show <id>                           print one profile as JSON
  set <id> <field> <value>            edit one field (proxy|start_url|timezone)
  live <id> [--headless] [--window-position=X,Y]   launch a profile's browser
  logs <id> [--tail N]                last N lines of the profile's launch journal (default 40)
  fingerprint <id> [--headless]       launch, read back what the page sees, print JSON
  verify <id> [--headless]            launch and check the fingerprint survives reload
  privacy <id> [--headless]           launch and run the privacy self-check
  perf <id> [samples]                 measure cold/warm launch, CDP latency, memory
  eval <id> <file.js>                 launch, evaluate a JS file in the page, print the result
  proxy list                          list saved proxies (password redacted)
  proxy check <id>                    exit IP + latency through a saved proxy
  proxy add <input> [label]           add a saved proxy (host:port:user:pass or URL)
  proxy edit <id> <input> [label]     replace a saved proxy, keeping its check when the endpoint is unchanged
  proxy delete <id>                   delete a saved proxy and detach it from every profile
  proxy assign-geo <country> <id...>  assign checked proxies in a country (\"\" = any) and align clock/locale
  remove <id>                         delete profile and its browser data
  extension list <id>                 list a profile's extensions
  extension add <id> <path>           install an unpacked extension (directory)
  extension add-group <group> <path>  install the extension into every profile in a group
  extension remove <id> <name>        uninstall by slug or manifest name
  engine-check [--update]             show current vs available engine; install with --update
  import <file>                       import profiles/proxies from a CSV/JSON export
  ws <id>                             print the CDP WebSocket of a running profile (Puppeteer/Selenium)
  export <file> [--secrets]           export profiles/proxies as a portable bundle (credentials stripped unless --secrets)
  import-bundle <file>                import a portable bundle (existing ids are kept)
  import-dolphin <path>               import a real Dolphin profile (.datadir.zip, extracted folder or user-data dir)
  backup <file>                       write a JSON backup of profiles/proxies/templates/schedule/settings
  backup --verify <file>              validate a backup (structure, versions, conflicts) without writing
  restore <file> [--overwrite]        restore a backup (existing profiles kept unless --overwrite)
  launch-group <group> [--limit N]    launch every profile in a group, N at a time (default 4)
          [--headless] [--tile] [--allow-dead-proxy]
  vault status                        show whether the data dir is sealed with a master password
  vault enable                        seal the data dir with ANTIDETECT_MASTER_PASSWORD (AES-256-GCM)
  vault disable                       re-seal with the OS keystore (DPAPI) and drop the master password

Any launch command also accepts --allow-dead-proxy: start even when the
profile's proxy does not answer (without it such a launch is refused).

Env:
  ANTIDETECT_HOME    data root (default: %APPDATA%\\antidetect)
  ANTIDETECT_CHROME  browser executable override
  ANTIDETECT_MASTER_PASSWORD  master password for vault enable/disable and sealed launches
";

fn root() -> PathBuf {
    antidetect_core::data_root()
}

pub fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return;
    }
    if let Err(e) = run(&args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let root = root();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;

    match args[0].as_str() {
        "doctor" => {
            if args.get(1).map(String::as_str) == Some("--fix") {
                let removed = antidetect_core::doctor::fix_orphans(&root);
                antidetect_core::audit::record(&root, "doctor", "", "ok", &format!("removed orphans: {removed:?}"));
                println!("{}", serde_json::to_string_pretty(&json!({ "removed": removed })).map_err(|e| e.to_string())?);
            } else {
                let d = antidetect_core::doctor::check(&root);
                println!("{}", serde_json::to_string_pretty(&d).map_err(|e| e.to_string())?);
            }
        }
        "audit" => {
            let mut kind = None;
            let mut status = None;
            let mut profile = None;
            let mut limit = 50usize;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--kind" => {
                        kind = Some(args.get(i + 1).cloned().ok_or("--kind needs a value")?);
                        i += 2;
                    }
                    "--status" => {
                        status = Some(args.get(i + 1).cloned().ok_or("--status needs a value")?);
                        i += 2;
                    }
                    "--profile" => {
                        profile = Some(args.get(i + 1).cloned().ok_or("--profile needs a value")?);
                        i += 2;
                    }
                    "--limit" => {
                        let v = args.get(i + 1).ok_or("--limit needs a value")?;
                        limit = v.parse().map_err(|_| format!("--limit expects a number, got {v:?}"))?;
                        i += 2;
                    }
                    other => return Err(format!("unknown audit flag: {other}")),
                }
            }
            let events = antidetect_core::audit::query(&root, kind.as_deref(), status.as_deref(), profile.as_deref(), limit);
            for e in events {
                let at = format_ts(e.at);
                println!("{at}  {:<14} {:<6} {:<10} {}", e.kind, e.status, e.profile, e.detail);
            }
        }
        "tile" => {
            let cascade = args.iter().any(|a| a == "--cascade");
            let live = sessions::Manager::new(root.clone());
            let v = rt.block_on(antidetect_core::sessions::tile_all(&root, &live, cascade))?;
            let ok = v["tiled"].as_u64().unwrap_or(0);
            let failed = v["failed"].as_array().cloned().unwrap_or_default();
            println!("{} {ok} of {} windows", if cascade { "cascaded" } else { "tiled" }, ok as usize + failed.len());
            for f in &failed {
                eprintln!("  failed: {}: {}", f["id"].as_str().unwrap_or("?"), f["error"].as_str().unwrap_or("?"));
            }
            if ok == 0 {
                std::process::exit(2);
            }
        }
        "template" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            match sub {
                "list" => {
                    let all = antidetect_core::templates::list(&root);
                    if all.is_empty() {
                        println!("no templates yet — save one from the drawer or: antidetect template create - <name>");
                    }
                    for t in all {
                        println!("{:<18} {:<24} {:<12} {}", t.id, t.name, t.group, t.start_url);
                    }
                }
                "create" => {
                    let id = args.get(2).ok_or("template create needs an id (use - for a new one)")?;
                    let name = args.get(3).ok_or("template create needs a name")?;
                    let mut tpl = antidetect_core::templates::Template {
                        id: if id == "-" { String::new() } else { id.clone() },
                        name: name.clone(),
                        group: String::new(),
                        tags: Vec::new(),
                        note: String::new(),
                        start_url: String::new(),
                        proxy_id: String::new(),
                        fields: std::collections::BTreeMap::new(),
                    };
                    let mut i = 4;
                    while i < args.len() {
                        let flag = &args[i];
                        let (key, val) = if let Some((k, v)) = flag.split_once('=') {
                            (k, v.to_string())
                        } else if flag.starts_with("--") {
                            i += 1;
                            (flag.as_str(), args.get(i).ok_or(format!("{flag} needs a value"))?.clone())
                        } else {
                            return Err(format!("unknown template create flag: {flag}"));
                        };
                        match key {
                            "--group" => tpl.group = val,
                            "--url" => tpl.start_url = val,
                            "--proxy-id" => tpl.proxy_id = val,
                            "--note" => tpl.note = val,
                            "--tags" => tpl.tags = val.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
                            "--field" => {
                                let (k, v) = val.split_once('=').ok_or("--field expects key=value")?;
                                tpl.fields.insert(k.to_string(), v.to_string());
                            }
                            other => return Err(format!("unknown template create flag: {other}")),
                        }
                        i += 1;
                    }
                    let t = antidetect_core::templates::upsert(&root, tpl)?;
                    antidetect_core::audit::record(&root, "template_save", &t.id, "ok", &t.name);
                    println!("{}", serde_json::to_string_pretty(&t).map_err(|e| e.to_string())?);
                }
                "remove" | "rm" => {
                    let id = args.get(2).ok_or("template remove needs an id")?;
                    antidetect_core::templates::remove(&root, id)?;
                    antidetect_core::audit::record(&root, "template_remove", id, "ok", "");
                    println!("removed {id}");
                }
                "from" => {
                    let id = args.get(2).ok_or("template from needs a template id")?;
                    let name = args.get(3).ok_or("template from needs a profile name")?;
                    let p = antidetect_core::templates::create_saved(&root, id, name)?;
                    println!("{}", p.id);
                }
                other => return Err(format!("unknown template subcommand: {other} (list|create|remove|from)")),
            }
        }
        "schedule" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            match sub {
                "list" => {
                    let v = antidetect_core::schedule::to_json(&root, proxies::now());
                    let tasks = v.get("tasks").and_then(serde_json::Value::as_array).cloned().unwrap_or_default();
                    if tasks.is_empty() { println!("no scheduled tasks"); }
                    for t in tasks {
                        let at = t["at"].as_u64().unwrap_or(0);
                        let repeat = t["repeat_secs"].as_u64().unwrap_or(0);
                        let due = t.get("due").and_then(serde_json::Value::as_bool).unwrap_or(false);
                        let profiles = t["profiles"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                        println!(
                            "{:<16} {:<7} {:<12} {:<4} {:<28} {}",
                            t["id"].as_str().unwrap_or("?"),
                            t["action"].as_str().unwrap_or("?"),
                            format_ts(at),
                            profiles,
                            if repeat == 0 { "once".to_string() } else { format!("every {repeat}s") },
                            if due { "DUE" } else { "" },
                        );
                    }
                }
                "add" => {
                    let action = args.get(2).ok_or("schedule add needs an action (launch|stop)")?;
                    if action != "launch" && action != "stop" {
                        return Err("action must be launch or stop".into());
                    }
                    let mut at: Option<u64> = None;
                    let mut repeat: u64 = 0;
                    let mut profiles = Vec::new();
                    let mut i = 3;
                    while i < args.len() {
                        let a = &args[i];
                        if let Some(v) = a.strip_prefix("--at=") {
                            at = Some(parse_time(v)?);
                        } else if a == "--at" {
                            i += 1;
                            let v = args.get(i).ok_or("--at needs a value")?;
                            at = Some(parse_time(v)?);
                        } else if let Some(v) = a.strip_prefix("--repeat=") {
                            repeat = v.parse().map_err(|_| format!("bad --repeat: {v}"))?;
                        } else if a == "--repeat" {
                            i += 1;
                            let v = args.get(i).ok_or("--repeat needs a value")?;
                            repeat = v.parse().map_err(|_| format!("bad --repeat: {v}"))?;
                        } else if a.starts_with("--") {
                            return Err(format!("unknown schedule add flag: {a}"));
                        } else {
                            profiles.push(a.clone());
                        }
                        i += 1;
                    }
                    if profiles.is_empty() {
                        return Err("schedule add needs at least one profile id".into());
                    }
                    let at = at.ok_or("schedule add needs --at <unix|+secs>")?;
                    let t = antidetect_core::schedule::add(&root, action, profiles, at, repeat)?;
                    println!("{}", serde_json::to_string_pretty(&t).map_err(|e| e.to_string())?);
                }
                "remove" | "rm" => {
                    let id = args.get(2).ok_or("schedule remove needs a task id (see: schedule list)")?;
                    antidetect_core::schedule::remove(&root, id)?;
                    println!("removed {id}");
                }
                "run" => {
                    let live = sessions::Manager::new(root.clone());
                    let (results, launched) = rt.block_on(antidetect_core::schedule::run_due(&root, &live, allow_dead_proxy(args)));
                    if results.is_empty() { println!("no tasks due"); }
                    println!("{}", serde_json::to_string_pretty(&results).map_err(|e| e.to_string())?);
                    // The monitor thread that seals profile data on exit lives in
                    // this process: stay alive until the launched browsers are gone.
                    while launched.iter().any(|&pid| sessions::process_alive(pid)) {
                        std::thread::sleep(std::time::Duration::from_millis(300));
                    }
                    if results.iter().any(|r| r["status"] == "error") {
                        std::process::exit(2);
                    }
                }
                other => return Err(format!("unknown schedule subcommand: {other} (list|add|remove|run)")),
            }
        }
        "totp" => {
            let id = args.get(1).ok_or("totp needs a profile id")?;
            let p = store::load(&root, id)?;
            if p.totp_secret.is_empty() {
                return Err(format!("profile {id} has no TOTP secret — set one: antidetect set {id} totp <secret|none>"));
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let code = antidetect_core::totp::code_at(&p.totp_secret, now, 6)?;
            println!("{code} ({}s left)", antidetect_core::totp::seconds_left(now));
        }
        "cookies" => {
            let sub = args.get(1).map(String::as_str).ok_or("cookies needs export|import")?;
            if sub != "export" && sub != "import" {
                return Err(format!("unknown cookies subcommand: {sub} (export|import)"));
            }
            let id = args.get(2).ok_or("cookies needs a profile id")?;
            let path = args.get(3).ok_or("cookies needs a file path")?;
            let port = sessions::live_port_of(&root, id).ok_or_else(|| format!("{id} is not running — cookies live in the browser, launch it first"))?;
            match sub {
                "export" => {
                    let (v, truncated) = rt.block_on(sessions::export_cookies(port))?;
                    let text = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?;
                    antidetect_core::store::write_atomic(std::path::Path::new(path), text.as_bytes())
                        .map_err(|e| format!("{path}: {e}"))?;
                    let n = v.as_array().map(|a| a.len()).unwrap_or(0);
                    let note = if truncated { format!(" (capped at {})", sessions::MAX_COOKIE_EXPORT) } else { String::new() };
                    antidetect_core::audit::record(&root, "cookie_export", id, "ok", &format!("{n} cookies → {path}{note}"));
                    println!("exported {n} cookies to {path}{note}");
                }
                "import" => {
                    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
                    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("not cookies JSON: {e}"))?;
                    let arr = v
                        .get("cookies")
                        .and_then(serde_json::Value::as_array)
                        .cloned()
                        .or_else(|| v.as_array().cloned())
                        .ok_or("expected a cookie array")?;
                    let n = rt.block_on(sessions::import_cookies(port, &arr))?;
                    antidetect_core::audit::record(&root, "cookie_import", id, "ok", &format!("{n} cookies ← {path}"));
                    println!("imported {n} cookies from {path}");
                }
                other => return Err(format!("unknown cookies subcommand: {other} (export|import)")),
            }
        }
        "create" => {
            let name = args.get(1).ok_or("create needs a name")?;
            let mut p = profile::Profile::generate(name, &chrome_version_hint());
            // Same guard as the GUI: a reused id would inherit the first
            // profile's cookies/fingerprint instead of creating a new identity.
            if store::taken(&root, &p.id) {
                return Err(format!("a profile with id \"{}\" already exists \u{2014} pick another name", p.id));
            }
            if let Some(i) = args.iter().position(|a| a == "--proxy") {
                let url = args.get(i + 1).ok_or("--proxy needs a URL")?;
                // Validate and normalise through the one field setter the GUI
                // uses: an unparseable URL would otherwise launch direct.
                p.apply_field("proxy", url)?;
            }
            store::create_new(&root, &p)?;
            antidetect_core::audit::record(&root, "create", &p.id, "ok", name);
            println!("{}", serde_json::to_string_pretty(&p.redacted_json()).map_err(|e| e.to_string())?);
        }
        "list" => {
            let ps = store::list(&root);
            if ps.is_empty() {
                println!("no profiles yet — run: antidetect create alpha");
            }
            for p in ps {
                println!(
                    "{:<16} {:<28} {:?} {} {}x{}",
                    p.id, p.name, p.proxy.map(|x| x.to_string()), p.timezone, p.screen.width, p.screen.height
                );
            }
            for (id, err) in store::broken(&root) {
                println!("{:<16} [broken] {err}", id);
            }
        }
        "show" => {
            let id = args.get(1).ok_or("show needs an id")?;
            let p = store::load(&root, id)?;
            println!("{}", serde_json::to_string_pretty(&p.redacted_json()).map_err(|e| e.to_string())?);
        }
        "set" => {
            let id = args.get(1).ok_or("set needs an id")?;
            let field = args.get(2).ok_or("set needs a field")?;
            let value = args.get(3).ok_or("set needs a value")?;
            store::update(&root, id, |p| {
                let before = (p.proxy_id.clone(), p.proxy.as_ref().map(|x| x.url.clone()));
                p.apply_field(field, value)?;
                if (field == "proxy" || field == "proxy_id" || field == "timezone")
                    && (p.proxy_id.clone(), p.proxy.as_ref().map(|x| x.url.clone())) != before
                {
                    // Same as the GUI: a changed exit re-aligns the clock and locale
                    // to what that proxy's check measured.
                    proxies::align_geo(&root, p);
                }
                Ok(())
            })?;
            antidetect_core::audit::record(&root, "update", id, "ok", &format!("{field} edited"));
            println!("updated {id}");
        }
        "remove" => {
            let id = args.get(1).ok_or("remove needs an id")?;
            // A running browser (this process or another) still holds the
            // profile folder; stop and seal it before deleting its data. The
            // launching marker catches a browser that has not opened its port
            // yet, which live_port_of cannot see.
            sessions::Manager::new(root.clone()).refuse_if_launching(id)?;
            if sessions::live_port_of(&root, id).is_some() {
                rt.block_on(sessions::stop_any(&root, None, id))?;
            }
            store::remove(&root, id)?;
            antidetect_core::audit::record(&root, "remove", id, "ok", "");
            println!("removed {id}");
        }
        "logs" => {
            let id = args.get(1).ok_or("logs needs an id")?;
            let n = match args.iter().position(|a| a == "--tail") {
                Some(i) => args.get(i + 1).ok_or("--tail needs a number")?.parse::<usize>().map_err(|e| e.to_string())?,
                None => 40,
            }
            .clamp(1, 500);
            println!("{}", launch::read_launch_log(&root, id, n)?);
        }
        "live" => {
            let id = args.get(1).ok_or("live needs an id")?;
            let p = store::load(&root, id)?;
            let headless = args.iter().any(|a| a == "--headless");
            let opts = launch_opts(&root, headless, allow_dead_proxy(args), window_position(args))?;
            let mut s = rt.block_on(launch::launch(&p, &opts))?;
            println!("profile {} on CDP port {}", p.id, s.port);
            rt.block_on(async {
                while s.is_running() {
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
            });
        }
        "fingerprint" | "verify" => {
            let id = args.get(1).ok_or("needs an id")?;
            let p = store::load(&root, id)?;
            let verify = args[0] == "verify";
            let headless = args.iter().any(|a| a == "--headless") || verify;
            let opts = launch_opts(&root, headless, allow_dead_proxy(args), window_position(args))?;
            let report = rt.block_on(async move {
                let mut s = launch::launch(&p, &opts).await?;
                let outcome = async {
                    let first = s.cdp.eval(Some(&s.page_session), fingerprint::REPORT_JS).await?;
                    if verify {
                        s.cdp
                            .call(Some(&s.page_session), "Page.reload", serde_json::json!({}))
                            .await?;
                        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                        let second = s.cdp.eval(Some(&s.page_session), fingerprint::REPORT_JS).await?;
                        Ok::<_, String>(serde_json::json!({ "first": first, "second": second, "stable": first == second }))
                    } else {
                        Ok(serde_json::json!({ "report": first }))
                    }
                }
                .await;
                // Always stop the browser before returning, even on error: the
                // Session drop seals the profile and must not race a live Chrome.
                antidetect_core::sessions::kill_tree(s.child.id());
                let _ = s.child.wait();
                outcome
            })?;
            println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
        }
        "privacy" => {
            let id = args.get(1).ok_or("needs an id")?;
            let p = store::load(&root, id)?;
            let headless = args.iter().any(|a| a == "--headless");
            let opts = launch_opts(&root, headless, allow_dead_proxy(args), window_position(args))?;
            let expected = antidetect_core::proxies::expected_exit(&root, &p);
            let rows = rt.block_on(privacy::run(&p, opts, expected))?;
            for r in &rows {
                println!("{:<8} {:<18} {}", r.status.to_uppercase(), r.id, r.detail);
            }
            let t = privacy::tally(&rows);
            println!();
            println!(
                "pass {} · warn {} · fail {}",
                t["pass"].as_u64().unwrap_or(0),
                t["warn"].as_u64().unwrap_or(0),
                t["fail"].as_u64().unwrap_or(0)
            );
            if t["fail"].as_u64().unwrap_or(0) > 0 {
                std::process::exit(2);
            }
        }
        "perf" => {
            let id = args.get(1).ok_or("needs an id")?;
            let p = store::load(&root, id)?;
            let samples = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);
            let opts = launch_opts(&root, true, allow_dead_proxy(args), window_position(args))?;
            let b = rt.block_on(perf::run(&p, &opts, samples));
            let verdicts = perf::verdict(&b);
            println!("{}", serde_json::to_string_pretty(&b).map_err(|e| e.to_string())?);
            for v in &verdicts {
                println!(
                    "{:<4} {:<12} {:>10.1}  (limit {:.1})",
                    if v.ok { "OK" } else { "SLOW" },
                    v.metric,
                    v.value,
                    v.limit
                );
            }
            if verdicts.iter().any(|v| !v.ok) {
                std::process::exit(2);
            }
        }
        "eval" => {
            let id = args.get(1).ok_or("eval needs an id")?;
            let script_path = args.get(2).ok_or("eval needs a .js file")?;
            let js = std::fs::read_to_string(script_path).map_err(|e| format!("{script_path}: {e}"))?;
            let p = store::load(&root, id)?;
            let headless = args.iter().any(|a| a == "--headless");
            let opts = launch_opts(&root, headless, allow_dead_proxy(args), window_position(args))?;
            let out = rt.block_on(async move {
                let mut s = launch::launch(&p, &opts).await?;
                let v = s.cdp.eval(Some(&s.page_session), &js).await;
                // Kill the whole tree and wait so Drop seals after Chrome is
                // really gone (same as fingerprint/verify).
                sessions::kill_tree(s.child.id());
                let _ = s.child.wait();
                v
            })?;
            println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
        }
        "import" => {
            let path = args.get(1).ok_or("import needs a file path")?;
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            let report = antidetect_core::importer::import_text(&root, &text);
            antidetect_core::audit::record(
                &root,
                "import",
                "",
                "ok",
                &format!("{} added, {} skipped", report.profiles_added + report.proxies_added, report.profiles_skipped + report.proxies_skipped),
            );
            println!("{}", serde_json::to_string_pretty(&report.to_json()).map_err(|e| e.to_string())?);
        }
        "ws" => {
            let id = args.get(1).ok_or("ws needs an id")?;
            // The profile must be running: reuse the port Chrome wrote to its
            // DevToolsActivePort file, which survives across CLI invocations.
            let p = store::load(&root, id)?;
            let port_file = p.user_data_dir(&root).join("DevToolsActivePort");
            // live_port_of reads the port file AND remembers the browser's ws
            // URL in this process; browser_ws alone would not find the map entry.
            let port = sessions::live_port_of(&root, id)
                .ok_or_else(|| format!("{id} is not running (no live {})", port_file.display()))?;
            let ws = rt.block_on(antidetect_core::sessions::browser_ws(port))?;
            println!("{ws}");
        }
        "export" => {
            let path = args.get(1).ok_or("export needs a file path")?;
            let secrets = args.iter().any(|a| a == "--secrets");
            let out = antidetect_core::bundle::export(&root, Some(std::path::PathBuf::from(path)), secrets)?;
            antidetect_core::audit::record(&root, "export", "", "ok", &out);
            println!("{out}");
        }
        "import-dolphin" => {
            let path = args.get(1).ok_or("import-dolphin needs a .datadir.zip, profile folder or user-data folder")?;
            let r = antidetect_core::dolphin_import::import_path(&root, std::path::Path::new(path))?;
            println!("{}", serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?);
        }
        "import-bundle" => {
            let path = args.get(1).ok_or("import-bundle needs a file path")?;
            let r = antidetect_core::bundle::import(&root, std::path::Path::new(path))?;
            antidetect_core::audit::record(&root, "import", "", "ok", &format!("{} added, {} skipped", r["added"], r["skipped"]));
            println!("{}", serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?);
        }
        "backup" => {
            let verify = args.get(1).map(String::as_str) == Some("--verify");
            let path = args.get(if verify { 2 } else { 1 }).ok_or("backup needs a file path")?;
            let info = if verify {
                antidetect_core::backup::verify(&root, std::path::Path::new(path))?
            } else {
                antidetect_core::backup::create(&root, std::path::Path::new(path))?
            };
            println!("{}", serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?);
            if verify && info.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
                std::process::exit(2);
            }
        }
        "vault" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("status");
            let out = match sub {
                "status" => serde_json::json!({
                    "master_password": antidetect_core::vault::master_enabled(&root),
                    "os_keystore": cfg!(windows),
                }),
                "enable" | "disable" => {
                    let pw = std::env::var(antidetect_core::vault::MASTER_ENV).map_err(|_| {
                        format!("set {} before vault {sub}", antidetect_core::vault::MASTER_ENV)
                    })?;
                    proxies::refuse_if_live(&root, "changing the master password")?;
                    if sub == "enable" {
                        antidetect_core::vault::master_enable(&root, &pw)?
                    } else {
                        antidetect_core::vault::master_disable(&root, &pw)?
                    }
                }
                other => return Err(format!("unknown vault subcommand: {other} (use status|enable|disable)")),
            };
            println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
        }
        "launch-group" => {
            let group = args.get(1).ok_or("launch-group needs a group name")?;
            let limit = match args.iter().position(|a| a == "--limit") {
                Some(i) => {
                    let v = args.get(i + 1).ok_or("--limit needs a value")?;
                    v.parse::<usize>()
                        .map_err(|_| format!("--limit expects a number, got {v:?}"))?
                        .clamp(1, 8)
                }
                None => 4,
            };
            let headless = args.iter().any(|a| a == "--headless");
            let tile = args.iter().any(|a| a == "--tile");
            let allow = allow_dead_proxy(args);
            let all = store::list(&root);
            let setting = antidetect_core::settings::load(&root);
            // The CLI has no shared live registry with the GUI: cross-process
            // truth is each profile's DevToolsActivePort. Skip profiles already
            // running and count them against max_concurrent.
            let live = antidetect_core::sessions::live_ids(&root);
            let group_total = all.iter().filter(|p| p.group == *group).count();
            let group_live = all.iter().filter(|p| p.group == *group && live.contains(&p.id)).count();
            if group_total > 0 && group_live == group_total {
                return Err(format!("all profiles in group \"{group}\" are already running"));
            }
            let pending: Vec<_> = all.into_iter().filter(|p| !live.contains(&p.id)).collect();
            let slots = if setting.max_concurrent > 0 {
                setting.max_concurrent.saturating_sub(live.len())
            } else {
                0
            };
            let ids = antidetect_core::sessions::group_plan(&pending, group, slots)?;
            let total = ids.len();
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(limit));
            let root2 = root.clone();
            let (mut sessions, started, failed) = rt.block_on(async move {
                let mut tasks = Vec::new();
                for id in ids {
                    let root = root2.clone();
                    let sem = sem.clone();
                    let opts = launch_opts(&root, headless, allow, None);
                    tasks.push(tokio::spawn(async move {
                        let _permit = match sem.acquire_owned().await {
                            Ok(p) => p,
                            Err(e) => return (id, Err(e.to_string())),
                        };
                        let opts = match opts {
                            Ok(o) => o,
                            Err(e) => return (id, Err(e)),
                        };
                        let p = match store::load(&root, &id) {
                            Ok(p) => p,
                            Err(e) => return (id.clone(), Err(e)),
                        };
                        match launch::launch(&p, &opts).await {
                            Ok(live) => (id, Ok(live)),
                            Err(e) => (id, Err(e)),
                        }
                    }));
                }
                let mut sessions: Vec<launch::Session> = Vec::new();
                let mut started: Vec<serde_json::Value> = Vec::new();
                let mut failed: Vec<serde_json::Value> = Vec::new();
                for t in tasks {
                    match t.await {
                        Ok((id, Ok(live))) => {
                            started.push(json!({"id": id, "pid": live.child.id(), "port": live.port}));
                            sessions.push(live);
                        }
                        Ok((id, Err(e))) => failed.push(json!({"id": id, "error": e})),
                        Err(e) => failed.push(json!({"id": "", "error": e.to_string()})),
                    }
                }
                (sessions, started, failed)
            });
            let status = if failed.is_empty() { "ok" } else { "fail" };
            let detail = format!("group {group}: {}/{} started, limit {limit}", started.len(), total);
            antidetect_core::audit::record(&root, "launch_group", group, status, &detail);
            println!("{}", serde_json::to_string_pretty(&json!({
                "group": group, "started": started, "failed": failed
            })).map_err(|e| e.to_string())?);
            if tile {
                // Only the windows we just started and that are visible: a
                // headless session has no window to move.
                let ports: Vec<u16> = if headless {
                    Vec::new()
                } else {
                    started.iter().filter_map(|v| v["port"].as_u64().map(|p| p as u16)).collect()
                };
                if !ports.is_empty() {
                    let area = antidetect_core::sessions::work_area();
                    let results = rt.block_on(antidetect_core::sessions::cascade_windows(&ports, area));
                    let ok = results.iter().filter(|r| r.is_ok()).count();
                    let errors: Vec<String> = results.iter().filter_map(|r| r.as_ref().err().cloned()).collect();
                    let status = if errors.is_empty() { "ok" } else { "fail" };
                    antidetect_core::audit::record(
                        &root,
                        "tile",
                        group,
                        status,
                        &format!("{ok} cascade windows{}", if errors.is_empty() { String::new() } else { format!(", {} failed", errors.len()) }),
                    );
                    if !errors.is_empty() {
                        eprintln!("cascade: {} of {} windows failed: {}", errors.len(), ports.len(), errors.join("; "));
                    }
                }
            }
            // Keep the Sessions alive while their browsers run: dropping one
            // seals its data dir, which must not happen under a live Chrome.
            rt.block_on(async {
                loop {
                    if !sessions.iter_mut().any(|s| s.is_running()) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                }
            });
            let _ = &mut sessions;
            if !failed.is_empty() {
                std::process::exit(2);
            }
        }
        "restore" => {
            let path = args.get(1).ok_or("restore needs a file path")?;
            let overwrite = args.iter().any(|a| a == "--overwrite");
            proxies::refuse_if_live(&root, "restoring a backup")?;
            let r = antidetect_core::backup::restore(&root, std::path::Path::new(path), overwrite)?;
            println!("{}", serde_json::to_string_pretty(&r).map_err(|e| e.to_string())?);
        }
        "engine-check" => {
            let update = args.iter().any(|a| a == "--update");
            // Printed before the network call: it is what the operator compares
            // the answer against, and it must show even when the feed is down.
            let current = antidetect_core::chrome_version_hint(&root);
            println!("current  {current}");
            match rt.block_on(engine_updater::check_and_update(&root, update)) {
                Ok(Some(v)) if update => println!("updated  {v} — the next launch uses it"),
                Ok(Some(v)) => println!("available {v} — run again with --update to install"),
                Ok(None) => println!("up to date"),
                Err(e) => return Err(e),
            }
        }
        "extension" => {
            let sub = args.get(1).ok_or("extension needs a subcommand (list|add|remove)")?;
            let id = args.get(2).ok_or("extension needs a profile id")?;
            match sub.as_str() {
                "list" => {
                    let all = antidetect_core::extensions::list(&root, id)?;
                    if all.is_empty() {
                        println!("no extensions on {id} — run: antidetect extension add {id} <dir>");
                    }
                    for x in all {
                        println!("{:<24} {:<10} {}", x.slug, x.version, x.name);
                    }
                }
                "add" => {
                    let path = args.get(3).ok_or("extension add needs a path")?;
                    let x = antidetect_core::extensions::add(&root, id, path)?;
                    antidetect_core::audit::record(&root, "extension_add", id, "ok", &format!("{} {}", x.slug, x.name));
                    println!("added {} ({}) to {id}", x.name, x.slug);
                }
                "add-group" => {
                    // `antidetect extension add-group <group> <path>`: the 3rd
                    // arg is a group name, not a profile id.
                    let path = args.get(3).ok_or("extension add-group needs a path")?;
                    let r = antidetect_core::extensions::add_group(&root, id, path)?;
                    let ok = r.iter().filter(|x| x.ok).count();
                    for x in &r {
                        match (&x.extension, &x.error) {
                            (Some(e), _) => println!("ok    {} {}", x.profile, e.name),
                            (_, Some(e)) => println!("fail  {} {e}", x.profile),
                            _ => {}
                        }
                    }
                    antidetect_core::audit::record(&root, "extension_add_group", id, "ok", &format!("{ok}/{} profiles", r.len()));
                    println!("applied to {ok}/{} profiles in group {id}", r.len());
                }
                "remove" => {
                    let name = args.get(3).ok_or("extension remove needs a slug or name")?;
                    antidetect_core::extensions::remove(&root, id, name)?;
                    antidetect_core::audit::record(&root, "extension_remove", id, "ok", name);
                    println!("removed {name} from {id}");
                }
                other => return Err(format!("unknown extension subcommand: {other} (list|add|remove)")),
            }
        }
        "proxy" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("list");
            match sub {
                "list" => {
                    let all = proxies::list(&root);
                    if all.is_empty() {
                        println!("no proxies yet — run: antidetect proxy add host:port:user:pass");
                    }
                    for x in all {
                        let c = &x.check;
                        let status = match c.status.as_str() {
                            "ok" => format!("ok · {} · {} ms", c.ip.clone().unwrap_or("?".into()), c.latency_ms.unwrap_or(0)),
                            "fail" => format!(
                                "fail{} · {}",
                                if c.suspected_dead() { format!(" (x{})", c.fail_count) } else { String::new() },
                                c.error.clone().unwrap_or_default()
                            ),
                            _ => "unchecked".into(),
                        };
                        println!("{:<14} {:<28} {}", x.id, x.redacted(), status);
                    }
                }
                "check" => {
                    let id = args.get(2).ok_or("proxy check needs an id (see: proxy list)")?;
                    let check = rt.block_on(proxies::check_one(&root, id))?;
                    println!("{}", serde_json::to_string_pretty(&check).map_err(|e| e.to_string())?);
                    // Exit non-zero on failure so scripts can branch on it.
                    if check.status != "ok" {
                        std::process::exit(2);
                    }
                }
                "add" => {
                    let input = args.get(2).ok_or("proxy add needs a proxy string")?;
                    let spec = proxies::add(&root, input, args.get(3).map(String::as_str).unwrap_or(""), "")?;
                    println!("added {} ({})", spec.redacted(), spec.id);
                }
                "edit" => {
                    let id = args.get(2).ok_or("proxy edit needs an id (see: proxy list)")?;
                    let input = args.get(3).ok_or("proxy edit needs a proxy string")?;
                    let label = args.get(4).map(String::as_str);
                    let spec = proxies::edit(&root, id, input, label, None)?;
                    println!("edited {} ({})", spec.redacted(), spec.id);
                }
                "delete" => {
                    let id = args.get(2).ok_or("proxy delete needs an id (see: proxy list)")?;
                    let detached = proxies::remove_detaching(&root, id)?;
                    antidetect_core::audit::record(&root, "proxy_delete", id, "ok", &format!("detached {detached} profiles"));
                    println!("deleted {id} (detached {detached} profile(s))");
                }
                "assign-geo" => {
                    // `proxy assign-geo <country> <id...>`: country "" = any checked exit.
                    let country = args.get(2).ok_or("proxy assign-geo needs a country code (use \"\" for any)")?;
                    let ids = &args[3..];
                    if ids.is_empty() {
                        return Err("proxy assign-geo needs at least one profile id".into());
                    }
                    let done = proxies::assign_by_geo(&root, ids, country)?;
                    for (id, px, cc) in &done {
                        println!("{id} -> {px} ({})", cc.clone().unwrap_or_else(|| "?".into()));
                    }
                    antidetect_core::audit::record(&root, "geo_assign", "", "ok", &format!("{} profiles → {}", done.len(), done[0].1));
                    println!("assigned {} profile(s)", done.len());
                }
                "rotate" => {
                    let group = args.get(2).ok_or("proxy rotate needs a group name")?;
                    let moved = proxies::rotate_group(&root, group)?;
                    let pool = proxies::pool_for_geo(&root, "", &store::list(&root));
                    println!("rotated {} profile(s) in \"{group}\" across {} checked proxies", moved.len(), pool.len());
                }
                other => return Err(format!("unknown proxy subcommand: {other} (list|check|add|edit|delete|assign-geo|rotate)")),
            }
        }
        other => return Err(format!("unknown command: {other}\n\n{USAGE}")),
    }
    Ok(())
}

/// `--at`: unix seconds or `+seconds` from now.
fn parse_time(raw: &str) -> Result<u64, String> {
    let raw = raw.trim();
    if let Some(secs) = raw.strip_prefix('+') {
        let secs: u64 = secs.parse().map_err(|_| format!("bad --at: {raw}"))?;
        return std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            .checked_add(secs)
            .ok_or_else(|| format!("bad --at: {raw} (out of range)"));
    }
    raw.parse().map_err(|_| format!("bad --at: {raw} (use unix seconds or +secs)"))
}

/// Epoch seconds -> compact local-ish UTC string for the audit listing.
fn format_ts(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", rem / 3600, rem / 60 % 60, rem % 60)
}

/// `--window-position=X,Y` for the first window; malformed values are ignored.
fn window_position(args: &[String]) -> Option<(i32, i32)> {
    let raw = args.iter().find_map(|a| a.strip_prefix("--window-position="))?;
    let (x, y) = raw.split_once(',')?;
    Some((x.trim().parse().ok()?, y.trim().parse().ok()?))
}

fn allow_dead_proxy(args: &[String]) -> bool {
    args.iter().any(|a| a == "--allow-dead-proxy")
}

fn launch_opts(
    root: &std::path::Path,
    headless: bool,
    allow_dead_proxy: bool,
    position: Option<(i32, i32)>,
) -> Result<launch::LaunchOptions, String> {
    let mut opts = antidetect_core::launch_opts(root, headless)?;
    // Refuse by default; `--allow-dead-proxy` is the operator's override.
    opts.allow_dead_proxy = allow_dead_proxy;
    opts.position = position;
    Ok(opts)
}

fn chrome_version_hint() -> String {
    antidetect_core::chrome_version_hint(&root())
}
