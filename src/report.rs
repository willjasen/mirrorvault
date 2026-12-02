use serde_json::json;

fn write(event: serde_json::Value) {
    if let Ok(event) = serde_json::to_string(&event) {
        eprintln!("{event}");
    }
}

pub fn run_started(mode: &str, dry_run: bool, database_count: usize) {
    write(json!({
        "time": chrono::Utc::now().to_rfc3339(),
        "event": "run_started",
        "mode": mode,
        "dry_run": dry_run,
        "database_count": database_count
    }));
}

pub fn run_completed(mode: &str, dry_run: bool, database_count: usize) {
    write(json!({
        "time": chrono::Utc::now().to_rfc3339(),
        "event": "run_completed",
        "mode": mode,
        "dry_run": dry_run,
        "database_count": database_count
    }));
}

pub fn run_failed() {
    write(json!({
        "time": chrono::Utc::now().to_rfc3339(),
        "event": "run_failed"
    }));
}
