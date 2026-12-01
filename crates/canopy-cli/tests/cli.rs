use std::process::Command;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_canopy")
}

#[test]
fn services_are_listed_with_ports() {
    let out = Command::new(binary()).arg("--list-services").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(text.contains("dns"));
    assert!(text.contains("443"));
    assert!(text.contains("catchall"));
}

#[test]
fn two_action_flags_are_refused() {
    let out = Command::new(binary())
        .args(["--list-services", "--rules-check", "rules/example.toml"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn passthrough_without_acknowledgement_fails() {
    let out = Command::new(binary()).args(["--mode", "passthrough", "--quiet"]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("acknowledgement"));
}

#[test]
fn a_rules_file_is_summarized() {
    let out = Command::new(binary())
        .args(["--rules-check", concat!(env!("CARGO_MANIFEST_DIR"), "/../../rules/example.toml")])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("dns rules"));
}
