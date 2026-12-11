//! A heredoc written to a program file is judged only by packs that opt in
//! (`.agent-config-li351`).
//!
//! `cat > probe.mjs <<'EOF' ... EOF` masks the body as data, so no pack saw a
//! Chrome launch inside a Node probe. Unmasking program-file bodies for every
//! pack would let shell packs read an inert string in a `.py` fixture as a
//! command, so the view is per pack: a YAML pack with
//! `heredoc_program_bodies: true` reads `.mjs` `.js` `.ts` `.py` bodies, and
//! every other pack keeps seeing them masked. Each test runs the real binary
//! through `dcg hook --batch` with an external pack, and its control differs
//! only in the opt-in line.

use std::io::Write;
use std::process::Stdio;

use serde_json::Value;

#[path = "common/payload.rs"]
mod payload;
#[path = "common/spawn.rs"]
mod spawn;

const PACK: &str = r"
schema_version: 1
id: custom.launch
name: Custom Launch Rules
version: 1.0.0
keywords:
  - spawnSync
destructive_patterns:
  - name: spawn-launch
    pattern: spawnSync\(
    severity: critical
    description: Process launch from a probe blocked
";

const RULE: &str = "custom.launch:spawn-launch";

fn launch_written_to(sink: &str) -> String {
    format!("cat > {sink} <<'EOF'\nconst r = spawnSync(\"chrome\", [\"--headless\"]);\nEOF")
}

/// `dcg hook --batch` on one command, with the pack opted in or not.
fn hook(opt_in: bool, command: &str) -> Value {
    hook_with(PACK, opt_in, command)
}

/// [`hook`] with a given pack.
fn hook_with(pack: &str, opt_in: bool, command: &str) -> Value {
    let sandbox = spawn::sandbox();
    let root = sandbox.root();
    let pack = if opt_in {
        format!("{pack}heredoc_program_bodies: true\n")
    } else {
        pack.to_string()
    };
    let pack_path = root.join("custom.yaml");
    std::fs::write(&pack_path, pack).expect("write custom pack");
    let config_path = root.join("config.toml");
    std::fs::write(
        &config_path,
        format!(
            "[packs]\ncustom_paths = [\"{}\"]\n",
            pack_path.to_string_lossy().replace('\\', "/")
        ),
    )
    .expect("write config");

    let line = payload::pre_tool_use(root, command).to_string() + "\n";
    let mut child = spawn::dcg_in(&sandbox)
        .args(["hook", "--batch"])
        .env("DCG_CONFIG", &config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcg");
    child
        .stdin
        .take()
        .expect("dcg stdin")
        .write_all(line.as_bytes())
        .expect("write dcg stdin");
    let output = child.wait_with_output().expect("wait for dcg");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}):\n{stdout}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn an_opted_in_pack_reads_every_program_file_body() {
    for sink in [
        "/tmp/probe.mjs",
        "/tmp/probe.js",
        "/tmp/probe.ts",
        "/tmp/probe.py",
    ] {
        let answer = hook(true, &launch_written_to(sink));
        assert_eq!(answer["decision"], "deny", "{sink}: {answer}");
        assert_eq!(answer["rule_id"], RULE, "{sink}: {answer}");
    }
}

#[test]
fn a_pack_that_did_not_opt_in_sees_the_body_masked() {
    let answer = hook(false, &launch_written_to("/tmp/probe.mjs"));
    assert_eq!(answer["decision"], "allow", "{answer}");
}

#[test]
fn an_opted_in_pack_still_sees_a_prose_body_masked() {
    let answer = hook(true, &launch_written_to("/tmp/notes.md"));
    assert_eq!(answer["decision"], "allow", "{answer}");
}

#[test]
fn core_packs_never_read_a_program_file_body() {
    // chip R1F1: inert destructive text in a `.py` fixture (a docstring). The opt-in
    // pack is loaded, so the program view is computed; core is not in it.
    let trigger = format!("{} {}", "rm -rf", "/");
    let command = format!("cat > /tmp/fixture.py <<'EOF'\n\"\"\"\n{trigger}\n\"\"\"\nEOF");
    let answer = hook(true, &command);
    assert_eq!(answer["decision"], "allow", "{answer}");

    // Control: the same body written to a shell script is read by core.
    let script = command.replace("/tmp/fixture.py", "/tmp/fixture.sh");
    let answer = hook(true, &script);
    assert_eq!(answer["decision"], "deny", "{answer}");
}

#[test]
fn a_held_header_match_does_not_hide_a_blocking_body_match() {
    // chip R2F1 on d9999aab: a Medium rule (warn) on the visible header returned
    // a held Deny from the first view, and step 7b skipped the body view.
    let pack = format!(
        "{PACK}  - name: probe-header\n    pattern: cat > /tmp/probe\n    severity: medium\n    description: Probe written\n"
    )
    .replace("  - spawnSync\n", "  - spawnSync\n  - probe\n");
    let command = launch_written_to("/tmp/probe.mjs");
    let answer = hook_with(&pack, true, &command);
    assert_eq!(answer["decision"], "deny", "{answer}");
    assert_eq!(answer["rule_id"], RULE, "{answer}");

    // Control: without the opt-in only the held header rule matches.
    let answer = hook_with(&pack, false, &command);
    assert_ne!(answer["decision"], "deny", "{answer}");
}
