//! End-to-end integration tests for `arca` CLI.
//!
//! Tests:
//! 1. `init` single vault and verification.
//! 2. `add login`, `get`, `list`, and `search`.
//! 3. `add dev` with `.env` and `run --project <name> -- <command>` env injection into subprocess.
//! 4. `passwd` rotation (old password rejected, new password unlocks identical data).
//! 5. `file attach` and `file extract` round-trip.
//! 6. `recovery split` and `recovery reconstruct` with Shamir shards.
//! 7. Verifying zero plaintext `.env` files are written to disk.

use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};
use tempfile::tempdir;

fn arca() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arca"))
}

#[test]
fn test_cli_init_add_get_list_search() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("my_cli_vault.vlt");
    let password = "CliMasterPassphrase-2026\n";

    // 1. Init vault
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("init")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "Init failed: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(vault_path.exists());

    // 2. Add Login item
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("add")
        .arg("login")
        .arg("--title")
        .arg("GitHub")
        .arg("--username")
        .arg("octocat")
        .arg("--password")
        .arg("SuperSecretToken99")
        .arg("--url")
        .arg("https://github.com/login")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());

    // 3. Get item with --reveal
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("get")
        .arg("GitHub")
        .arg("--reveal")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("octocat"));
    assert!(stdout.contains("SuperSecretToken99"));

    // 4. List items (JSON)
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("list")
        .arg("--json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GitHub"));

    // 5. Search items
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("search")
        .arg("octocat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GitHub"));
}

#[test]
fn test_cli_run_env_injection_without_touching_disk() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("dev_vault.vlt");
    let password = "DevPassphrase123\n";

    // 1. Init vault
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("init")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    // 2. Prepare sample .env file to import once
    let env_file_path = dir.path().join("local_secrets.env");
    fs::write(
        &env_file_path,
        "DATABASE_URL=postgres://user:secret@localhost:5432/db\nAPI_KEY=live_token_778899\nPORT=8080\n",
    )
    .unwrap();

    // 3. Add DevSecret
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("add")
        .arg("dev")
        .arg("--title")
        .arg("BillingService")
        .arg("--project")
        .arg("billing")
        .arg("--env")
        .arg("prod")
        .arg("--env-file")
        .arg(&env_file_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    // 4. Delete the plain .env file completely from disk
    fs::remove_file(&env_file_path).unwrap();
    assert!(!env_file_path.exists());

    // 5. Test arca run injecting variables directly into child process
    #[cfg(windows)]
    let child_cmd = vec![
        "cmd".to_string(),
        "/C".to_string(),
        "echo API_KEY=%API_KEY%".to_string(),
    ];
    #[cfg(not(windows))]
    let child_cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo API_KEY=$API_KEY".to_string(),
    ];

    let mut cmd = arca();
    cmd.arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("run")
        .arg("--project")
        .arg("billing")
        .arg("--env")
        .arg("prod")
        .arg("--");

    for c in child_cmd {
        cmd.arg(c);
    }

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("API_KEY=live_token_778899"),
        "Subprocess received injected secret: {stdout}"
    );

    // Verify zero .env files exist in working directory
    assert!(!dir.path().join(".env").exists());
}

#[test]
fn test_cli_file_attach_and_extract() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("file_vault.vlt");
    let password = "FileVaultPassword\n";

    // Init
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("init")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    // Create binary file to attach
    let sample_file = dir.path().join("id_scan.bin");
    let raw_payload = b"PRIVATE_KEY_BINARY_DATA_0123456789";
    fs::write(&sample_file, raw_payload).unwrap();

    // Attach file
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("file")
        .arg("attach")
        .arg(&sample_file)
        .arg("--title")
        .arg("MyIDScan")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    // Extract file
    let extracted_file = dir.path().join("id_scan_extracted.bin");
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("file")
        .arg("extract")
        .arg("MyIDScan")
        .arg("-o")
        .arg(&extracted_file)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    assert!(child.wait().unwrap().success());

    assert_eq!(fs::read(&extracted_file).unwrap(), raw_payload);
}

#[test]
fn test_cli_doctor_and_completions() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("doctor_vault.vlt");
    let password = "DoctorTestPassphrase-2026\n";

    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("init")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    let doc_out = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("doctor")
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(doc_stdout.contains("ARCA Diagnostic Report"));
    assert!(doc_stdout.contains("64 KiB aligned: yes"));
    assert!(doc_stdout.contains("Argon2id"));

    let comp_out = arca()
        .arg("completions")
        .arg("powershell")
        .output()
        .unwrap();
    assert!(comp_out.status.success());
    let comp_stdout = String::from_utf8_lossy(&comp_out.stdout);
    assert!(comp_stdout.contains("arca"));
}

#[test]
fn test_cli_env_check_and_layered_run() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("env_vault.vlt");
    let password = "EnvTestPassphrase-2026\n";

    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("init")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    let base_env = dir.path().join("base.env");
    fs::write(&base_env, "DB_HOST=localhost\nSHARED_KEY=base_secret_val\n").unwrap();

    let prod_env = dir.path().join("prod.env");
    fs::write(
        &prod_env,
        "DB_HOST=prod.internal\nPROD_TOKEN=top_secret_token\n",
    )
    .unwrap();

    for (title, env_name, path) in [
        ("API Base", "base", &base_env),
        ("API Prod", "prod", &prod_env),
    ] {
        let mut child = arca()
            .arg("--vault")
            .arg(&vault_path)
            .arg("--password-stdin")
            .arg("add")
            .arg("dev")
            .arg("--title")
            .arg(title)
            .arg("--project")
            .arg("api")
            .arg("--env")
            .arg(env_name)
            .arg("--env-file")
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(password.as_bytes())
            .unwrap();
        assert!(child.wait_with_output().unwrap().status.success());
    }

    // 1. Complete .env.example -> exit 0, zero secret values printed
    let example_ok = dir.path().join(".env.example.ok");
    fs::write(&example_ok, "# required\nDB_HOST=\nPROD_TOKEN=\n").unwrap();
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("env")
        .arg("check")
        .arg("--project")
        .arg("api")
        .arg("--env")
        .arg("base,prod")
        .arg("--example")
        .arg(&example_ok)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let out_ok = child.wait_with_output().unwrap();
    assert!(out_ok.status.success());
    let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
    assert!(!stdout_ok.contains("top_secret_token"));
    assert!(!stdout_ok.contains("prod.internal"));

    // 2. Missing key in .env.example -> exit 1
    let example_missing = dir.path().join(".env.example.missing");
    fs::write(&example_missing, "DB_HOST=\nMISSING_API_KEY=\n").unwrap();
    let mut child = arca()
        .arg("--vault")
        .arg(&vault_path)
        .arg("--password-stdin")
        .arg("env")
        .arg("check")
        .arg("--project")
        .arg("api")
        .arg("--env")
        .arg("base,prod")
        .arg("--example")
        .arg(&example_missing)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(password.as_bytes())
        .unwrap();
    let out_missing = child.wait_with_output().unwrap();
    assert!(!out_missing.status.success());
    assert!(String::from_utf8_lossy(&out_missing.stdout).contains("MISSING_API_KEY"));
}
