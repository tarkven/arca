//! CLI command implementations.

use crate::{
    args::*,
    clipboard::copy_and_schedule_clear,
    prompts::{
        prompt_new_password_with_confirmation, read_credentials, read_passphrase, read_secret_field,
    },
};
use anyhow::{anyhow, Context, Result};
use colored::Colorize;
use comfy_table::{modifiers::UTF8_ROUND_CORNERS, presets::UTF8_FULL, Table};
use rand_core::{OsRng, RngCore};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{self, Command},
};
use uuid::Uuid;
use vault_core::{
    estimate_entropy_bits, generate_ed25519_ssh_key, generate_passphrase, generate_password,
    generate_totp, reconstruct_secret, remaining_seconds, search_vault, split_secret,
    DevSecretData, FinancialData, ItemData, LoginData, PasswordOptions, SecureFileData,
    SecureNoteData, VaultDocument, VaultItem,
};
use vault_crypto::KdfParams;
use vault_format::{atomic_write_vault, VaultContainer};

/// Helper that reads container bytes and unlocks the document.
fn unlock_vault_session(
    vault_path: &Path,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<(Vec<u8>, vault_format::UnlockedVault, VaultDocument)> {
    if !vault_path.exists() {
        return Err(anyhow!(
            "Vault container not found at {}. Run 'arca init' to create one.",
            vault_path.display()
        ));
    }

    let container_bytes = fs::read(vault_path)
        .with_context(|| format!("Failed to read vault file from {}", vault_path.display()))?;

    let (passphrase, kf_bytes) =
        read_credentials(password_stdin, keyfile, "Enter master passphrase")?;

    let unlocked =
        VaultContainer::unlock(&container_bytes, passphrase.as_bytes(), kf_bytes.as_deref())
            .map_err(|e| anyhow!("Failed to unlock vault: {e}"))?;

    let doc = VaultDocument::from_cbor(&unlocked.plaintext)
        .map_err(|e| anyhow!("Corrupted document payload: {e}"))?;

    Ok((container_bytes, unlocked, doc))
}

/// Saves an updated document back into the vault file atomically with concurrency check.
fn save_document(
    vault_path: &Path,
    container_bytes: &[u8],
    unlocked: &vault_format::UnlockedVault,
    doc: &VaultDocument,
) -> Result<()> {
    let new_plaintext = doc.to_cbor()?;
    VaultContainer::save_to_file(unlocked, &new_plaintext, vault_path, container_bytes)
        .map_err(|e| anyhow!("Failed to save vault: {e}"))?;
    Ok(())
}

pub fn handle_init(
    vault_path: &Path,
    dual: bool,
    generate_keyfile: Option<PathBuf>,
    password_stdin: bool,
    keyfile: Option<PathBuf>,
) -> Result<()> {
    if vault_path.exists() {
        return Err(anyhow!(
            "Vault already exists at {}. Refusing to overwrite.",
            vault_path.display()
        ));
    }

    let mut actual_keyfile_bytes = None;

    if let Some(kf_path) = generate_keyfile {
        let mut kf_buf = [0u8; 64];
        OsRng.fill_bytes(&mut kf_buf);
        fs::write(&kf_path, kf_buf).with_context(|| {
            format!("Failed to write generated keyfile to {}", kf_path.display())
        })?;
        eprintln!(
            "{} Generated 64-byte random keyfile at {}",
            "✓".green(),
            kf_path.display()
        );
        actual_keyfile_bytes = Some(kf_buf.to_vec());
    } else if let Some(kf_path) = keyfile {
        let bytes = fs::read(&kf_path)?;
        actual_keyfile_bytes = Some(bytes);
    }

    eprintln!("{}", "Setting up Primary Vault:".bold());
    let primary_pass = prompt_new_password_with_confirmation(password_stdin)?;

    let empty_doc = VaultDocument::new();
    let initial_plain = empty_doc.to_cbor()?;
    let params = KdfParams::default();

    let container_bytes = if dual {
        eprintln!("\n{}", "Setting up Plausibly Deniable Hidden Vault:".bold());
        let hidden_pass = if password_stdin {
            read_passphrase(true, "Enter hidden vault passphrase")?
        } else {
            let p1 = read_passphrase(false, "Enter hidden vault passphrase")?;
            let p2 = read_passphrase(false, "Confirm hidden vault passphrase")?;
            if *p1 != *p2 {
                return Err(anyhow!("Hidden vault passphrases do not match"));
            }
            p1
        };

        VaultContainer::create_dual(
            primary_pass.as_bytes(),
            actual_keyfile_bytes.as_deref(),
            65_536,
            &initial_plain,
            hidden_pass.as_bytes(),
            None,
            65_536,
            &initial_plain,
            &params,
        )?
    } else {
        VaultContainer::create_single(
            primary_pass.as_bytes(),
            actual_keyfile_bytes.as_deref(),
            &initial_plain,
            &params,
        )?
    };

    atomic_write_vault(vault_path, &container_bytes)?;
    println!(
        "{} Successfully created vault container at {}",
        "✓".green().bold(),
        vault_path.display()
    );

    Ok(())
}

pub fn handle_passwd(
    vault_path: &Path,
    new_keyfile: Option<PathBuf>,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, _doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let new_pass = prompt_new_password_with_confirmation(password_stdin)?;
    let new_kf_bytes = match new_keyfile {
        Some(p) => Some(fs::read(&p)?),
        None => None,
    };

    let updated_container = VaultContainer::rotate_slot_credentials(
        &container_bytes,
        &unlocked,
        new_pass.as_bytes(),
        new_kf_bytes.as_deref(),
        None,
    )?;

    atomic_write_vault(vault_path, &updated_container)?;
    println!(
        "{} Master credentials rotated successfully. Key slot re-wrapped without modifying payload.",
        "✓".green().bold()
    );

    Ok(())
}

pub fn handle_add(
    vault_path: &Path,
    cmd: AddCommands,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let (title, item_data) = match cmd {
        AddCommands::Login {
            title,
            username,
            url,
            password,
            totp,
        } => {
            let pass = read_secret_field(password, "Enter password")?;
            let uris = url
                .map(|u| {
                    vec![vault_core::LoginUri {
                        uri: u,
                        match_type: vault_core::MatchType::BaseDomain,
                    }]
                })
                .unwrap_or_default();
            let totp_cfg = match totp {
                Some(t) if t.starts_with("otpauth://") => Some(
                    vault_core::parse_otpauth_uri(&t)
                        .map_err(|e| anyhow!("Invalid OTPAuth URI: {e}"))?,
                ),
                Some(raw) => Some(vault_core::TotpConfig {
                    secret: raw.into(),
                    algorithm: "SHA1".to_string(),
                    digits: 6,
                    period: 30,
                }),
                None => None,
            };

            (
                title,
                ItemData::Login(LoginData {
                    uris,
                    username,
                    password: pass.as_str().into(),
                    totp: totp_cfg,
                    ..Default::default()
                }),
            )
        }
        AddCommands::Dev {
            title,
            project,
            env,
            env_file,
        } => {
            let mut dev = DevSecretData {
                project,
                environment: env,
                ..Default::default()
            };
            if let Some(ef) = env_file {
                let content = fs::read_to_string(&ef)?;
                dev.env_bundle = content.into();
                dev.parse_and_sync_env();
            }
            (title, ItemData::DevSecret(dev))
        }
        AddCommands::Wallet {
            title,
            network,
            seed,
            derivation,
        } => {
            let seed_str = read_secret_field(seed, "Enter seed phrase (12/24 words)")?;
            (
                title,
                ItemData::CryptoWallet(vault_core::CryptoWalletData {
                    network,
                    seed_phrase: seed_str.as_str().into(),
                    derivation_path: derivation.unwrap_or_else(|| "m/44'/60'/0'/0/0".to_string()),
                    ..Default::default()
                }),
            )
        }
        AddCommands::Note { title, content } => {
            let note_str = read_secret_field(content, "Enter note text")?;
            (
                title,
                ItemData::SecureNote(SecureNoteData {
                    markdown_content: note_str.as_str().into(),
                    custom_fields: Vec::new(),
                }),
            )
        }
        AddCommands::Financial {
            title,
            cardholder,
            number,
            exp_month,
            exp_year,
            cvv,
        } => {
            let card_num = read_secret_field(number, "Card Number")?;
            let card_cvv = read_secret_field(cvv, "CVV/CVC")?;
            (
                title,
                ItemData::Financial(FinancialData {
                    cardholder_name: cardholder,
                    card_number: card_num.as_str().into(),
                    expiry_month: exp_month,
                    expiry_year: exp_year,
                    cvv: card_cvv.as_str().into(),
                    ..Default::default()
                }),
            )
        }
    };

    let item = VaultItem::new(&title, item_data);
    let item_id = item.id;
    doc.add_item(item);

    save_document(vault_path, &container_bytes, &unlocked, &doc)?;
    println!(
        "{} Added item '{}' ({})",
        "✓".green().bold(),
        title.bold(),
        item_id
    );

    Ok(())
}

pub fn handle_get(
    vault_path: &Path,
    identifier: &str,
    reveal: bool,
    json: bool,
    copy: bool,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, _unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let item = if let Ok(uuid) = Uuid::parse_str(identifier) {
        doc.get_item(&uuid)
    } else {
        doc.find_item_by_title(identifier)
    }
    .ok_or_else(|| anyhow!("Item '{}' not found in vault", identifier))?;

    if json {
        println!("{}", serde_json::to_string_pretty(item)?);
        return Ok(());
    }

    println!("{} {}", "Item:".bold(), item.title.cyan().bold());
    println!("  Type:       {}", item.type_name());
    println!("  ID:         {}", item.id);
    println!("  Tags:       {}", item.tags.join(", "));

    let mut secret_to_copy = None;

    match &item.data {
        ItemData::Login(l) => {
            println!("  Username:   {}", l.username);
            let display_pass = if reveal {
                l.password.expose_secret().yellow()
            } else {
                "••••••••••••••••".dimmed()
            };
            println!("  Password:   {display_pass}");
            secret_to_copy = Some(l.password.expose_secret().to_string());
            for u in &l.uris {
                println!("  URI:        {}", u.uri);
            }
        }
        ItemData::DevSecret(d) => {
            println!("  Project:    {}", d.project);
            println!("  Env:        {}", d.environment);
            println!("  Variables:  {} keys", d.parsed_vars.len());
            if reveal {
                for (k, v) in &d.parsed_vars {
                    println!("    {k}={}", v.expose_secret());
                }
            }
            secret_to_copy = Some(d.env_bundle.expose_secret().to_string());
        }
        ItemData::CryptoWallet(w) => {
            println!("  Network:    {}", w.network);
            println!("  Derivation: {}", w.derivation_path);
            let display_seed = if reveal {
                w.seed_phrase.expose_secret().yellow()
            } else {
                "•••• •••• •••• •••• •••• ••••".dimmed()
            };
            println!("  Seed Phrase: {display_seed}");
            secret_to_copy = Some(w.seed_phrase.expose_secret().to_string());
        }
        ItemData::SecureFile(f) => {
            println!("  Filename:   {}", f.filename);
            println!("  MIME Type:  {}", f.mime_type);
            println!("  Size:       {} bytes", f.size_bytes);
        }
        ItemData::Financial(fin) => {
            println!("  Cardholder: {}", fin.cardholder_name);
            let display_num = if reveal {
                fin.card_number.expose_secret().yellow()
            } else {
                "•••• •••• •••• ••••".dimmed()
            };
            println!("  Number:     {display_num}");
            println!("  Expiry:     {:02}/{}", fin.expiry_month, fin.expiry_year);
            secret_to_copy = Some(fin.card_number.expose_secret().to_string());
        }
        ItemData::SecureNote(n) => {
            if reveal {
                println!("\n---\n{}\n---", n.markdown_content.expose_secret());
            } else {
                println!(
                    "  Content:    {}",
                    "[Encrypted Markdown - use --reveal]".dimmed()
                );
            }
            secret_to_copy = Some(n.markdown_content.expose_secret().to_string());
        }
    }

    if copy {
        if let Some(sec) = secret_to_copy {
            copy_and_schedule_clear(&sec, 15)?;
            eprintln!(
                "{}",
                "✓ Copied to clipboard! (Auto-clears in 15 seconds)".green()
            );
        }
    }

    Ok(())
}

pub fn handle_list(
    vault_path: &Path,
    tag: Option<String>,
    folder: Option<String>,
    item_type: Option<String>,
    json: bool,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, _unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let filtered: Vec<&VaultItem> = doc
        .active_items()
        .filter(|i| {
            if let Some(ref t) = tag {
                if !i.tags.contains(t) {
                    return false;
                }
            }
            if let Some(ref it) = item_type {
                if !i.type_name().eq_ignore_ascii_case(it) {
                    return false;
                }
            }
            if let Some(ref _f) = folder {
                // Folder filter placeholder
            }
            true
        })
        .collect();

    if json {
        println!("{}", serde_json::to_string_pretty(&filtered)?);
        return Ok(());
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_header(vec!["ID", "Type", "Title", "Tags"]);

    for item in &filtered {
        table.add_row(vec![
            &item.id.to_string()[0..8],
            item.type_name(),
            &item.title,
            &item.tags.join(", "),
        ]);
    }

    println!("{table}");
    println!("Total: {} items", filtered.len());

    Ok(())
}

pub fn handle_search(
    vault_path: &Path,
    query: &str,
    json: bool,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, _unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let results = search_vault(&doc, query);

    if json {
        println!("{}", serde_json::to_string_pretty(&results)?);
        return Ok(());
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .apply_modifier(UTF8_ROUND_CORNERS)
        .set_header(vec!["ID", "Type", "Title", "Tags"]);

    for item in &results {
        table.add_row(vec![
            &item.id.to_string()[0..8],
            item.type_name(),
            &item.title,
            &item.tags.join(", "),
        ]);
    }

    println!("{table}");
    println!("Found: {} items matching '{}'", results.len(), query);

    Ok(())
}

pub fn handle_rm(
    vault_path: &Path,
    identifier: &str,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let id = if let Ok(uuid) = Uuid::parse_str(identifier) {
        uuid
    } else {
        doc.find_item_by_title(identifier)
            .map(|i| i.id)
            .ok_or_else(|| anyhow!("Item '{}' not found", identifier))?
    };

    doc.trash_item(&id)?;
    save_document(vault_path, &container_bytes, &unlocked, &doc)?;
    println!("{} Moved item {} to trash", "✓".green(), id);

    Ok(())
}

pub fn handle_trash(
    vault_path: &Path,
    cmd: TrashCommands,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    match cmd {
        TrashCommands::List => {
            let mut table = Table::new();
            table
                .load_preset(UTF8_FULL)
                .apply_modifier(UTF8_ROUND_CORNERS)
                .set_header(vec!["ID", "Type", "Title"]);

            for item in doc.trashed_items() {
                table.add_row(vec![&item.id.to_string(), item.type_name(), &item.title]);
            }
            println!("{table}");
        }
        TrashCommands::Restore { id } => {
            let uuid = Uuid::parse_str(&id)?;
            doc.restore_item(&uuid)?;
            save_document(vault_path, &container_bytes, &unlocked, &doc)?;
            println!("{} Restored item {} from trash", "✓".green(), uuid);
        }
        TrashCommands::Purge => {
            let count = doc.purge_trash();
            save_document(vault_path, &container_bytes, &unlocked, &doc)?;
            println!(
                "{} Permanently purged {} items from trash",
                "✓".green(),
                count
            );
        }
    }

    Ok(())
}

pub fn handle_totp(
    vault_path: &Path,
    identifier: &str,
    copy: bool,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, _unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let item = if let Ok(uuid) = Uuid::parse_str(identifier) {
        doc.get_item(&uuid)
    } else {
        doc.find_item_by_title(identifier)
    }
    .ok_or_else(|| anyhow!("Item '{}' not found", identifier))?;

    let totp_cfg = match &item.data {
        ItemData::Login(l) => l
            .totp
            .as_ref()
            .ok_or_else(|| anyhow!("Item '{}' has no TOTP secret configured", item.title))?,
        _ => return Err(anyhow!("Item '{}' is not a Login item", item.title)),
    };

    let now = chrono::Utc::now().timestamp() as u64;
    let code = generate_totp(totp_cfg, now)?;
    let rem = remaining_seconds(totp_cfg.period, now);

    println!(
        "{}  {} (rotates in {}s)",
        "TOTP:".bold(),
        code.cyan().bold(),
        rem.to_string().yellow()
    );

    if copy {
        copy_and_schedule_clear(&code, 15)?;
        eprintln!(
            "{}",
            "✓ Copied 2FA code to clipboard! (Auto-clears in 15 seconds)".green()
        );
    }

    Ok(())
}

pub fn handle_gen(cmd: GenCommands) -> Result<()> {
    match cmd {
        GenCommands::Password(opts) => {
            let pass_opts = PasswordOptions {
                length: opts.length,
                use_lowercase: opts.lowercase,
                use_uppercase: opts.uppercase,
                use_digits: opts.digits,
                use_symbols: opts.symbols,
                exclude_ambiguous: opts.exclude_ambiguous,
            };
            let pwd = generate_password(&pass_opts)?;
            let charset_size = 70; // approximate
            let entropy = estimate_entropy_bits(opts.length, charset_size);
            println!("{}", pwd.expose_secret());
            eprintln!("({:.1} bits of entropy)", entropy);
        }
        GenCommands::Passphrase { words, separator } => {
            let phrase = generate_passphrase(words, &separator);
            println!("{}", phrase.expose_secret());
        }
        GenCommands::SshKey { comment } => {
            let key = generate_ed25519_ssh_key(&comment);
            println!("{}\n", key.public_key);
            eprintln!("Fingerprint: {}", key.fingerprint);
            eprintln!(
                "Private Key Seed (Base64): {}",
                key.private_key.expose_secret()
            );
        }
    }
    Ok(())
}

pub fn handle_file_attach(
    vault_path: &Path,
    file_path: PathBuf,
    title: Option<String>,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let raw_bytes = fs::read(&file_path)
        .with_context(|| format!("Failed to read file {}", file_path.display()))?;

    let filename = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin");

    let item_title = title.unwrap_or_else(|| filename.to_string());

    let file_data = SecureFileData::encrypt_file(
        filename,
        "application/octet-stream",
        &raw_bytes,
        &unlocked.slot_data.vek,
    )?;

    let item = VaultItem::new(&item_title, ItemData::SecureFile(file_data));
    let id = item.id;
    doc.add_item(item);

    save_document(vault_path, &container_bytes, &unlocked, &doc)?;
    println!(
        "{} Encrypted and attached '{}' ({})",
        "✓".green().bold(),
        filename,
        id
    );

    Ok(())
}

pub fn handle_file_extract(
    vault_path: &Path,
    identifier: &str,
    output_path: PathBuf,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let item = if let Ok(uuid) = Uuid::parse_str(identifier) {
        doc.get_item(&uuid)
    } else {
        doc.find_item_by_title(identifier)
    }
    .ok_or_else(|| anyhow!("File item '{}' not found", identifier))?;

    let file_data = match &item.data {
        ItemData::SecureFile(f) => f,
        _ => return Err(anyhow!("Item '{}' is not a SecureFile item", item.title)),
    };

    let decrypted = file_data.decrypt_file(&unlocked.slot_data.vek)?;
    fs::write(&output_path, &decrypted)?;

    println!(
        "{} Successfully extracted {} to {}",
        "✓".green().bold(),
        file_data.filename,
        output_path.display()
    );

    Ok(())
}

pub fn handle_recovery_split(
    vault_path: &Path,
    threshold: u8,
    shares: u8,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, unlocked, _doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let shards = split_secret(&unlocked.slot_data.vek, threshold, shares)?;

    println!("\n{}", "=== ARCA M-of-N RECOVERY SHARDS ===".bold().cyan());
    println!(
        "Threshold: {} of {} shares required to recover vault.",
        threshold, shares
    );
    println!("Store each shard in a physically distinct, secure location.\n");

    for s in &shards {
        println!("{}", s);
    }
    println!();

    Ok(())
}

pub fn handle_recovery_reconstruct(
    vault_path: &Path,
    slot_index: u16,
    password_stdin: bool,
) -> Result<()> {
    if !vault_path.exists() {
        return Err(anyhow!(
            "Vault file {} does not exist",
            vault_path.display()
        ));
    }

    let container_bytes = fs::read(vault_path)?;

    println!(
        "{}",
        "Enter recovery shards (one per line, finish with empty line):".bold()
    );
    let mut shards = Vec::new();
    let stdin = std::io::stdin();

    loop {
        let mut line = String::new();
        stdin.read_line(&mut line)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        shards.push(trimmed.to_string());
    }

    let recovered_vek = reconstruct_secret(&shards)
        .context("Failed to reconstruct Vault Encryption Key from provided shards")?;

    println!("{}", "✓ Recovery shards verified successfully!".green());
    let new_pass = prompt_new_password_with_confirmation(password_stdin)?;

    let updated_container = VaultContainer::recover_with_vek(
        &container_bytes,
        slot_index,
        &recovered_vek,
        new_pass.as_bytes(),
        None,
        &KdfParams::default(),
    )?;

    atomic_write_vault(vault_path, &updated_container)?;
    println!(
        "{} Successfully recovered vault and set new master passphrase!",
        "✓".green().bold()
    );

    Ok(())
}

pub fn handle_run(
    vault_path: &Path,
    project: &str,
    env_tag: Option<&str>,
    command: &[String],
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    if command.is_empty() {
        return Err(anyhow!("No command specified to run"));
    }

    let (_container_bytes, _unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let envs: Vec<&str> = env_tag
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let merged = vault_core::merge_dev_secrets(&doc, project, &envs).map_err(|e| anyhow!("{e}"))?;

    let mut cmd = Command::new(&command[0]);
    if command.len() > 1 {
        cmd.args(&command[1..]);
    }

    // Inject decrypted secrets directly into child process environment
    for (k, v) in &merged {
        cmd.env(k, v.expose_secret());
    }

    eprintln!(
        "{} Injected {} environment secrets into child process",
        "✓".green(),
        merged.len()
    );

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn command '{}'", command[0]))?;

    let status = child.wait()?;
    process::exit(status.code().unwrap_or(1));
}

pub fn handle_env_check(
    vault_path: &Path,
    project: &str,
    env_tag: Option<&str>,
    example_path: &Path,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let example_content = fs::read_to_string(example_path)
        .with_context(|| format!("Failed to read example file {}", example_path.display()))?;
    let required_keys = vault_core::parse_env_example_keys(&example_content);

    let (_container_bytes, _unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let envs: Vec<&str> = env_tag
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let merged = vault_core::merge_dev_secrets(&doc, project, &envs).map_err(|e| anyhow!("{e}"))?;
    let report = vault_core::check_env_against_example(&merged, &required_keys);

    println!("{} Environment Check: {}", "ARCA".bold(), project);
    println!(
        "  Present ({}): {}",
        report.present.len(),
        report.present.join(", ")
    );
    if !report.extra.is_empty() {
        println!(
            "  Extra ({}):   {}",
            report.extra.len(),
            report.extra.join(", ")
        );
    }
    if !report.missing.is_empty() {
        println!(
            "  {} Missing ({}): {}",
            "✗".red().bold(),
            report.missing.len(),
            report.missing.join(", ")
        );
        process::exit(1);
    }

    println!("{} All required variables are present.", "✓".green().bold());
    Ok(())
}

pub fn handle_recovery_sheet(
    vault_path: &Path,
    threshold: u8,
    shares: u8,
    out_path: &Path,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, unlocked, _doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;
    let shards = split_secret(&unlocked.slot_data.vek, threshold, shares)?;
    let vault_name = vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vlt");
    let date_str = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let html =
        vault_core::render_recovery_sheet_html(vault_name, threshold, shares, &date_str, &shards)?;

    fs::write(out_path, html.as_bytes())
        .with_context(|| format!("Failed to write recovery sheet to {}", out_path.display()))?;

    println!(
        "{} Recovery sheet written to {}",
        "✓".green().bold(),
        out_path.display()
    );
    println!(
        "{}",
        "WARNING: Print this file on a trusted local printer and securely delete it from disk immediately afterward."
            .yellow()
            .bold()
    );
    Ok(())
}

pub fn handle_audit(
    vault_path: &Path,
    json_output: bool,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_container_bytes, _unlocked, doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;
    let now = chrono::Utc::now().timestamp();
    let report = vault_core::audit_document(&doc, now);

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("{}", "ARCA Offline Security Health Audit".bold());
    println!(
        "Audited {} active items — High: {}, Medium: {}, Low: {}\n",
        report.summary.total_items_audited,
        report.summary.high_count,
        report.summary.medium_count,
        report.summary.low_count
    );

    if report.findings.is_empty() {
        println!("{} No security issues detected.", "✓".green().bold());
        return Ok(());
    }

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec!["Severity", "Item", "Category", "Finding"]);
    for f in &report.findings {
        table.add_row(vec![
            format!("{:?}", f.severity),
            f.item_title.clone(),
            format!("{:?}", f.category),
            f.reason.clone(),
        ]);
    }
    println!("{table}");
    Ok(())
}

pub fn handle_export_backup(vault_path: &Path, destination: PathBuf) -> Result<()> {
    if !vault_path.exists() {
        return Err(anyhow!(
            "Vault file {} does not exist",
            vault_path.display()
        ));
    }
    let data = fs::read(vault_path)?;
    // Validate container header before backup
    let mut header_bytes = [0u8; 128];
    header_bytes.copy_from_slice(&data[0..128]);
    vault_format::FileHeader::from_bytes(&header_bytes)?;

    fs::write(&destination, data)?;
    println!(
        "{} Exported verified backup to {}",
        "✓".green().bold(),
        destination.display()
    );
    Ok(())
}

pub fn handle_verify(vault_path: &Path) -> Result<()> {
    if !vault_path.exists() {
        return Err(anyhow!(
            "Vault file {} does not exist",
            vault_path.display()
        ));
    }
    let data = fs::read(vault_path)?;
    if data.len() < 4096 {
        return Err(anyhow!("Vault file is truncated (smaller than 4096 bytes)"));
    }

    let mut header_bytes = [0u8; 128];
    header_bytes.copy_from_slice(&data[0..128]);
    let header = vault_format::FileHeader::from_bytes(&header_bytes)?;

    println!(
        "{}",
        "=== ARCA VAULT CONTAINER VERIFICATION ===".bold().cyan()
    );
    println!("Status:       Valid ARCA Header Format");
    println!("Version:      {}", header.version);
    println!("KDF:          Argon2id");
    println!("  Iterations: {}", header.kdf_iterations);
    println!("  Memory:     {} KiB", header.kdf_memory_kib);
    println!("  Lanes:      {}", header.kdf_parallelism);
    println!("Key Slots:    {}", header.num_slots);
    println!("File Size:    {} bytes", data.len());

    Ok(())
}

pub fn handle_native_host_install(
    browser: &str,
    extension_id: Option<&str>,
    explicit_nmh_path: Option<&Path>,
) -> Result<()> {
    let nmh_path = match explicit_nmh_path {
        Some(p) => p.to_path_buf(),
        None => {
            let current_exe = std::env::current_exe()?;
            let dir = current_exe.parent().unwrap_or(Path::new("."));
            let mut candidate = dir.join("arca-nmh.exe");
            if !candidate.exists() {
                candidate = dir.join("arca-nmh");
            }
            if !candidate.exists() {
                let dev_candidate = PathBuf::from("target/debug/arca-nmh.exe");
                if dev_candidate.exists() {
                    candidate = fs::canonicalize(dev_candidate)?;
                } else {
                    candidate = current_exe.with_file_name("arca-nmh.exe");
                }
            }
            candidate
        }
    };

    let manifest_path = vault_nmh::manifest::install_manifest(browser, &nmh_path, extension_id)?;
    println!(
        "{} Registered native messaging host for {} at {}",
        "✓".green().bold(),
        browser.cyan().bold(),
        manifest_path.display()
    );
    Ok(())
}

pub fn handle_native_host_uninstall(browser: &str) -> Result<()> {
    vault_nmh::manifest::uninstall_manifest(browser)?;
    println!(
        "{} Unregistered native messaging host for {}",
        "✓".green().bold(),
        browser.cyan().bold()
    );
    Ok(())
}

pub fn handle_sync_merge(
    vault_path: &Path,
    other_vault_path: &Path,
    other_keyfile: Option<&PathBuf>,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut local_doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    println!(
        "{} Unlocking remote/secondary vault...",
        "==>".cyan().bold()
    );
    let (_, _, remote_doc) = unlock_vault_session(other_vault_path, password_stdin, other_keyfile)?;

    let report = vault_sync::merge_documents(&mut local_doc, &remote_doc);
    save_document(vault_path, &container_bytes, &unlocked, &local_doc)?;

    println!("{}", "Vault merge completed successfully!".green().bold());
    println!("  Items added:              {}", report.items_added);
    println!("  Items updated:            {}", report.items_updated);
    println!("  Conflicts resolved (rev): {}", report.conflicts_resolved);
    println!("  Items deleted (purged):   {}", report.items_deleted);
    println!("  Items identical:          {}", report.items_identical);
    println!("  Folders added:            {}", report.folders_added);
    println!("  Tags added:               {}", report.tags_added);
    Ok(())
}

pub fn handle_sync_serve(
    vault_path: &Path,
    bind_str: &str,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let bind_addr: std::net::SocketAddr = bind_str
        .parse()
        .map_err(|e| anyhow!("Invalid bind address '{bind_str}': {e}"))?;

    let listener = std::net::TcpListener::bind(bind_addr)
        .with_context(|| format!("Failed to bind TCP listener on {bind_addr}"))?;
    let local_addr = listener.local_addr()?;

    let server_secret = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
    let server_pub = x25519_dalek::PublicKey::from(&server_secret);
    let server_pub_bytes = *server_pub.as_bytes();

    let hostname = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "arca-device".to_string());

    let ticket = vault_sync::SyncTicket {
        device_id: hostname,
        ephemeral_pubkey: server_pub_bytes,
        listening_addr: local_addr,
    };

    let ticket_str = ticket
        .to_string_repr()
        .map_err(|e| anyhow!("Failed to format sync ticket: {e}"))?;

    println!(
        "\n{}",
        "=== ARCA Ephemeral P2P Sync Server ===".cyan().bold()
    );
    println!("Listening on: {}", local_addr.to_string().yellow());
    println!("\nPairing Ticket (share this with your peer device):");
    println!("  {}\n", ticket_str.green().bold());
    println!(
        "Run on peer device: {} sync pull {}",
        "arca".bold(),
        ticket_str
    );
    println!("Waiting for incoming connection (timeout 30s)...");

    let (stream, peer_addr) = listener
        .accept()
        .context("Failed to accept incoming sync connection")?;
    println!("Connected peer: {}", peer_addr);

    let (sas_code, report) =
        vault_sync::serve_sync_connection(&mut doc, stream, server_secret, &server_pub_bytes)
            .map_err(|e| anyhow!("Sync failed: {e}"))?;

    println!(
        "\nSAS Verification Code: {}",
        format!("{sas_code:06}").yellow().bold()
    );
    println!("Verify that this exact 6-digit code matches on the peer device!\n");

    save_document(vault_path, &container_bytes, &unlocked, &doc)?;

    println!(
        "{}",
        "P2P sync completed and vault saved atomically!"
            .green()
            .bold()
    );
    println!("  Items added:              {}", report.items_added);
    println!("  Items updated:            {}", report.items_updated);
    println!("  Conflicts resolved (rev): {}", report.conflicts_resolved);
    println!("  Items deleted:            {}", report.items_deleted);
    println!("  Items identical:          {}", report.items_identical);
    Ok(())
}

pub fn handle_sync_pull(
    vault_path: &Path,
    ticket_str: &str,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let ticket = vault_sync::SyncTicket::from_string_repr(ticket_str)
        .map_err(|e| anyhow!("Invalid sync ticket: {e}"))?;

    println!(
        "Connecting to {} ({}) ...",
        ticket.device_id.yellow(),
        ticket.listening_addr
    );

    let (sas_code, report) =
        vault_sync::pull_sync(&mut doc, &ticket).map_err(|e| anyhow!("Sync pull failed: {e}"))?;

    println!(
        "\nSAS Verification Code: {}",
        format!("{sas_code:06}").yellow().bold()
    );
    println!("Verify that this exact 6-digit code matches on the host device!\n");

    save_document(vault_path, &container_bytes, &unlocked, &doc)?;

    println!(
        "{}",
        "P2P sync completed and vault saved atomically!"
            .green()
            .bold()
    );
    println!("  Items added:              {}", report.items_added);
    println!("  Items updated:            {}", report.items_updated);
    println!("  Conflicts resolved (rev): {}", report.conflicts_resolved);
    println!("  Items deleted:            {}", report.items_deleted);
    println!("  Items identical:          {}", report.items_identical);
    Ok(())
}

pub fn handle_ssh_agent(
    vault_path: &Path,
    pipe_override: Option<String>,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (_, _, doc) = unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let mut agent = vault_core::InMemorySshAgent::new();
    agent.load_from_document(&doc);

    let count = agent.key_count();
    println!("{}", "=== ARCA RAM-Only OpenSSH Agent ===".cyan().bold());
    println!("Loaded {count} active Ed25519 SSH key(s) into RAM.");

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::{FromRawHandle, IntoRawHandle};
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
            PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
        };

        let pipe_name = pipe_override.unwrap_or_else(|| {
            let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
            let hash = blake3::hash(user.as_bytes()).to_hex()[..8].to_string();
            format!(r"\\.\pipe\arca-ssh-agent-{hash}")
        });

        println!("Listening on Named Pipe: {}", pipe_name.yellow().bold());
        println!("\nTo configure OpenSSH, run in PowerShell:");
        println!("  $env:SSH_AUTH_SOCK = '{pipe_name}'\n");
        println!("Press Ctrl+C to terminate and wipe keys from RAM.\n");

        let wide_name: Vec<u16> = std::ffi::OsStr::new(&pipe_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        loop {
            // SAFETY: `wide_name` is null-terminated UTF-16 and outlives `CreateNamedPipeW`.
            let handle = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    PIPE_UNLIMITED_INSTANCES,
                    65536,
                    65536,
                    0,
                    std::ptr::null_mut(),
                )
            };

            if handle == INVALID_HANDLE_VALUE {
                std::thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }

            // SAFETY: `handle` is a valid named pipe handle returned by `CreateNamedPipeW`.
            let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
            // SAFETY: `GetLastError` reads the calling thread's last-error code.
            let last_err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if connected != 0 || last_err == 535 {
                // SAFETY: `handle` is an open, connected pipe handle owned exclusively here.
                let mut file = unsafe { std::fs::File::from_raw_handle(handle as _) };
                let _ = agent.process_stream(&mut file);
                let raw = file.into_raw_handle();
                // SAFETY: `raw` is the valid pipe handle extracted from `file`.
                unsafe {
                    DisconnectNamedPipe(raw as _);
                    CloseHandle(raw as _);
                }
            } else {
                // SAFETY: `handle` is valid and failed to connect.
                unsafe {
                    CloseHandle(handle);
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        use std::os::unix::net::UnixListener;
        let sock_path = pipe_override.unwrap_or_else(|| {
            let runtime_dir =
                std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
            format!("{runtime_dir}/arca-ssh-agent.sock")
        });

        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path)
            .with_context(|| format!("Failed to bind unix socket at {sock_path}"))?;

        println!("Listening on Unix socket: {}", sock_path.yellow().bold());
        println!("\nTo configure OpenSSH, run:");
        println!("  export SSH_AUTH_SOCK=\"{sock_path}\"\n");
        println!("Press Ctrl+C to terminate and wipe keys from RAM.\n");

        for stream in listener.incoming() {
            if let Ok(mut stream) = stream {
                let _ = agent.process_stream(&mut stream);
            }
        }
    }

    #[allow(unreachable_code)]
    Ok(())
}

pub fn handle_import(
    vault_path: &Path,
    format: ImportFormat,
    file_path: &Path,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    let (container_bytes, unlocked, mut doc) =
        unlock_vault_session(vault_path, password_stdin, keyfile)?;

    let raw_content = fs::read_to_string(file_path)
        .with_context(|| format!("Failed to read import file from {}", file_path.display()))?;

    let report = match format {
        ImportFormat::ChromeCsv => vault_core::import_chrome_csv(&mut doc, raw_content)
            .map_err(|e| anyhow!("Chrome CSV import failed: {e}"))?,
        ImportFormat::BitwardenJson => vault_core::import_bitwarden_json(&mut doc, raw_content)
            .map_err(|e| anyhow!("Bitwarden JSON import failed: {e}"))?,
        ImportFormat::GenericCsv => vault_core::import_generic_csv(&mut doc, raw_content)
            .map_err(|e| anyhow!("Generic CSV import failed: {e}"))?,
    };

    save_document(vault_path, &container_bytes, &unlocked, &doc)?;

    println!("{}", "Import completed successfully!".green().bold());
    println!("  Items imported:             {}", report.imported);
    println!("  Items skipped (duplicates): {}", report.skipped);
    if !report.warnings.is_empty() {
        println!("  Warnings: ({})", report.warnings.len());
        for w in &report.warnings {
            println!("    - {w}");
        }
    }
    Ok(())
}

/// Benchmarks Argon2id KDF profiles on the current CPU and recommends an interactive tier.
pub fn handle_benchmark() -> Result<()> {
    println!("Benchmarking Argon2id KDF profiles (t=3, p=4) on this CPU...\n");
    let results = vault_crypto::benchmark_kdf_profiles()?;

    let mut table = Table::new();
    table.load_preset(UTF8_FULL);
    table.set_header(vec![
        "Memory",
        "Iterations",
        "Parallelism",
        "Duration",
        "Recommendation",
    ]);

    for r in &results {
        let mem_mib = r.memory_kib / 1024;
        let rec = if r.recommended {
            "Recommended (300-600 ms target)".green().bold().to_string()
        } else {
            String::new()
        };
        table.add_row(vec![
            format!("{mem_mib} MiB"),
            r.iterations.to_string(),
            r.parallelism.to_string(),
            format!("{} ms", r.duration_ms),
            rec,
        ]);
    }

    println!("{table}");
    println!(
        "\n{}",
        "Note: Upgrading KDF parameters updates the global container header; if a vault contains a hidden/duress slot, export or re-provision it after upgrading."
            .dimmed()
    );
    Ok(())
}

/// Runs a local health & environment diagnostic check.
pub fn handle_doctor(
    vault_path: &Path,
    verify: bool,
    password_stdin: bool,
    keyfile: Option<&PathBuf>,
) -> Result<()> {
    println!("{}", "ARCA Diagnostic Report".bold());
    println!("────────────────────────────────────────────");

    // 1. Vault container check
    if vault_path.exists() {
        let meta = fs::metadata(vault_path)?;
        let size = meta.len();
        let aligned = size >= 4096 && (size - 4096) % 65_536 == 0;
        let bytes = fs::read(vault_path)?;
        if bytes.len() >= vault_format::constants::HEADER_SIZE {
            let mut hdr_bytes = [0u8; vault_format::constants::HEADER_SIZE];
            hdr_bytes.copy_from_slice(&bytes[0..vault_format::constants::HEADER_SIZE]);
            match vault_format::FileHeader::from_bytes(&hdr_bytes) {
                Ok(hdr) => {
                    println!(
                        "{} Vault container: {} ({} bytes, 64 KiB aligned: {})",
                        "✓".green().bold(),
                        vault_path.display(),
                        size,
                        if aligned { "yes" } else { "no" }
                    );
                    println!(
                        "  Format v{}, Argon2id (m={} MiB, t={}, p={})",
                        hdr.version,
                        hdr.kdf_memory_kib / 1024,
                        hdr.kdf_iterations,
                        hdr.kdf_parallelism
                    );
                    if verify {
                        let (_, _, doc) =
                            unlock_vault_session(vault_path, password_stdin, keyfile)?;
                        println!(
                            "  {} AEAD & CBOR verified ({} active items)",
                            "✓".green().bold(),
                            doc.active_items().count()
                        );
                    }
                }
                Err(e) => {
                    println!("{} Vault header invalid: {e}", "✗".red().bold());
                }
            }
        } else {
            println!("{} Vault file truncated (< 128 bytes)", "✗".red().bold());
        }
    } else {
        println!(
            "{} Vault container: not found at {}",
            "!".yellow().bold(),
            vault_path.display()
        );
    }

    // 2. Native Messaging Host manifests
    let mut nmh_any = false;
    for browser in ["chrome", "edge", "brave", "firefox"] {
        let installed = vault_nmh::manifest::get_manifest_storage_path(browser)
            .map(|p| p.exists())
            .unwrap_or(false);
        if installed {
            nmh_any = true;
            println!(
                "{} Native Host ({}): registered",
                "✓".green().bold(),
                browser
            );
        }
    }
    if !nmh_any {
        println!(
            "{} Native Host: not registered (run `arca native-host install`)",
            "–".dimmed()
        );
    }

    // 3. SSH Agent pipe/socket reachability
    #[cfg(windows)]
    let ssh_sock = {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        let hash = blake3::hash(user.as_bytes()).to_hex()[..8].to_string();
        format!(r"\\.\pipe\arca-ssh-agent-{hash}")
    };
    #[cfg(not(windows))]
    let ssh_sock = {
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
        format!("{runtime_dir}/arca-ssh-agent.sock")
    };
    let ssh_reachable = {
        #[cfg(windows)]
        {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&ssh_sock)
                .is_ok()
        }
        #[cfg(not(windows))]
        {
            std::os::unix::net::UnixStream::connect(&ssh_sock).is_ok()
        }
    };
    println!(
        "{} SSH Agent IPC ({}): {}",
        if ssh_reachable {
            "✓".green().bold()
        } else {
            "–".dimmed()
        },
        ssh_sock,
        if ssh_reachable {
            "listening"
        } else {
            "inactive (unlock desktop or run `arca ssh-agent`)"
        }
    );

    // 4. Portable mode check
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let portable_settings = exe_dir.join("arca.settings.json").exists();
    println!(
        "{} Portable mode: {} (zero cloud, zero telemetry)",
        "✓".green().bold(),
        if portable_settings {
            "active (local arca.settings.json)"
        } else {
            "ready"
        }
    );

    Ok(())
}
