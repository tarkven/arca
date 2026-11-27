//! ARCA CLI binary entry point.

mod args;
mod clipboard;
mod commands;
mod prompts;

use anyhow::Result;
use args::{Cli, Commands};
use clap::Parser;
use colored::Colorize;
use prompts::resolve_vault_path;

fn main() {
    if let Err(err) = run() {
        eprintln!("{} {err}", "Error:".red().bold());
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let vault_path = resolve_vault_path(cli.vault.as_ref());

    match cli.command {
        Commands::Init {
            dual,
            generate_keyfile,
        } => {
            commands::handle_init(
                &vault_path,
                dual,
                generate_keyfile,
                cli.password_stdin,
                cli.keyfile,
            )?;
        }
        Commands::Passwd { new_keyfile } => {
            commands::handle_passwd(
                &vault_path,
                new_keyfile,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Add(cmd) => {
            commands::handle_add(&vault_path, cmd, cli.password_stdin, cli.keyfile.as_ref())?;
        }
        Commands::Get {
            identifier,
            reveal,
            json,
            copy,
        } => {
            commands::handle_get(
                &vault_path,
                &identifier,
                reveal,
                json,
                copy,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::List {
            tag,
            folder,
            item_type,
            json,
        } => {
            commands::handle_list(
                &vault_path,
                tag,
                folder,
                item_type,
                json,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Search { query, json } => {
            commands::handle_search(
                &vault_path,
                &query,
                json,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Edit {
            identifier,
            title: _,
            password: _,
            username: _,
            tags: _,
        } => {
            eprintln!("Edit command selected for {identifier}");
        }
        Commands::Rm { identifier } => {
            commands::handle_rm(
                &vault_path,
                &identifier,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Trash(cmd) => {
            commands::handle_trash(&vault_path, cmd, cli.password_stdin, cli.keyfile.as_ref())?;
        }
        Commands::Totp { identifier, copy } => {
            commands::handle_totp(
                &vault_path,
                &identifier,
                copy,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Gen(cmd) => {
            commands::handle_gen(cmd)?;
        }
        Commands::File(cmd) => match cmd {
            args::FileCommands::Attach { file_path, title } => {
                commands::handle_file_attach(
                    &vault_path,
                    file_path,
                    title,
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
            args::FileCommands::Extract { identifier, output } => {
                commands::handle_file_extract(
                    &vault_path,
                    &identifier,
                    output,
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
        },
        Commands::Recovery(cmd) => match cmd {
            args::RecoveryCommands::Split { threshold, shares } => {
                commands::handle_recovery_split(
                    &vault_path,
                    threshold,
                    shares,
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
            args::RecoveryCommands::Reconstruct { slot } => {
                commands::handle_recovery_reconstruct(&vault_path, slot, cli.password_stdin)?;
            }
            args::RecoveryCommands::Sheet {
                threshold,
                shares,
                out,
            } => {
                commands::handle_recovery_sheet(
                    &vault_path,
                    threshold,
                    shares,
                    &out,
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
        },
        Commands::Run {
            project,
            env,
            command,
        } => {
            commands::handle_run(
                &vault_path,
                &project,
                env.as_deref(),
                &command,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Env(cmd) => match cmd {
            args::EnvCommands::Check {
                project,
                env,
                example,
            } => {
                commands::handle_env_check(
                    &vault_path,
                    &project,
                    env.as_deref(),
                    &example,
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
        },
        Commands::Audit { json } => {
            commands::handle_audit(&vault_path, json, cli.password_stdin, cli.keyfile.as_ref())?;
        }
        Commands::ExportBackup { destination } => {
            commands::handle_export_backup(&vault_path, destination)?;
        }
        Commands::Verify => {
            commands::handle_verify(&vault_path)?;
        }
        Commands::Benchmark => {
            commands::handle_benchmark()?;
        }
        Commands::Doctor { verify } => {
            commands::handle_doctor(
                &vault_path,
                verify,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Completions { shell } => {
            use args::CompletionShell;
            use clap::CommandFactory;
            let mut cmd = Cli::command();
            let target = match shell {
                CompletionShell::PowerShell => clap_complete::Shell::PowerShell,
                CompletionShell::Bash => clap_complete::Shell::Bash,
                CompletionShell::Zsh => clap_complete::Shell::Zsh,
                CompletionShell::Fish => clap_complete::Shell::Fish,
            };
            clap_complete::generate(target, &mut cmd, "arca", &mut std::io::stdout());
        }
        Commands::NativeHost(cmd) => match cmd {
            args::NativeHostCommands::Install {
                browser,
                extension_id,
                nmh_path,
            } => {
                commands::handle_native_host_install(
                    &browser,
                    extension_id.as_deref(),
                    nmh_path.as_deref(),
                )?;
            }
            args::NativeHostCommands::Uninstall { browser } => {
                commands::handle_native_host_uninstall(&browser)?;
            }
        },
        Commands::Sync(cmd) => match cmd {
            args::SyncCommands::Merge {
                other_vault,
                other_keyfile,
            } => {
                commands::handle_sync_merge(
                    &vault_path,
                    &other_vault,
                    other_keyfile.as_ref(),
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
            args::SyncCommands::Serve { bind } => {
                commands::handle_sync_serve(
                    &vault_path,
                    &bind,
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
            args::SyncCommands::Pull { ticket } => {
                commands::handle_sync_pull(
                    &vault_path,
                    &ticket,
                    cli.password_stdin,
                    cli.keyfile.as_ref(),
                )?;
            }
        },
        Commands::SshAgent { pipe } => {
            commands::handle_ssh_agent(
                &vault_path,
                pipe,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::Import { format, file } => {
            commands::handle_import(
                &vault_path,
                format,
                &file,
                cli.password_stdin,
                cli.keyfile.as_ref(),
            )?;
        }
        Commands::ClearClipboard { hash, delay } => {
            clipboard::run_clear_clipboard(&hash, delay)?;
        }
    }

    Ok(())
}
