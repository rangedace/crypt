#![deny(unsafe_code)]

mod files;
mod format;
mod password;
#[cfg(windows)]
#[allow(unsafe_code)] // CreateFileW takes the initial security descriptor.
mod windows_output;

use anyhow::{Context, Result};
use clap::Parser;
use indicatif::{ProgressBar, ProgressStyle};
use std::{
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, atomic::AtomicBool},
    time::Instant,
};

#[derive(Parser)]
#[command(version, about = "Encrypt or decrypt one file with a password.")]
struct Args {
    /// Source file
    #[arg(short, long)]
    file: PathBuf,
    /// Password (visible in process arguments and possibly shell history)
    #[arg(
        short,
        long,
        conflicts_with = "password_stdin",
        allow_hyphen_values = true
    )]
    password: Option<String>,
    /// Read one password line from standard input
    #[arg(long)]
    password_stdin: bool,
    /// Decrypt instead of encrypting
    #[arg(short, long)]
    decrypt: bool,
    /// Destination file (must not exist)
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Suppress progress and success messages
    #[arg(short, long)]
    quiet: bool,
}

fn run() -> Result<()> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .context("Cannot disable core files")?;
    }
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .context("Cannot disable process dumps")?;

    let args = Args::parse();
    let password = args.password.map(|s| password::Secret::new(s.into_bytes()));
    if password.is_some() {
        eprintln!(
            "Warning: --password may expose the password in process arguments and shell history."
        );
    }
    let src = files::open_source(&args.file)?;
    let out = match args.output {
        Some(path) => path,
        None => files::destination(&args.file, args.decrypt)?,
    };
    files::check_output(&out)?;
    if !args.quiet {
        eprintln!(
            "Crypt v{}\nFile: {}",
            env!("CARGO_PKG_VERSION"),
            args.file.display()
        );
    }
    let pwd = password::obtain(password, args.password_stdin, args.decrypt)?;
    if !args.decrypt && std::str::from_utf8(&pwd).map_or(pwd.len(), |s| s.chars().count()) < 12 {
        eprintln!(
            "Warning: short password. Use a long, unique passphrase to resist offline guessing."
        );
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    ctrlc::set_handler(move || {
        if flag.swap(true, std::sync::atomic::Ordering::Relaxed) {
            std::process::exit(130);
        }
    })
    .context("Cannot install interrupt handler")?;
    let bar = if args.quiet {
        ProgressBar::hidden()
    } else {
        eprintln!(
            "{}",
            if args.decrypt {
                "Decrypting..."
            } else {
                "Encrypting..."
            }
        );
        ProgressBar::new(src.metadata()?.len())
    };
    bar.set_style(ProgressStyle::with_template("[{wide_bar}] {percent}%")?.progress_chars("=> "));
    let start = Instant::now();
    let bytes = files::process(src, &out, args.decrypt, pwd, &cancelled, |n| bar.inc(n))?;
    bar.finish();
    if !args.quiet {
        let seconds = start.elapsed().as_secs_f64();
        eprintln!(
            "{} successful.\nOutput: {}\nDuration: {:.2}s\nSpeed: {:.2} MiB/s",
            if args.decrypt {
                "Decryption"
            } else {
                "Encryption"
            },
            out.display(),
            seconds,
            bytes as f64 / 1048576.0 / seconds
        );
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
