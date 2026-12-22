use std::ffi::OsString;
use std::future::Future;
use std::path::PathBuf;
use std::process::ExitCode;

use nas_cipher::service::{self, Config};
use tokio::signal::unix::{signal, SignalKind};

const USAGE: &str =
    "Usage: nas-cipher --version | nas-cipher serve --listen <socket> --keys <folder> --root <folder>";

enum Command {
    Version,
    Serve(Config),
}

fn parse(args: Vec<OsString>) -> Result<Command, String> {
    let mut args = args.into_iter();
    match args.next().as_deref().and_then(|arg| arg.to_str()) {
        Some("--version") => return Ok(Command::Version),
        Some("serve") => {}
        _ => return Err(USAGE.to_string()),
    }
    let (mut socket, mut keys, mut root) = (None, None, None);
    while let Some(arg) = args.next() {
        let slot = match arg.to_str() {
            Some("--listen") => &mut socket,
            Some("--keys") => &mut keys,
            Some("--root") => &mut root,
            _ => return Err(format!("Unrecognized argument {}", arg.to_string_lossy())),
        };
        let value = args
            .next()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("{} requires a path", arg.to_string_lossy()))?;
        *slot = Some(PathBuf::from(value));
    }
    match (socket, keys, root) {
        (Some(socket), Some(keys), Some(root)) => Ok(Command::Serve(Config { socket, keys, root })),
        _ => Err(USAGE.to_string()),
    }
}

/// Runs a command line and returns the exit status of the process.
async fn launch(args: Vec<OsString>, shutdown: impl Future<Output = ()> + Send + 'static) -> u8 {
    match parse(args) {
        Ok(Command::Version) => {
            println!("nas-cipher {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Ok(Command::Serve(config)) => match service::run(config, shutdown).await {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("<3>{error}");
                1
            }
        },
        Err(message) => {
            eprintln!("{message}");
            2
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(error) => {
            eprintln!("<3>unable to watch for the stop signal ({error})");
            return ExitCode::FAILURE;
        }
    };
    let shutdown = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    };
    ExitCode::from(launch(std::env::args_os().skip(1).collect(), shutdown).await)
}

#[cfg(test)]
#[path = "../tests/main.rs"]
mod tests;
