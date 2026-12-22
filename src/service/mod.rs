//! The engine as a service. It keeps the keys of the NAS and works on the files of the storage,
//! answering on a Unix socket that only the launcher may reach.

pub mod error;
mod jobs;
mod opening;
mod paths;
mod routes;
mod secrets;

use std::error::Error;
use std::fs::Permissions;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use nas_app_core::{prepare_socket, LauncherOnly};
use tokio::net::UnixListener;

use self::error::ApiError;
use self::jobs::Jobs;
use self::opening::{Keyring, DEFAULT_KEY, RECOVERY_KEY, RULE_PREFIX};
use self::secrets::{Remembered, Throttle};
use crate::store::KeyStore;

pub use self::secrets::{MIN_PASSWORD, REMEMBER_FOR};

/// Where the service listens, keeps its keys and finds the files it may touch.
#[derive(Clone, Debug)]
pub struct Config {
    pub socket: PathBuf,
    pub keys: PathBuf,
    pub root: PathBuf,
}

pub struct ServiceState {
    store: KeyStore,
    root: PathBuf,
    remembered: Remembered,
    throttle: Throttle,
    jobs: Jobs,
    /// Held while keys are created, changed or removed, so that two changes never overlap.
    changes: tokio::sync::Mutex<()>,
}

impl ServiceState {
    pub fn new(keys: PathBuf, root: PathBuf) -> Self {
        Self {
            store: KeyStore::new(keys),
            root,
            remembered: Remembered::default(),
            throttle: Throttle::default(),
            jobs: Jobs::default(),
            changes: tokio::sync::Mutex::new(()),
        }
    }

    /// The public keys files are encrypted for, refused until the engine is activated.
    fn keyring(&self) -> Result<Keyring, ApiError> {
        let names = self.store.names()?;
        let recovery = self.store.public(RECOVERY_KEY)?;
        let (Some(recovery), true) = (recovery, names.iter().any(|name| name == DEFAULT_KEY))
        else {
            return Err(ApiError::NotActive);
        };
        let mut keys = Vec::new();
        for name in names
            .into_iter()
            .filter(|name| name == DEFAULT_KEY || name.starts_with(RULE_PREFIX))
        {
            if let Some(public) = self.store.public(&name)? {
                keys.push((name, public));
            }
        }
        Ok(Keyring { keys, recovery })
    }
}

pub fn router(state: Arc<ServiceState>) -> Router {
    routes::router(state)
}

/// Serves the API until `shutdown` completes, then removes the socket.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    prepare_socket(&config.socket).await?;
    let listener = UnixListener::bind(&config.socket)?;
    // The folder of the socket admits only the launcher and the service, and every connection is
    // checked against the user of the peer, so the socket itself stays open to its folder.
    tokio::fs::set_permissions(&config.socket, Permissions::from_mode(0o666)).await?;
    let state = Arc::new(ServiceState::new(config.keys, config.root));
    println!("nas-cipher listening on {}", config.socket.display());
    let result = axum::serve(LauncherOnly::new(listener), router(state))
        .with_graceful_shutdown(shutdown)
        .await;
    if let Err(error) = tokio::fs::remove_file(&config.socket).await {
        eprintln!("<4>unable to remove the socket ({error})");
    }
    Ok(result?)
}

#[cfg(test)]
#[path = "../../tests/service/routes.rs"]
mod tests;
