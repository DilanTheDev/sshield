//! The system SSH agent: `SSH_AUTH_SOCK` on Unix, the OpenSSH agent pipe or Pageant on Windows.
//! Hardware keys (FIDO2 / YubiKey) and password-manager agents are reached through it.

use russh::keys::agent::client::{AgentClient, AgentStream};

pub type DynAgent = AgentClient<Box<dyn AgentStream + Send + Unpin + 'static>>;

/// Connect to whichever agent this machine runs.
pub async fn connect() -> Result<DynAgent, String> {
    #[cfg(unix)]
    {
        AgentClient::connect_env()
            .await
            .map(|a| a.dynamic())
            .map_err(|e| format!("no SSH agent available ({e}); start one or set SSH_AUTH_SOCK"))
    }
    #[cfg(windows)]
    {
        if let Ok(a) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            return Ok(a.dynamic());
        }
        AgentClient::connect_pageant().await.map(|a| a.dynamic()).map_err(|e| {
            format!("no SSH agent available ({e}); start the OpenSSH Authentication Agent service or Pageant")
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("SSH agents are not supported on this platform".into())
    }
}

/// True when an agent can be reached right now (used to explain failures early in the UI).
pub async fn available() -> bool {
    connect().await.is_ok()
}
