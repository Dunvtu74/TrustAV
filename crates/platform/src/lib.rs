//! Windows platform layer shared by the TrustAV engine, service, UI and AMSI
//! provider. Everything here is safe to call from user-mode processes.

pub mod authenticode;
pub mod autostart;
pub mod cleanup;
pub mod dpapi;
pub mod network;
pub mod pipe;
pub mod processes;
pub mod sys;
pub mod tasks_com;

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("{0}")]
    Message(String),
}
