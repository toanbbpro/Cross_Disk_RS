use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("not found")]
    NotFound,
    #[error("already exists")]
    Exists,
    #[error("directory not empty")]
    NotEmpty,
    #[error("not a directory")]
    NotDir,
    #[error("is a directory")]
    IsDir,
    #[error("read-only volume or device")]
    ReadOnly,
    #[error("no space left on device")]
    NoSpace,
    #[error("invalid file name or path")]
    InvalidName,
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("corrupt filesystem metadata: {0}")]
    Corrupt(String),
    #[error("cryptography/unlock error: {0}")]
    Crypto(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("storage device was disconnected")]
    DeviceDisconnected,
}

pub type Result<T> = std::result::Result<T, Error>;
