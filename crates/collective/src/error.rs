//! The error of every operation of the library.

use std::fmt;
use std::io;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A local I/O error
    Io(String),
    /// A bad key, certificate, file or option
    Config(String),
    /// No session could be made with the peer
    Unreachable(String),
    /// The session or the stream is gone, and why
    Closed(String),
    /// The peer sent something we did not expect
    Protocol(String),
    /// The relay (or the peer) refused what was asked
    Refused(String),
    /// No such member in the collective
    Unknown(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Worth trying again
    pub fn is_closed(&self) -> bool {
        matches!(self, Error::Closed(_) | Error::Unreachable(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(m) => write!(f, "{m}"),
            Error::Config(m) => write!(f, "{m}"),
            Error::Unreachable(m) => write!(f, "unreachable: {m}"),
            Error::Closed(m) => write!(f, "closed: {m}"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
            Error::Refused(m) => write!(f, "refused: {m}"),
            Error::Unknown(m) => write!(f, "unknown member: {m}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e.to_string())
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> io::Error {
        let kind = match e {
            Error::Closed(_) => io::ErrorKind::ConnectionReset,
            Error::Unreachable(_) => io::ErrorKind::TimedOut,
            Error::Refused(_) => io::ErrorKind::ConnectionRefused,
            Error::Unknown(_) => io::ErrorKind::NotFound,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e.to_string())
    }
}
