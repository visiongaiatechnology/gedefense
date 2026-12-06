//! Wave 3a extraction: the privileged IPC surface of the Rust core.

pub(crate) mod dispatch_lockdown;
pub(crate) mod dispatch_net;
pub(crate) mod dispatch_quarantine;
pub(crate) mod dispatch_titan;
pub(crate) mod dispatch_xdr;
pub(crate) mod mac;
pub(crate) mod server;
