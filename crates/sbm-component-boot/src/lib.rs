//! `sbm-component-boot`: the read-only dm-verity TCB helper that verifies signed Linux
//! component overrides into RAM at boot (§6.2), supervises `sbm-cored` and
//! `sbm-recovery-ui` as PID 1 (§7.1), applies staged `cored` reloads and performs
//! crash-loop rollback. The library is shared with `sbm-cored` so both sides use the
//! same RAM store, state and verification code.

#![forbid(unsafe_code)]

pub mod boot;
pub mod candidate;
pub mod console;
pub mod esp;
pub mod fsutil;
pub mod gpt;
pub mod inputs;
pub mod layout;
pub mod lock;
pub mod log;
pub mod policy;
pub mod ramstore;
pub mod rollback;
pub mod staged;
pub mod state;
#[cfg(target_os = "linux")]
pub mod supervise;
pub mod sys;
pub mod users;

#[cfg(test)]
mod testing;
#[cfg(test)]
mod testutil;
