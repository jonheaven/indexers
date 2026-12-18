//! DogePoW: a token mined with SHA-256 proof of work (github.com/thedoginalsexplorer/dogepow/SPEC.md, draft 0.1).
//! The rules are in [`core`]; mainnet has no launch height yet, so the live index stays off.

pub mod core;
pub mod multi;
pub mod live;

pub use live::run_dogepow_index;

#[cfg(test)]
mod tests;
