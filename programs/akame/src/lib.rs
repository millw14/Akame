//! # Akame On-Chain Program
//!
//! Anchor program stub for the Akame red-team auditor. This program will serve
//! as the on-chain component for audit result attestation and governance.
//!
//! ## Security Considerations
//! - All instructions require explicit signer validation.
//! - PDA seeds are deterministic and documented per account.
//! - No unguarded `unwrap` or `panic` in any instruction handler.

use anchor_lang::prelude::*;

declare_id!("AkMe111111111111111111111111111111111111111");

#[program]
pub mod akame {
    use super::*;

    /// Initializes the Akame audit registry.
    ///
    /// # Security
    /// - `authority` must be a signer.
    /// - `registry` PDA is derived from a fixed seed to prevent duplicates.
    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        registry.authority = ctx.accounts.authority.key();
        registry.audit_count = 0;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + AuditRegistry::INIT_SPACE,
        seeds = [b"audit-registry"],
        bump,
    )]
    pub registry: Account<'info, AuditRegistry>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[account]
#[derive(InitSpace)]
pub struct AuditRegistry {
    pub authority: Pubkey,
    pub audit_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_space() {
        // Pubkey (32) + u64 (8) = 40, plus 8-byte discriminator = 48
        assert_eq!(8 + AuditRegistry::INIT_SPACE, 48);
    }
}
