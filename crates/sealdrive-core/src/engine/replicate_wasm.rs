//! The browser has no offline copies: every session uses the storage itself.

use std::sync::Arc;

use super::{LockedVault, Vault, VerifyReport};
use crate::error::{Error, Result};
use crate::format::keyslot::KeyBundle;
use crate::ids::Id;
use crate::localstore::LocalStore;

#[expect(clippy::unused_async, clippy::unused_async_trait_impl, clippy::unused_self, reason = "same signatures as the native version")]
impl LockedVault {
    pub(super) async fn with_current_slots(&self) -> Option<Self> {
        None
    }

    pub(super) const fn keep_in_copy(&self, _opened: &[(KeyBundle, Option<Id>)]) {}
}

#[expect(
    clippy::unused_async,
    clippy::unused_async_trait_impl,
    clippy::unnecessary_wraps,
    clippy::unused_self,
    reason = "same signatures as the native version"
)]
impl Vault {
    pub(super) const fn is_offline_copy(&self) -> bool {
        false
    }

    pub(super) async fn lock_listing(&self) -> Result<Option<()>> {
        Ok(None)
    }

    pub(super) const fn storage_removals(&self) -> Result<u64> {
        Ok(0)
    }

    pub(super) async fn repair_in_copy(&self, _pack: Id, _error: &Error) -> Result<bool> {
        Ok(false)
    }

    pub(super) async fn verify_copy(&self, _report: &mut VerifyReport) -> Result<()> {
        Ok(())
    }

    pub(super) async fn begin_direct(&self) -> Result<Option<Self>> {
        Ok(None)
    }

    pub(super) async fn end_direct(&self, _direct: &Self) {}

    pub(super) fn direct_store(&self) -> Arc<dyn LocalStore> {
        self.inner.local.clone()
    }
}
