#![cfg(test)]

use std::sync::Arc;

use super::ResourceScope;
use crate::config::GlobalLimits;

/// A fresh, independent runtime owner for each explicit test fixture.
pub(crate) fn new_scope(limits: GlobalLimits) -> Arc<ResourceScope> {
    ResourceScope::new(limits).expect("valid test resource limits")
}
