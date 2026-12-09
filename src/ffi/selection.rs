//! Session-scoped, in-memory selector control for embedded hosts.

use std::{
    collections::HashSet,
    ffi::{c_char, c_long},
    sync::Arc,
};

use parking_lot::Mutex;

use crate::control::{catalog::Catalog, selection::SelectionOwner};

pub const BLAZECORE_CAP_SELECTOR_CONTROL: u64 = 1;
pub const BLAZECORE_CAP_NETWORK_CHANGE: u64 = 1 << 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum SelectorStatus {
    Applied = 0,
    InvalidArgument = -1,
    NotRunning = -2,
    Starting = -3,
    UnknownGroup = -4,
    UnknownMember = -5,
    NotSelector = -6,
    Busy = -7,
    Internal = -8,
}

enum State {
    Starting,
    Ready {
        owner: SelectionOwner,
        groups: HashSet<String>,
        selectors: HashSet<String>,
    },
    Closed,
}

pub(super) struct SessionSelection(Mutex<State>);

impl SessionSelection {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(State::Starting)))
    }

    pub(super) fn publish(&self, catalog: Option<Catalog>) -> std::io::Result<()> {
        let mut owner = SelectionOwner::new(None)?;
        let (groups, selectors) = match catalog {
            Some(catalog) => {
                owner.activate(catalog.selection.clone())?;
                let groups = catalog.nodes.keys().cloned().collect();
                let selectors = catalog.selection.definitions().keys().cloned().collect();
                (groups, selectors)
            }
            None => (HashSet::new(), HashSet::new()),
        };
        let mut state = self.0.lock();
        if matches!(*state, State::Closed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "embedded session stopped",
            ));
        }
        *state = State::Ready {
            owner,
            groups,
            selectors,
        };
        Ok(())
    }

    pub(super) fn close(&self) {
        *self.0.lock() = State::Closed;
    }

    fn select(&self, group: &str, member: &str) -> SelectorStatus {
        let Some(mut state) = self.0.try_lock() else {
            return SelectorStatus::Busy;
        };
        match &mut *state {
            State::Starting => SelectorStatus::Starting,
            State::Closed => SelectorStatus::NotRunning,
            State::Ready {
                owner,
                groups,
                selectors,
            } => select(owner, groups, selectors, group, member),
        }
    }
}

fn select(
    owner: &mut SelectionOwner,
    groups: &HashSet<String>,
    selectors: &HashSet<String>,
    group: &str,
    member: &str,
) -> SelectorStatus {
    if !groups.contains(group) {
        return SelectorStatus::UnknownGroup;
    }
    if !selectors.contains(group) {
        return SelectorStatus::NotSelector;
    }
    match owner.select(group, member) {
        Ok(()) => SelectorStatus::Applied,
        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
            SelectorStatus::UnknownMember
        }
        Err(_) => SelectorStatus::Internal,
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 127 && !name.chars().any(char::is_control)
}

pub(super) fn select_outbound(handle: c_long, group: &str, member: &str) -> SelectorStatus {
    if !valid_name(group) || !valid_name(member) {
        return SelectorStatus::InvalidArgument;
    }
    if super::common::in_callback() {
        return SelectorStatus::Busy;
    }
    let control = {
        let Some(service) = super::common::TUN_SERVICE.get() else {
            return SelectorStatus::NotRunning;
        };
        let Some(slot) = service.try_lock() else {
            return SelectorStatus::Busy;
        };
        let Some(active) = slot.as_ref().filter(|active| {
            active.id == handle && active.running.load(std::sync::atomic::Ordering::Acquire)
        }) else {
            return SelectorStatus::NotRunning;
        };
        active.selection.clone()
    };
    control.select(group, member)
}

/// Return supported embedded capabilities without starting a session.
///
/// Bit 0 enables selector control. Bit 1 enables underlay change notifications.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_get_capabilities() -> u64 {
    BLAZECORE_CAP_SELECTOR_CONTROL | BLAZECORE_CAP_NETWORK_CHANGE
}

/// Select a named member for new connections in the matching live session.
/// Names contain 1-127 UTF-8 bytes and no control characters.
/// Returns 0 on publication, or a SelectorStatus negative error code.
/// Calls from protected callbacks return -7. Busy calls are never queued.
///
/// # Safety
/// group and member must point to readable NUL-terminated strings for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_select_outbound(
    handle: c_long,
    group: *const c_char,
    member: *const c_char,
) -> i32 {
    let names = unsafe { read_name(group).zip(read_name(member)) };
    let Some((group, member)) = names else {
        return SelectorStatus::InvalidArgument as i32;
    };
    select_outbound(handle, group, member) as i32
}

unsafe fn read_name<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    for length in 0..=127 {
        if unsafe { *ptr.add(length) } == 0 {
            let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), length) };
            return std::str::from_utf8(bytes)
                .ok()
                .filter(|name| valid_name(name));
        }
    }
    None
}

#[cfg(test)]
mod tests;
