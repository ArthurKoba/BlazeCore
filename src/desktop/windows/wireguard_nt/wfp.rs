//! Persistent WFP objects. Drop closes the management handle and never deletes protection.
use super::{
    identity::Identity,
    policy::{Condition, Field, Layer, Policy, Rule, Value},
};
use serde::{Deserialize, Serialize};
use std::{io, ptr};
use uuid::Uuid;
use windows_sys::{
    Win32::{
        Foundation::{
            FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
        },
        NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Objects {
    pub provider: Uuid,
    pub traffic: Uuid,
    pub sources: Uuid,
    pub filters: Vec<Uuid>,
    pub quiesce: Vec<Uuid>,
}
pub(super) struct Guard {
    engine: HANDLE,
    objects: Objects,
    policy: Policy,
    identity: Identity,
}
unsafe impl Send for Guard {}
unsafe impl Sync for Guard {}
fn guid(id: Uuid) -> GUID {
    GUID::from_u128(id.as_u128())
}
fn same(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}
fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn invalid() -> io::Error {
    io::Error::other("native WFP object ownership or specification changed; guards retained")
}
fn blob(bytes: &[u8]) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: bytes.len() as u32,
        data: bytes.as_ptr().cast_mut(),
    }
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}
impl Objects {
    pub(super) fn for_generation(generation: [u8; 32], filters: usize, quiesce: usize) -> Self {
        let id = |index: u32| {
            let mut input = generation.to_vec();
            input.extend_from_slice(&index.to_le_bytes());
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
            Uuid::from_bytes(digest.as_ref()[..16].try_into().unwrap())
        };
        Self {
            provider: id(0),
            traffic: id(1),
            sources: id(2),
            filters: (0..filters).map(|i| id(i as u32 + 3)).collect(),
            quiesce: (0..quiesce).map(|i| id((filters + i) as u32 + 3)).collect(),
        }
    }
}
impl Guard {
    pub(super) fn open(objects: Objects, policy: Policy, identity: Identity) -> io::Result<Self> {
        if objects.filters.len() != policy.rules.len()
            || objects.quiesce.len() != policy.quiesce.len()
        {
            return Err(invalid());
        }
        let mut engine = ptr::null_mut();
        // Flags=0: this is intentionally NOT a dynamic session.
        let session = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 5000,
            ..Default::default()
        };
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut engine,
            )
        })?;
        Ok(Self {
            engine,
            objects,
            policy,
            identity,
        })
    }
    pub(super) fn present(&self) -> io::Result<bool> {
        let mut raw = ptr::null_mut();
        let status =
            unsafe { FwpmProviderGetByKey0(self.engine, &guid(self.objects.provider), &mut raw) };
        if status == FWP_E_PROVIDER_NOT_FOUND as u32 {
            return Ok(false);
        }
        check(status)?;
        let _memory = Memory(raw.cast());
        Ok(true)
    }
    pub(super) fn presence(&self) -> io::Result<super::state::Presence> {
        if self.present()? {
            let quiesced = self.quiesce_present()?;
            self.verify_mode(quiesced)?;
            return Ok(if quiesced {
                super::state::Presence::Quiesced
            } else {
                super::state::Presence::Active
            });
        }
        for id in [self.objects.traffic, self.objects.sources] {
            if !absent(FWP_E_SUBLAYER_NOT_FOUND as u32, |raw| unsafe {
                FwpmSubLayerGetByKey0(self.engine, &guid(id), raw)
            })? {
                return Err(invalid());
            }
        }
        for id in self.objects.filters.iter().chain(&self.objects.quiesce) {
            if !absent(FWP_E_FILTER_NOT_FOUND as u32, |raw| unsafe {
                FwpmFilterGetByKey0(self.engine, &guid(*id), raw)
            })? {
                return Err(invalid());
            }
        }
        Ok(super::state::Presence::Absent)
    }
    pub(super) fn install(&self) -> io::Result<()> {
        self.transaction(|| {
            let mut name = wide(super::service::NAME);
            let tag = self.identity.stamp()?;
            let provider = FWPM_PROVIDER0 {
                providerKey: guid(self.objects.provider),
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: name.as_mut_ptr(),
                    description: ptr::null_mut(),
                },
                serviceName: name.as_mut_ptr(),
                providerData: blob(&tag),
            };
            check(unsafe { FwpmProviderAdd0(self.engine, &provider, ptr::null_mut()) })?;
            let mut provider_key = guid(self.objects.provider);
            for id in [self.objects.traffic, self.objects.sources] {
                let layer = FWPM_SUBLAYER0 {
                    subLayerKey: guid(id),
                    flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: name.as_mut_ptr(),
                        description: ptr::null_mut(),
                    },
                    providerKey: &mut provider_key,
                    providerData: blob(&tag),
                    weight: u16::MAX,
                };
                check(unsafe { FwpmSubLayerAdd0(self.engine, &layer, ptr::null_mut()) })?;
            }
            self.add_rules(&self.policy.rules, &self.objects.filters)?;
            self.add_rules(&self.policy.quiesce, &self.objects.quiesce)?;
            // Read back the installed specification before the transaction can
            // leave a persistent generation behind.
            self.verify_mode(true)
        })
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        self.verify_mode(false)
    }
    fn verify_mode(&self, quiesced: bool) -> io::Result<()> {
        self.identity.verify_current()?;
        self.verify_provider()?;
        let lowest_owned_weight = self.verify_sublayers()?;
        self.reject_foreign_sublayers(lowest_owned_weight)?;
        self.verify_membership(quiesced)?;
        self.verify_rules(&self.policy.rules, &self.objects.filters)?;
        if quiesced {
            self.verify_rules(&self.policy.quiesce, &self.objects.quiesce)?;
        }
        Ok(())
    }
    fn verify_rules(&self, rules: &[Rule], keys: &[Uuid]) -> io::Result<()> {
        for (index, rule) in rules.iter().enumerate() {
            let expected = Filter::new(rule, keys[index], &self.objects, &self.identity)?;
            let mut raw = ptr::null_mut();
            check(unsafe { FwpmFilterGetByKey0(self.engine, &expected.raw.filterKey, &mut raw) })?;
            if raw.is_null() {
                return Err(invalid());
            }
            let _memory = Memory(raw.cast());
            if !expected.matches(unsafe { &*raw }) {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(super) fn remove(&self) -> io::Result<()> {
        self.transaction(|| {
            self.verify_mode(true)?;
            for id in self.objects.filters.iter().chain(&self.objects.quiesce) {
                check(unsafe { FwpmFilterDeleteByKey0(self.engine, &guid(*id)) })?;
            }
            for id in [self.objects.sources, self.objects.traffic] {
                check(unsafe { FwpmSubLayerDeleteByKey0(self.engine, &guid(id)) })?;
            }
            check(unsafe { FwpmProviderDeleteByKey0(self.engine, &guid(self.objects.provider)) })
        })
    }
    fn add_rules(&self, rules: &[Rule], keys: &[Uuid]) -> io::Result<()> {
        for (rule, key) in rules.iter().zip(keys) {
            let filter = Filter::new(rule, *key, &self.objects, &self.identity)?;
            check(unsafe {
                FwpmFilterAdd0(self.engine, &filter.raw, ptr::null_mut(), ptr::null_mut())
            })?;
        }
        Ok(())
    }
    fn quiesce_present(&self) -> io::Result<bool> {
        let mut count = 0;
        for id in &self.objects.quiesce {
            if !absent(FWP_E_FILTER_NOT_FOUND as u32, |raw| unsafe {
                FwpmFilterGetByKey0(self.engine, &guid(*id), raw)
            })? {
                count += 1;
            }
        }
        if count != 0 && count != self.objects.quiesce.len() {
            return Err(invalid());
        }
        Ok(count != 0)
    }
    pub(super) fn quiesce(&self) -> io::Result<()> {
        if self.quiesce_present()? {
            return self.verify_mode(true);
        }
        self.transaction(|| {
            self.verify_mode(false)?;
            self.add_rules(&self.policy.quiesce, &self.objects.quiesce)
        })?;
        self.verify_mode(true)
    }
    pub(super) fn resume(&self) -> io::Result<()> {
        self.transaction(|| {
            self.verify_rules(&self.policy.quiesce, &self.objects.quiesce)?;
            for key in &self.objects.quiesce {
                check(unsafe { FwpmFilterDeleteByKey0(self.engine, &guid(*key)) })?;
            }
            // Validate the active state before committing the removal of the
            // quiesce rules. A failed verification rolls that removal back.
            self.verify_mode(false)
        })
    }
    fn transaction(&self, action: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        check(unsafe { FwpmTransactionBegin0(self.engine, 0) })?;
        let result = action().and_then(|_| check(unsafe { FwpmTransactionCommit0(self.engine) }));
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.engine) };
        }
        result
    }
    fn verify_provider(&self) -> io::Result<()> {
        let mut raw = ptr::null_mut();
        check(unsafe {
            FwpmProviderGetByKey0(self.engine, &guid(self.objects.provider), &mut raw)
        })?;
        if raw.is_null() {
            return Err(invalid());
        }
        let _memory = Memory(raw.cast());
        let p = unsafe { &*raw };
        let expected = wide(super::service::NAME);
        if p.flags != FWPM_PROVIDER_FLAG_PERSISTENT
            || !equal_blob(p.providerData, &self.identity.stamp()?)
            || !equal_wide(p.serviceName, &expected)
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn verify_sublayers(&self) -> io::Result<u16> {
        let mut lowest_owned_weight = u16::MAX;
        for id in [self.objects.traffic, self.objects.sources] {
            let mut raw = ptr::null_mut();
            check(unsafe { FwpmSubLayerGetByKey0(self.engine, &guid(id), &mut raw) })?;
            if raw.is_null() {
                return Err(invalid());
            }
            let _memory = Memory(raw.cast());
            let s = unsafe { &*raw };
            if s.flags != FWPM_SUBLAYER_FLAG_PERSISTENT
                || s.providerKey.is_null()
                || !same(unsafe { *s.providerKey }, guid(self.objects.provider))
                || !equal_blob(s.providerData, &self.identity.stamp()?)
            {
                return Err(invalid());
            }
            // BFE may assign distinct effective weights for sublayers requested
            // at maximum priority. Compare foreign policy against that readback.
            lowest_owned_weight = lowest_owned_weight.min(s.weight);
        }
        Ok(lowest_owned_weight)
    }
    fn verify_membership(&self, quiesced: bool) -> io::Result<()> {
        let mut enumeration = ptr::null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(self.engine, ptr::null(), &mut enumeration) })?;
        let result = self.inspect_membership(enumeration, quiesced);
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, enumeration) };
        result
    }
    fn inspect_membership(&self, enumeration: HANDLE, quiesced: bool) -> io::Result<()> {
        let mut membership = FilterMembership::new(&self.objects, &self.policy, quiesced);
        for _ in 0..256 {
            let mut entries = ptr::null_mut();
            let mut count = 0;
            check(unsafe {
                FwpmFilterEnum0(self.engine, enumeration, 256, &mut entries, &mut count)
            })?;
            let _memory = Memory(entries.cast());
            if count > 256 || (count != 0 && entries.is_null()) {
                return Err(invalid());
            }
            if count == 0 {
                return membership.finish();
            }
            for raw in unsafe { std::slice::from_raw_parts(entries, count as usize) } {
                if raw.is_null() {
                    return Err(invalid());
                }
                let filter = unsafe { &**raw };
                let provider = if filter.providerKey.is_null() {
                    None
                } else {
                    Some(uuid(unsafe { *filter.providerKey }))
                };
                membership.observe(uuid(filter.filterKey), provider, uuid(filter.subLayerKey))?;
            }
        }
        Err(io::Error::other(
            "WFP owned membership enumeration exceeds limit",
        ))
    }
    fn reject_foreign_sublayers(&self, lowest_owned_weight: u16) -> io::Result<()> {
        let mut enumeration = ptr::null_mut();
        check(unsafe {
            FwpmSubLayerCreateEnumHandle0(self.engine, ptr::null(), &mut enumeration)
        })?;
        let result = self.competing_sublayers(enumeration, lowest_owned_weight);
        unsafe { FwpmSubLayerDestroyEnumHandle0(self.engine, enumeration) };
        let foreign = result?;
        if foreign.is_empty() {
            return Ok(());
        }
        check(unsafe { FwpmFilterCreateEnumHandle0(self.engine, ptr::null(), &mut enumeration) })?;
        let result = self.inspect_overrides(enumeration, &foreign);
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, enumeration) };
        result
    }
    fn competing_sublayers(
        &self,
        enumeration: HANDLE,
        lowest_owned_weight: u16,
    ) -> io::Result<Vec<GUID>> {
        let mut foreign = Vec::new();
        for _ in 0..128 {
            let mut entries = ptr::null_mut();
            let mut count = 0;
            check(unsafe {
                FwpmSubLayerEnum0(self.engine, enumeration, 256, &mut entries, &mut count)
            })?;
            let _memory = Memory(entries.cast());
            if count > 256 || (count != 0 && entries.is_null()) {
                return Err(invalid());
            }
            if count == 0 {
                return Ok(foreign);
            }
            for p in unsafe { std::slice::from_raw_parts(entries, count as usize) } {
                if p.is_null() {
                    return Err(invalid());
                }
                let layer = unsafe { &**p };
                let own = [self.objects.traffic, self.objects.sources]
                    .iter()
                    .any(|id| same(guid(*id), layer.subLayerKey));
                if !own
                    && !layer.providerKey.is_null()
                    && same(unsafe { *layer.providerKey }, guid(self.objects.provider))
                {
                    return Err(invalid());
                }
                if layer.weight >= lowest_owned_weight && !own {
                    foreign.push(layer.subLayerKey);
                }
            }
        }
        Err(io::Error::other("WFP sublayer enumeration exceeds limit"))
    }
    fn inspect_overrides(&self, enumeration: HANDLE, foreign: &[GUID]) -> io::Result<()> {
        for _ in 0..256 {
            let mut entries = ptr::null_mut();
            let mut count = 0;
            check(unsafe {
                FwpmFilterEnum0(self.engine, enumeration, 256, &mut entries, &mut count)
            })?;
            let _memory = Memory(entries.cast());
            if count > 256 || (count != 0 && entries.is_null()) {
                return Err(invalid());
            }
            if count == 0 {
                return Ok(());
            }
            for p in unsafe { std::slice::from_raw_parts(entries, count as usize) } {
                if p.is_null() {
                    return Err(invalid());
                }
                if self.conflicting_override(unsafe { &**p }, foreign) {
                    return Err(io::Error::other(
                        "foreign WFP hard permit or callout at equal or higher priority conflicts with native protection",
                    ));
                }
            }
        }
        Err(io::Error::other("WFP filter enumeration exceeds limit"))
    }
    fn conflicting_override(&self, filter: &FWPM_FILTER0, foreign: &[GUID]) -> bool {
        let priority = foreign.iter().any(|id| same(*id, filter.subLayerKey));
        let relevant = self
            .policy
            .rules
            .iter()
            .any(|r| same(layer(r.layer), filter.layerKey));
        let hard_permit = filter.action.r#type == FWP_ACTION_PERMIT
            && filter.flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0;
        let callout = filter.action.r#type & FWP_ACTION_FLAG_CALLOUT != 0;
        priority && relevant && (hard_permit || callout)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.engine) };
    }
}
struct Memory(*mut core::ffi::c_void);
impl Drop for Memory {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0(&mut self.0) };
    }
}
fn equal_blob(blob: FWP_BYTE_BLOB, expected: &[u8]) -> bool {
    blob.size as usize == expected.len()
        && (expected.is_empty()
            || (!blob.data.is_null()
                && unsafe { std::slice::from_raw_parts(blob.data, expected.len()) } == expected))
}
struct Filter {
    raw: FWPM_FILTER0,
    _conditions: Vec<FWPM_FILTER_CONDITION0>,
    _display_name: Vec<u16>,
    _values: Vec<Storage>,
    _provider: Box<GUID>,
    _weight: Box<u64>,
    _tag: Vec<u8>,
}
impl Filter {
    fn new(rule: &Rule, id: Uuid, objects: &Objects, identity: &Identity) -> io::Result<Self> {
        rule.validate()?;
        let mut values = Vec::new();
        let mut conditions = Vec::new();
        for c in &rule.conditions {
            let storage = Storage::new(c, identity)?;
            conditions.push(storage.condition(c));
            values.push(storage);
        }
        let mut provider = Box::new(guid(objects.provider));
        let mut weight = Box::new(rule.weight);
        let mut tag = serde_json::to_vec(rule).map_err(io::Error::other)?;
        let mut display_name = super::service::wide(super::service::NAME);
        let raw = FWPM_FILTER0 {
            filterKey: guid(id),
            displayData: FWPM_DISPLAY_DATA0 {
                name: display_name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            providerKey: &mut *provider,
            providerData: blob(&tag),
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            layerKey: layer(rule.layer),
            subLayerKey: guid(if rule.sources {
                objects.sources
            } else {
                objects.traffic
            }),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut *weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: if rule.permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            ..Default::default()
        };
        // Default flags keep permits soft and blocks hard; never CLEAR_ACTION_RIGHT on a permit.
        tag.shrink_to_fit();
        let mut raw = raw;
        raw.providerData = blob(&tag);
        Ok(Self {
            raw,
            _conditions: conditions,
            _display_name: display_name,
            _values: values,
            _provider: provider,
            _weight: weight,
            _tag: tag,
        })
    }
    fn matches(&self, actual: &FWPM_FILTER0) -> bool {
        let expected = &self.raw;
        // BFE may index persistent filters on readback. The remaining flags
        // still have to match, including flags that alter enforcement.
        if actual.flags & !FWPM_FILTER_FLAG_INDEXED != expected.flags
            || !same(actual.layerKey, expected.layerKey)
            || !same(actual.subLayerKey, expected.subLayerKey)
            || actual.providerKey.is_null()
            || !same(unsafe { *actual.providerKey }, *self._provider)
            || !equal_blob(actual.providerData, &self._tag)
            || actual.action.r#type != expected.action.r#type
            || actual.weight.r#type != FWP_UINT64
            || unsafe { actual.weight.Anonymous.uint64 }.is_null()
            || unsafe { *actual.weight.Anonymous.uint64 } != *self._weight
            || actual.numFilterConditions != expected.numFilterConditions
            || actual.filterCondition.is_null()
        {
            return false;
        }
        let actual = unsafe {
            std::slice::from_raw_parts(actual.filterCondition, actual.numFilterConditions as usize)
        };
        self._conditions
            .iter()
            .all(|e| actual.iter().any(|a| condition_equal(a, e)))
    }
}
enum Storage {
    Small(FWP_CONDITION_VALUE0),
    U64(Box<u64>),
    V4(Box<FWP_V4_ADDR_AND_MASK>),
    V6(Box<FWP_V6_ADDR_AND_MASK>),
    Bytes(Box<FWP_BYTE_BLOB>, bool),
}
impl Storage {
    fn new(c: &Condition, identity: &Identity) -> io::Result<Self> {
        Ok(match c.value {
            Value::U8(v) => Self::Small(FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: v },
            }),
            Value::U16(v) => Self::Small(FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: v },
            }),
            Value::U32(v) => Self::Small(FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: v },
            }),
            Value::U64(v) => Self::U64(Box::new(v)),
            Value::Prefix(ipnetwork::IpNetwork::V4(p)) => {
                Self::V4(Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(p.network()),
                    mask: u32::from(p.mask()),
                }))
            }
            Value::Prefix(ipnetwork::IpNetwork::V6(p)) => {
                Self::V6(Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: p.network().octets(),
                    prefixLength: p.prefix(),
                }))
            }
            Value::App => Self::Bytes(Box::new(blob(&identity.app)), false),
            Value::Service => Self::Bytes(Box::new(blob(&identity.descriptor)), true),
        })
    }
    fn condition(&self, c: &Condition) -> FWPM_FILTER_CONDITION0 {
        let (kind, data) = match self {
            Self::Small(v) => {
                return FWPM_FILTER_CONDITION0 {
                    fieldKey: field(c.field),
                    matchType: matching(c),
                    conditionValue: *v,
                };
            }
            Self::U64(v) => (
                FWP_UINT64,
                FWP_CONDITION_VALUE0_0 {
                    uint64: (&**v as *const u64).cast_mut(),
                },
            ),
            Self::V4(v) => (
                FWP_V4_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: (&**v as *const FWP_V4_ADDR_AND_MASK).cast_mut(),
                },
            ),
            Self::V6(v) => (
                FWP_V6_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: (&**v as *const FWP_V6_ADDR_AND_MASK).cast_mut(),
                },
            ),
            Self::Bytes(v, sd) => (
                if *sd {
                    FWP_SECURITY_DESCRIPTOR_TYPE
                } else {
                    FWP_BYTE_BLOB_TYPE
                },
                FWP_CONDITION_VALUE0_0 {
                    byteBlob: (&**v as *const FWP_BYTE_BLOB).cast_mut(),
                },
            ),
        };
        FWPM_FILTER_CONDITION0 {
            fieldKey: field(c.field),
            matchType: matching(c),
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: kind,
                Anonymous: data,
            },
        }
    }
}
fn matching(c: &Condition) -> FWP_MATCH_TYPE {
    if c.field == Field::Flags {
        FWP_MATCH_FLAGS_ALL_SET
    } else if c.not {
        FWP_MATCH_NOT_EQUAL
    } else {
        FWP_MATCH_EQUAL
    }
}
fn condition_equal(a: &FWPM_FILTER_CONDITION0, b: &FWPM_FILTER_CONDITION0) -> bool {
    if !same(a.fieldKey, b.fieldKey)
        || a.matchType != b.matchType
        || a.conditionValue.r#type != b.conditionValue.r#type
    {
        return false;
    }
    let (a, b) = (a.conditionValue, b.conditionValue);
    // Both unions are selected by their checked discriminant, and WFP owns all readback storage.
    unsafe {
        match a.r#type {
            FWP_UINT8 => a.Anonymous.uint8 == b.Anonymous.uint8,
            FWP_UINT16 => a.Anonymous.uint16 == b.Anonymous.uint16,
            FWP_UINT32 => a.Anonymous.uint32 == b.Anonymous.uint32,
            FWP_UINT64 => {
                !a.Anonymous.uint64.is_null() && *a.Anonymous.uint64 == *b.Anonymous.uint64
            }
            FWP_V4_ADDR_MASK => {
                !a.Anonymous.v4AddrMask.is_null()
                    && (*a.Anonymous.v4AddrMask).addr == (*b.Anonymous.v4AddrMask).addr
                    && (*a.Anonymous.v4AddrMask).mask == (*b.Anonymous.v4AddrMask).mask
            }
            FWP_V6_ADDR_MASK => {
                !a.Anonymous.v6AddrMask.is_null()
                    && (*a.Anonymous.v6AddrMask).addr == (*b.Anonymous.v6AddrMask).addr
                    && (*a.Anonymous.v6AddrMask).prefixLength
                        == (*b.Anonymous.v6AddrMask).prefixLength
            }
            FWP_BYTE_BLOB_TYPE | FWP_SECURITY_DESCRIPTOR_TYPE => {
                !a.Anonymous.byteBlob.is_null()
                    && equal_blob(
                        *a.Anonymous.byteBlob,
                        std::slice::from_raw_parts(
                            (*b.Anonymous.byteBlob).data,
                            (*b.Anonymous.byteBlob).size as usize,
                        ),
                    )
            }
            _ => false,
        }
    }
}
fn field(f: Field) -> GUID {
    match f {
        Field::App => FWPM_CONDITION_ALE_APP_ID,
        Field::Service => FWPM_CONDITION_ALE_USER_ID,
        Field::Protocol => FWPM_CONDITION_IP_PROTOCOL,
        Field::LocalPort => FWPM_CONDITION_IP_LOCAL_PORT,
        Field::RemotePort => FWPM_CONDITION_IP_REMOTE_PORT,
        Field::Remote => FWPM_CONDITION_IP_REMOTE_ADDRESS,
        Field::NextHop => FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
        Field::Arrival => FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
        Field::Egress => FWPM_CONDITION_IP_FORWARD_INTERFACE,
        Field::Ingress => FWPM_CONDITION_SOURCE_INTERFACE_INDEX,
        Field::Source => FWPM_CONDITION_IP_SOURCE_ADDRESS,
        Field::Destination => FWPM_CONDITION_IP_DESTINATION_ADDRESS,
        Field::Compartment => FWPM_CONDITION_COMPARTMENT_ID,
        Field::Flags => FWPM_CONDITION_FLAGS,
    }
}
fn layer(l: Layer) -> GUID {
    match l {
        Layer::Bind4 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        Layer::Bind6 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        Layer::Connect4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::Connect6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::Receive4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::Receive6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        Layer::Forward4 => FWPM_LAYER_IPFORWARD_V4,
        Layer::Forward6 => FWPM_LAYER_IPFORWARD_V6,
    }
}

fn equal_wide(actual: *const u16, expected: &[u16]) -> bool {
    if actual.is_null() {
        return false;
    }
    for (index, value) in expected.iter().enumerate() {
        let actual = unsafe { *actual.add(index) };
        if actual != *value {
            return false;
        }
        if actual == 0 {
            return index + 1 == expected.len();
        }
    }
    false
}

fn absent<T>(not_found: u32, read: impl FnOnce(*mut *mut T) -> u32) -> io::Result<bool> {
    let mut raw = ptr::null_mut();
    let status = read(&mut raw);
    if status == not_found {
        return Ok(true);
    }
    check(status)?;
    let _memory = Memory(raw.cast());
    Ok(false)
}
fn uuid(g: GUID) -> Uuid {
    Uuid::from_fields(g.data1, g.data2, g.data3, &g.data4)
}
struct FilterMembership {
    provider: Uuid,
    sublayers: [Uuid; 2],
    expected: std::collections::BTreeMap<Uuid, Uuid>,
    seen: std::collections::BTreeSet<Uuid>,
}
impl FilterMembership {
    fn new(objects: &Objects, policy: &Policy, quiesced: bool) -> Self {
        let expected = objects
            .filters
            .iter()
            .zip(&policy.rules)
            .map(|(key, rule)| {
                (
                    *key,
                    if rule.sources {
                        objects.sources
                    } else {
                        objects.traffic
                    },
                )
            })
            .collect();
        let mut expected: std::collections::BTreeMap<Uuid, Uuid> = expected;
        if quiesced {
            expected.extend(
                objects
                    .quiesce
                    .iter()
                    .zip(&policy.quiesce)
                    .map(|(key, rule)| {
                        (
                            *key,
                            if rule.sources {
                                objects.sources
                            } else {
                                objects.traffic
                            },
                        )
                    }),
            );
        }
        Self {
            provider: objects.provider,
            sublayers: [objects.traffic, objects.sources],
            expected,
            seen: std::collections::BTreeSet::new(),
        }
    }
    fn observe(&mut self, key: Uuid, provider: Option<Uuid>, sublayer: Uuid) -> io::Result<()> {
        if provider != Some(self.provider) && !self.sublayers.contains(&sublayer) {
            return Ok(());
        }
        if provider != Some(self.provider)
            || self.expected.get(&key) != Some(&sublayer)
            || !self.seen.insert(key)
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn finish(&self) -> io::Result<()> {
        if self.seen.len() != self.expected.len() {
            return Err(invalid());
        }
        Ok(())
    }
}
#[cfg(test)]
mod membership_tests {
    use super::*;
    fn fixture() -> (Objects, Policy) {
        (
            Objects {
                provider: Uuid::from_u128(1),
                traffic: Uuid::from_u128(2),
                sources: Uuid::from_u128(3),
                filters: vec![Uuid::from_u128(4)],
                quiesce: vec![],
            },
            Policy {
                ports: vec![],
                quiesce: vec![],
                rules: vec![Rule {
                    layer: Layer::Connect4,
                    sources: false,
                    permit: false,
                    weight: 1,
                    conditions: vec![],
                }],
            },
        )
    }
    #[test]
    fn extra_filter_inside_owned_sublayer_is_rejected_even_with_foreign_provider() {
        let (objects, policy) = fixture();
        let mut membership = FilterMembership::new(&objects, &policy, false);
        membership
            .observe(objects.filters[0], Some(objects.provider), objects.traffic)
            .unwrap();
        assert!(membership.finish().is_ok());
        assert!(
            membership
                .observe(
                    Uuid::from_u128(9),
                    Some(Uuid::from_u128(8)),
                    objects.traffic
                )
                .is_err()
        );
    }
    #[test]
    fn provider_membership_missing_filter_and_wrong_sublayer_are_rejected() {
        let (objects, policy) = fixture();
        let mut membership = FilterMembership::new(&objects, &policy, false);
        assert!(membership.finish().is_err());
        assert!(
            membership
                .observe(objects.filters[0], Some(objects.provider), objects.sources)
                .is_err()
        );
        assert!(
            membership
                .observe(
                    Uuid::from_u128(9),
                    Some(objects.provider),
                    Uuid::from_u128(10)
                )
                .is_err()
        );
    }
}
