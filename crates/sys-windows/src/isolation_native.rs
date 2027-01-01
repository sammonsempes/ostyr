#![cfg(windows)]
use crate::isolation_plan::{render_plan, MAX_LISTED_FILTERS, PROVIDER_KEY, SUBLAYER_KEY, SUBLAYER_WEIGHT};
use crate::isolation_status::{check_existing, compare_listing, is_ours, judge_listing};
use crate::isolation_types::{
    FilterSpec, IsolationError, IsolationPlan, IsolationStatus, ListedStatus, MismatchReason, PortRanges, ProviderInfo, ReleaseOutcome, SubLayerInfo,
    ADDRESS_BYTES,
};
use crate::isolation_wire::{
    blob_size, data_type, from_wire, range_value, to_wire, windows_failure, WireCondition, WireFilter, WireValue, DATA_BYTE_ARRAY16, DATA_RANGE,
    DATA_SECURITY_DESCRIPTOR, DATA_UINT16, DATA_UINT32, DATA_UINT8, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND,
    LISTING_PAGE, MAX_LISTED_SUBLAYERS, MAX_WIRE_CONDITIONS, MAX_WIRE_DESCRIPTOR_BYTES, TRANSACTION_WAIT_MILLIS,
};
use crate::port_range_native::read_port_ranges;
use crate::range_workers::PORT_RANGE_DEADLINE;
use crate::types::{FilterRow, Guid};
use std::ffi::c_void;
use std::ptr::{from_mut, from_ref, null_mut};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmProviderGetByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerCreateEnumHandle0, FwpmSubLayerDeleteByKey0, FwpmSubLayerDestroyEnumHandle0, FwpmSubLayerEnum0, FwpmSubLayerGetByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAGS, FWPM_PROVIDER0, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_SESSION0, FWPM_SUBLAYER0,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_ACTION_TYPE, FWP_BYTE_ARRAY16, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_DATA_TYPE,
    FWP_MATCH_TYPE, FWP_RANGE0, FWP_UINT64, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;


const OBJECT_NAME: &str = "Ostyr isolation";


const TRANSACTION_READ_ONLY: u32 = 1;


const TRANSACTION_WRITE: u32 = 0;


const EXTRA_PAGES: usize = 2;


struct Engine {
    handle: HANDLE,
}


impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle came from `FwpmEngineOpen0` and this is its only owner.
        let code = unsafe { FwpmEngineClose0(self.handle) };
        if code != 0 {
            tracing::warn!(code, "FwpmEngineClose0 failed");
        }
    }
}


struct Transaction<'engine> {
    engine: &'engine Engine,
    finished: bool,
}


impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            // SAFETY: the engine handle is open for the whole life of the borrow.
            let code = unsafe { FwpmTransactionAbort0(self.engine.handle) };
            if code != 0 {
                tracing::warn!(code, "FwpmTransactionAbort0 failed");
            }
        }
    }
}


struct Freed<Entry> {
    pointer: *mut Entry,
}


impl<Entry> Drop for Freed<Entry> {
    fn drop(&mut self) {
        let mut memory = self.pointer.cast::<c_void>();
        if !memory.is_null() {
            // SAFETY: the pointer came from a platform call that allocates with `FwpmFreeMemory0`'s allocator and nothing else frees it.
            unsafe { FwpmFreeMemory0(&mut memory) };
        }
    }
}


struct FilterEnum {
    engine: HANDLE,
    handle: HANDLE,
}


impl Drop for FilterEnum {
    fn drop(&mut self) {
        // SAFETY: the enumeration handle came from `FwpmFilterCreateEnumHandle0` on this engine handle, still open (the enumeration is a local of its caller).
        let code = unsafe { FwpmFilterDestroyEnumHandle0(self.engine, self.handle) };
        if code != 0 {
            tracing::warn!(code, "FwpmFilterDestroyEnumHandle0 failed");
        }
    }
}


struct SubLayerEnum {
    engine: HANDLE,
    handle: HANDLE,
}


impl Drop for SubLayerEnum {
    fn drop(&mut self) {
        // SAFETY: the enumeration handle came from `FwpmSubLayerCreateEnumHandle0` on this engine handle, still open (a local of its caller).
        let code = unsafe { FwpmSubLayerDestroyEnumHandle0(self.engine, self.handle) };
        if code != 0 {
            tracing::warn!(code, "FwpmSubLayerDestroyEnumHandle0 failed");
        }
    }
}


struct ConditionOwner {
    array: FWP_BYTE_ARRAY16,
    bytes: Vec<u8>,
    blob: FWP_BYTE_BLOB,
    range: FWP_RANGE0,
}


fn check(operation: &'static str, code: u32) -> Result<(), IsolationError> {
    if code == 0 {
        Ok(())
    } else {
        Err(windows_failure(operation, code))
    }
}


fn guid(key: Guid) -> GUID {
    GUID::from_u128(key)
}


fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}


fn display_data(name: &mut [u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: PWSTR(name.as_mut_ptr()),
        description: PWSTR::null(),
    }
}


fn open_engine() -> Result<Engine, IsolationError> {
    let session = FWPM_SESSION0 {
        txnWaitTimeoutInMSec: TRANSACTION_WAIT_MILLIS,
        ..Default::default()
    };
    let mut handle = HANDLE::default();
    // SAFETY: the server name is null (this machine), `session` and `handle` are locals valid for the call, no identity is passed.
    let code = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(from_ref(&session)), &mut handle) };
    check("FwpmEngineOpen0", code)?;
    Ok(Engine { handle })
}


fn begin_transaction(engine: &Engine, flags: u32) -> Result<Transaction<'_>, IsolationError> {
    // SAFETY: the engine handle is open for the call.
    let code = unsafe { FwpmTransactionBegin0(engine.handle, flags) };
    check("FwpmTransactionBegin0", code)?;
    Ok(Transaction { engine, finished: false })
}


fn commit(mut transaction: Transaction<'_>) -> Result<(), IsolationError> {
    // SAFETY: the engine handle is open for the call (the transaction borrows it).
    let code = unsafe { FwpmTransactionCommit0(transaction.engine.handle) };
    transaction.finished = code == 0;
    check("FwpmTransactionCommit0", code)
}


fn read_guid_pointer(pointer: *mut GUID) -> Option<Guid> {
    // SAFETY: the pointer is null or points to a GUID inside the entry the caller still holds.
    unsafe { pointer.as_ref() }.map(GUID::to_u128)
}


fn read_weight(value: &FWP_VALUE0) -> Option<u64> {
    if value.r#type == FWP_UINT64 {
        // SAFETY: the type tag says the 64-bit member is the live one.
        let pointer = unsafe { value.Anonymous.uint64 };
        // SAFETY: the pointer is null or points to the weight inside the entry the caller still holds.
        unsafe { pointer.as_ref() }.copied()
    } else {
        None
    }
}


fn read_array16(pointer: *mut FWP_BYTE_ARRAY16) -> WireValue {
    // SAFETY: the type tag says the pointer is null or points to the 16 bytes inside the entry the caller still holds.
    let found = unsafe { pointer.as_ref() };
    found.map_or(WireValue::Unsupported(DATA_BYTE_ARRAY16), |array| WireValue::Array16(array.byteArray16))
}


fn read_blob(pointer: *mut FWP_BYTE_BLOB) -> WireValue {
    // SAFETY: the type tag says the pointer is null or points to a blob header inside the entry the caller still holds.
    let header = unsafe { pointer.as_ref() };
    match header {
        Some(blob) if !blob.data.is_null() && blob.size as usize <= MAX_WIRE_DESCRIPTOR_BYTES => {
            // SAFETY: `data` is non-null and the platform wrote `size` bytes there; `size` is bounded just above.
            WireValue::Blob(unsafe { std::slice::from_raw_parts(blob.data.cast_const(), blob.size as usize) }.to_vec())
        }
        _other => WireValue::Unsupported(DATA_SECURITY_DESCRIPTOR),
    }
}


fn read_range(pointer: *mut FWP_RANGE0) -> WireValue {
    // SAFETY: the type tag says the pointer is null or points to a range inside the entry the caller still holds.
    let found = unsafe { pointer.as_ref() };
    found.map_or(WireValue::Unsupported(DATA_RANGE), |range| {
        let low_type = range.valueLow.r#type.0;
        let high_type = range.valueHigh.r#type.0;
        let uint16 = low_type == DATA_UINT16 && high_type == DATA_UINT16;
        // SAFETY: both bounds carry the 16-bit type tag when `uint16` holds, so the 16-bit member is the live one; otherwise nothing is read.
        let low = if uint16 { unsafe { range.valueLow.Anonymous.uint16 } } else { 0 };
        // SAFETY: as above for the upper bound.
        let high = if uint16 { unsafe { range.valueHigh.Anonymous.uint16 } } else { 0 };
        range_value(low_type, high_type, low, high)
    })
}


fn read_value(value: &FWP_CONDITION_VALUE0) -> WireValue {
    let kind = value.r#type.0;
    let members = &value.Anonymous;
    if kind == DATA_UINT8 {
        // SAFETY: the type tag says the 8-bit member is the live one.
        WireValue::Uint8(unsafe { members.uint8 })
    } else if kind == DATA_UINT16 {
        // SAFETY: the type tag says the 16-bit member is the live one.
        WireValue::Uint16(unsafe { members.uint16 })
    } else if kind == DATA_RANGE {
        // SAFETY: the type tag says the range member is the live one.
        read_range(unsafe { members.rangeValue })
    } else if kind == DATA_UINT32 {
        // SAFETY: the type tag says the 32-bit member is the live one.
        WireValue::Uint32(unsafe { members.uint32 })
    } else if kind == DATA_BYTE_ARRAY16 {
        // SAFETY: the type tag says the 16-byte array member is the live one.
        read_array16(unsafe { members.byteArray16 })
    } else if kind == DATA_SECURITY_DESCRIPTOR {
        // SAFETY: the type tag says the security descriptor member is the live one.
        read_blob(unsafe { members.sd })
    } else {
        WireValue::Unsupported(kind)
    }
}


fn read_condition(condition: &FWPM_FILTER_CONDITION0) -> WireCondition {
    WireCondition {
        field: condition.fieldKey.to_u128(),
        match_type: condition.matchType.0,
        value: read_value(&condition.conditionValue),
    }
}


fn read_conditions(pointer: *mut FWPM_FILTER_CONDITION0, declared: usize) -> Vec<WireCondition> {
    let count = declared.min(MAX_WIRE_CONDITIONS);
    if count == 0 || pointer.is_null() {
        Vec::new()
    } else {
        // SAFETY: the pointer is non-null and the platform wrote `declared` conditions there; `count` never exceeds `declared` and is bounded.
        let conditions = unsafe { std::slice::from_raw_parts(pointer.cast_const(), count) };
        conditions.iter().map(read_condition).collect()
    }
}


fn read_filter(filter: &FWPM_FILTER0) -> FilterRow {
    let declared = filter.numFilterConditions as usize;
    let wire = WireFilter {
        layer: filter.layerKey.to_u128(),
        sublayer: filter.subLayerKey.to_u128(),
        provider: read_guid_pointer(filter.providerKey),
        action: filter.action.r#type.0,
        weight: read_weight(&filter.weight),
        flags: filter.flags.0,
        conditions: read_conditions(filter.filterCondition, declared),
        declared_conditions: declared,
    };
    (filter.filterId, from_wire(wire))
}


fn page_entries<Entry>(freed: &Freed<Entry>, returned: u32) -> Result<&[Entry], IsolationError> {
    if returned == 0 {
        Ok(&[])
    } else if freed.pointer.is_null() || returned > LISTING_PAGE {
        Err(IsolationError::Unreadable { what: "listing page" })
    } else {
        // SAFETY: the pointer is non-null, the platform returned `returned` entries there and the count is bounded by the page size asked for.
        Ok(unsafe { std::slice::from_raw_parts(freed.pointer.cast_const(), returned as usize) })
    }
}


fn filter_page(engine: &Engine, enumeration: &FilterEnum) -> Result<Vec<FilterRow>, IsolationError> {
    let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
    let mut returned = 0u32;
    // SAFETY: both handles are open, `entries` and `returned` are locals valid for the call.
    let code = unsafe { FwpmFilterEnum0(engine.handle, enumeration.handle, LISTING_PAGE, &mut entries, &mut returned) };
    let freed = Freed { pointer: entries };
    check("FwpmFilterEnum0", code)?;
    page_entries(&freed, returned)?
        .iter()
        .map(|entry| {
            let pointer: *mut FWPM_FILTER0 = *entry;
            // SAFETY: the entry is null or points to a filter inside the page, which `freed` keeps alive until after this read.
            let found = unsafe { pointer.as_ref() };
            found.map(read_filter).ok_or(IsolationError::Unreadable { what: "filter" })
        })
        .collect()
}


fn collect_pages<Entry>(cap: usize, mut next_page: impl FnMut() -> Result<Vec<Entry>, IsolationError>) -> Result<Vec<Entry>, IsolationError> {
    let max_pages = cap / LISTING_PAGE as usize + EXTRA_PAGES;
    let (mut collected, _finished) = (0..max_pages).try_fold((Vec::new(), false), |(mut rows, finished), _page| {
        if finished {
            Ok((rows, true))
        } else {
            let page = next_page()?;
            let full = page.len() == LISTING_PAGE as usize;
            rows.extend(page);
            let done = !full || rows.len() > cap;
            Ok::<_, IsolationError>((rows, done))
        }
    })?;
    collected.truncate(cap + 1);
    Ok(collected)
}


fn list_filters(engine: &Engine) -> Result<Vec<FilterRow>, IsolationError> {
    let mut handle = HANDLE::default();
    // SAFETY: the engine handle is open, the template is absent (every filter) and `handle` is a local valid for the call.
    let code = unsafe { FwpmFilterCreateEnumHandle0(engine.handle, None, &mut handle) };
    check("FwpmFilterCreateEnumHandle0", code)?;
    let enumeration = FilterEnum {
        engine: engine.handle,
        handle,
    };
    collect_pages(MAX_LISTED_FILTERS, || filter_page(engine, &enumeration))
}


fn bounded_listing(engine: &Engine) -> Result<Vec<FilterRow>, IsolationError> {
    let rows = list_filters(engine)?;
    if rows.len() > MAX_LISTED_FILTERS {
        Err(IsolationError::Mismatch(MismatchReason::ListingTooLarge {
            count: rows.len(),
            max: MAX_LISTED_FILTERS,
        }))
    } else {
        Ok(rows)
    }
}


fn sublayer_info(sublayer: &FWPM_SUBLAYER0) -> SubLayerInfo {
    SubLayerInfo {
        key: sublayer.subLayerKey.to_u128(),
        provider: read_guid_pointer(sublayer.providerKey),
        weight: sublayer.weight,
        persistent: sublayer.flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0,
    }
}


fn sublayer_page(engine: &Engine, enumeration: &SubLayerEnum) -> Result<Vec<SubLayerInfo>, IsolationError> {
    let mut entries: *mut *mut FWPM_SUBLAYER0 = null_mut();
    let mut returned = 0u32;
    // SAFETY: both handles are open, `entries` and `returned` are locals valid for the call.
    let code = unsafe { FwpmSubLayerEnum0(engine.handle, enumeration.handle, LISTING_PAGE, &mut entries, &mut returned) };
    let freed = Freed { pointer: entries };
    check("FwpmSubLayerEnum0", code)?;
    page_entries(&freed, returned)?
        .iter()
        .map(|entry| {
            let pointer: *mut FWPM_SUBLAYER0 = *entry;
            // SAFETY: the entry is null or points to a sublayer inside the page, which `freed` keeps alive until after this read.
            let found = unsafe { pointer.as_ref() };
            found.map(sublayer_info).ok_or(IsolationError::Unreadable { what: "sublayer" })
        })
        .collect()
}


fn list_sublayers(engine: &Engine) -> Result<Vec<SubLayerInfo>, IsolationError> {
    let mut handle = HANDLE::default();
    // SAFETY: the engine handle is open, the template is absent (every sublayer) and `handle` is a local valid for the call.
    let code = unsafe { FwpmSubLayerCreateEnumHandle0(engine.handle, None, &mut handle) };
    check("FwpmSubLayerCreateEnumHandle0", code)?;
    let enumeration = SubLayerEnum {
        engine: engine.handle,
        handle,
    };
    let sublayers = collect_pages(MAX_LISTED_SUBLAYERS, || sublayer_page(engine, &enumeration))?;
    if sublayers.len() > MAX_LISTED_SUBLAYERS {
        Err(IsolationError::Mismatch(MismatchReason::ListingTooLarge {
            count: sublayers.len(),
            max: MAX_LISTED_SUBLAYERS,
        }))
    } else {
        Ok(sublayers)
    }
}


fn read_provider(engine: &Engine) -> Result<Option<ProviderInfo>, IsolationError> {
    let key = guid(PROVIDER_KEY);
    let mut found: *mut FWPM_PROVIDER0 = null_mut();
    // SAFETY: the engine handle is open, `key` and `found` are locals valid for the call.
    let code = unsafe { FwpmProviderGetByKey0(engine.handle, &key, &mut found) };
    let freed = Freed { pointer: found };
    if code == FWP_E_PROVIDER_NOT_FOUND {
        Ok(None)
    } else {
        check("FwpmProviderGetByKey0", code)?;
        // SAFETY: the call succeeded, so the pointer is a provider that `freed` keeps alive until after this read.
        let provider = unsafe { freed.pointer.as_ref() }.ok_or(IsolationError::Unreadable { what: "provider" })?;
        Ok(Some(ProviderInfo {
            key: provider.providerKey.to_u128(),
            persistent: provider.flags & FWPM_PROVIDER_FLAG_PERSISTENT != 0,
            flags: provider.flags,
            has_service_name: !provider.serviceName.is_null(),
        }))
    }
}


fn read_sublayer(engine: &Engine) -> Result<Option<SubLayerInfo>, IsolationError> {
    let key = guid(SUBLAYER_KEY);
    let mut found: *mut FWPM_SUBLAYER0 = null_mut();
    // SAFETY: the engine handle is open, `key` and `found` are locals valid for the call.
    let code = unsafe { FwpmSubLayerGetByKey0(engine.handle, &key, &mut found) };
    let freed = Freed { pointer: found };
    if code == FWP_E_SUBLAYER_NOT_FOUND {
        Ok(None)
    } else {
        check("FwpmSubLayerGetByKey0", code)?;
        // SAFETY: the call succeeded, so the pointer is a sublayer that `freed` keeps alive until after this read.
        let sublayer = unsafe { freed.pointer.as_ref() }.ok_or(IsolationError::Unreadable { what: "sublayer" })?;
        Ok(Some(sublayer_info(sublayer)))
    }
}


fn add_provider(engine: &Engine) -> Result<(), IsolationError> {
    let mut name = wide(OBJECT_NAME);
    let provider = FWPM_PROVIDER0 {
        providerKey: guid(PROVIDER_KEY),
        displayData: display_data(&mut name),
        flags: FWPM_PROVIDER_FLAG_PERSISTENT,
        providerData: FWP_BYTE_BLOB { size: 0, data: null_mut() },
        serviceName: PWSTR::null(),
    };
    // SAFETY: the engine handle is open; `provider` and the UTF-16 buffer `name` it points to are locals that outlive the call.
    let code = unsafe { FwpmProviderAdd0(engine.handle, &provider, None) };
    check("FwpmProviderAdd0", code)
}


fn add_sublayer(engine: &Engine) -> Result<(), IsolationError> {
    let mut name = wide(OBJECT_NAME);
    let mut provider_key = guid(PROVIDER_KEY);
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: guid(SUBLAYER_KEY),
        displayData: display_data(&mut name),
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerKey: from_mut(&mut provider_key),
        providerData: FWP_BYTE_BLOB { size: 0, data: null_mut() },
        weight: SUBLAYER_WEIGHT,
    };
    // SAFETY: the engine handle is open; `sublayer`, the buffer `name` and the GUID `provider_key` it points to are locals that outlive the call.
    let code = unsafe { FwpmSubLayerAdd0(engine.handle, &sublayer, None) };
    check("FwpmSubLayerAdd0", code)
}


fn range_of(value: &WireValue) -> FWP_RANGE0 {
    let (low, high) = match value {
        WireValue::Range(low, high) => (*low, *high),
        _other => (0, 0),
    };
    FWP_RANGE0 {
        valueLow: FWP_VALUE0 {
            r#type: FWP_DATA_TYPE(DATA_UINT16),
            Anonymous: FWP_VALUE0_0 { uint16: low },
        },
        valueHigh: FWP_VALUE0 {
            r#type: FWP_DATA_TYPE(DATA_UINT16),
            Anonymous: FWP_VALUE0_0 { uint16: high },
        },
    }
}


fn owner_of(condition: &WireCondition) -> ConditionOwner {
    let array = match &condition.value {
        WireValue::Array16(bytes) => *bytes,
        _other => [0; ADDRESS_BYTES],
    };
    let bytes = match &condition.value {
        WireValue::Blob(blob) => blob.clone(),
        _other => Vec::new(),
    };
    ConditionOwner {
        array: FWP_BYTE_ARRAY16 { byteArray16: array },
        bytes,
        blob: FWP_BYTE_BLOB { size: 0, data: null_mut() },
        range: range_of(&condition.value),
    }
}


fn point_blob(owner: &mut ConditionOwner) -> Result<(), IsolationError> {
    owner.blob = FWP_BYTE_BLOB {
        size: blob_size(owner.bytes.len())?,
        data: owner.bytes.as_mut_ptr(),
    };
    Ok(())
}


fn condition_struct(condition: &WireCondition, owner: &mut ConditionOwner) -> Result<FWPM_FILTER_CONDITION0, IsolationError> {
    let members = match &condition.value {
        WireValue::Uint8(number) => Ok(FWP_CONDITION_VALUE0_0 { uint8: *number }),
        WireValue::Uint16(number) => Ok(FWP_CONDITION_VALUE0_0 { uint16: *number }),
        WireValue::Uint32(number) => Ok(FWP_CONDITION_VALUE0_0 { uint32: *number }),
        WireValue::Range(_, _) => Ok(FWP_CONDITION_VALUE0_0 {
            rangeValue: from_mut(&mut owner.range),
        }),
        WireValue::Array16(_bytes) => Ok(FWP_CONDITION_VALUE0_0 {
            byteArray16: from_mut(&mut owner.array),
        }),
        WireValue::Blob(_bytes) => Ok(FWP_CONDITION_VALUE0_0 {
            sd: from_mut(&mut owner.blob),
        }),
        WireValue::Unsupported(_raw) => Err(IsolationError::Unrenderable),
    }?;
    Ok(FWPM_FILTER_CONDITION0 {
        fieldKey: guid(condition.field),
        matchType: FWP_MATCH_TYPE(condition.match_type),
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_DATA_TYPE(data_type(&condition.value)),
            Anonymous: members,
        },
    })
}


fn add_filter(engine: &Engine, wire: &WireFilter) -> Result<(), IsolationError> {
    let mut weight = wire.weight.ok_or(IsolationError::Unrenderable)?;
    let mut name = wide(OBJECT_NAME);
    let mut provider = wire.provider.map(guid);
    let mut owners: Vec<ConditionOwner> = wire.conditions.iter().map(owner_of).collect();
    owners.iter_mut().try_for_each(point_blob)?;
    let mut conditions = wire
        .conditions
        .iter()
        .zip(owners.iter_mut())
        .map(|(condition, owner)| condition_struct(condition, owner))
        .collect::<Result<Vec<_>, _>>()?;
    let filter = FWPM_FILTER0 {
        displayData: display_data(&mut name),
        flags: FWPM_FILTER_FLAGS(wire.flags),
        providerKey: provider.as_mut().map_or(null_mut(), from_mut),
        layerKey: guid(wire.layer),
        subLayerKey: guid(wire.sublayer),
        weight: FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: from_mut(&mut weight),
            },
        },
        numFilterConditions: u32::try_from(conditions.len()).map_err(|_error| IsolationError::Unrenderable)?,
        filterCondition: if conditions.is_empty() { null_mut() } else { conditions.as_mut_ptr() },
        action: FWPM_ACTION0 {
            r#type: FWP_ACTION_TYPE(wire.action),
            Anonymous: FWPM_ACTION0_0 { filterType: GUID::zeroed() },
        },
        ..Default::default()
    };
    // SAFETY: the engine is open; `filter` points only into locals declared before it (name, provider, weight, conditions, owners), unmoved until the call ends.
    let code = unsafe { FwpmFilterAdd0(engine.handle, &filter, None, None) };
    check("FwpmFilterAdd0", code)
}


fn delete_tolerating(operation: &'static str, code: u32, missing: u32) -> Result<bool, IsolationError> {
    if code == 0 {
        Ok(true)
    } else if code == missing {
        Ok(false)
    } else {
        Err(windows_failure(operation, code))
    }
}


fn delete_ours(engine: &Engine, rows: &[FilterRow]) -> Result<usize, IsolationError> {
    rows.iter().filter(|(_id, spec)| is_ours(spec)).try_fold(0, |deleted, (id, _spec)| {
        // SAFETY: the engine handle is open for the call.
        let code = unsafe { FwpmFilterDeleteById0(engine.handle, *id) };
        delete_tolerating("FwpmFilterDeleteById0", code, FWP_E_FILTER_NOT_FOUND).map(|existed| deleted + usize::from(existed))
    })
}


fn delete_sublayer(engine: &Engine) -> Result<bool, IsolationError> {
    let key = guid(SUBLAYER_KEY);
    // SAFETY: the engine handle is open and `key` is a local valid for the call.
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine.handle, &key) };
    delete_tolerating("FwpmSubLayerDeleteByKey0", code, FWP_E_SUBLAYER_NOT_FOUND)
}


fn delete_provider(engine: &Engine) -> Result<bool, IsolationError> {
    let key = guid(PROVIDER_KEY);
    // SAFETY: the engine handle is open and `key` is a local valid for the call.
    let code = unsafe { FwpmProviderDeleteByKey0(engine.handle, &key) };
    delete_tolerating("FwpmProviderDeleteByKey0", code, FWP_E_PROVIDER_NOT_FOUND)
}


fn install(engine: &Engine, wires: &[WireFilter]) -> Result<(), IsolationError> {
    let transaction = begin_transaction(engine, TRANSACTION_WRITE)?;
    let provider = read_provider(engine)?;
    let sublayer = read_sublayer(engine)?;
    check_existing(provider.as_ref(), sublayer.as_ref())?;
    let rows = bounded_listing(engine)?;
    delete_ours(engine, &rows)?;
    if provider.is_none() {
        add_provider(engine)?;
    }
    if sublayer.is_none() {
        add_sublayer(engine)?;
    }
    wires.iter().try_for_each(|wire| add_filter(engine, wire))?;
    commit(transaction)
}


/// Blocks every flow except the plan's endpoints, loopback, neighbour discovery and DHCP: one transaction, then the filters are read back and compared, left in place on a mismatch.
pub fn isolate(plan: &IsolationPlan) -> Result<(), IsolationError> {
    let ranges = read_port_ranges(PORT_RANGE_DEADLINE)?;
    isolate_with(plan, &ranges)
}


/// `isolate` with the dynamic port range already read, so the caller owns how that read is bounded.
pub fn isolate_with(plan: &IsolationPlan, ranges: &PortRanges) -> Result<(), IsolationError> {
    let expected = render_plan(plan, ranges)?;
    let wires = expected.iter().map(to_wire).collect::<Result<Vec<_>, _>>()?;
    let engine = open_engine()?;
    install(&engine, &wires)?;
    let listing: Vec<FilterSpec> = list_filters(&engine)?.into_iter().map(|(_id, spec)| spec).collect();
    compare_listing(&expected, &listing)
}


fn remove_all(engine: &Engine) -> Result<ReleaseOutcome, IsolationError> {
    let transaction = begin_transaction(engine, TRANSACTION_WRITE)?;
    let rows = bounded_listing(engine)?;
    let filters = delete_ours(engine, &rows)?;
    let sublayer = delete_sublayer(engine)?;
    let provider = delete_provider(engine)?;
    commit(transaction)?;
    Ok(if filters > 0 || sublayer || provider {
        ReleaseOutcome::Released
    } else {
        ReleaseOutcome::Absent
    })
}


/// Removes, in one transaction, every filter of Ostyr's provider or sublayer, then the sublayer and the provider; `Absent` when none existed.
pub fn release() -> Result<ReleaseOutcome, IsolationError> {
    let engine = open_engine()?;
    remove_all(&engine)
}


fn read_listing(engine: &Engine, plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    let transaction = begin_transaction(engine, TRANSACTION_READ_ONLY)?;
    let provider = read_provider(engine)?;
    let sublayers = list_sublayers(engine)?;
    let listing: Vec<FilterSpec> = list_filters(engine)?.into_iter().map(|(_id, spec)| spec).collect();
    commit(transaction)?;
    judge_listing(plan, ranges, provider.as_ref(), &sublayers, &listing)
}


/// Reads the provider, every sublayer and every filter in one read-only transaction and judges them against the plan: `Some` ranges are the machine's (a moved range is named), `None` judges the installed range alone (`Unverified`).
pub fn isolation_listing(plan: &IsolationPlan, ranges: Option<&PortRanges>) -> Result<ListedStatus, IsolationError> {
    let engine = open_engine()?;
    read_listing(&engine, plan, ranges)
}


/// Reads the machine's dynamic range, then the provider, every sublayer and every filter in one read-only transaction and judges them against the plan.
pub fn isolation_status_of(plan: &IsolationPlan) -> Result<IsolationStatus, IsolationError> {
    let ranges = read_port_ranges(PORT_RANGE_DEADLINE)?;
    isolation_listing(plan, Some(&ranges)).map(|listed| listed.status)
}
