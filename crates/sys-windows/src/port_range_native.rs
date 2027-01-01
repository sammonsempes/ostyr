#![cfg(windows)]
use crate::deadline::{run_bounded, spawn_thread};
use crate::isolation_types::{IsolationError, PortRangeFault, PortRanges};
use crate::port_range::{bounded_fault, ranges_from_rows, variant_number, MAX_SETTING_ROWS};
use crate::range_workers::read_capped;
use crate::types::{RangeWorkers, SettingRow};
use std::time::Duration;
use windows::core::{BSTR, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, EOAC_NONE,
    RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Variant::{VariantClear, VARIANT};
use windows::Win32::System::Wmi::{
    IEnumWbemClassObject, IWbemClassObject, IWbemLocator, WbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
};


const NAMESPACE: &str = "ROOT\\StandardCimv2";


const QUERY_LANGUAGE: &str = "WQL";


const QUERY: &str = "SELECT DynamicPortRangeStartPort, DynamicPortRangeNumberOfPorts FROM MSFT_NetTCPSetting";


const START_PROPERTY: &str = "DynamicPortRangeStartPort";


const COUNT_PROPERTY: &str = "DynamicPortRangeNumberOfPorts";


const NEXT_TIMEOUT_MILLIS: i32 = 5_000;


const WBEM_S_TIMEDOUT: i32 = 0x0004_0004;


struct Apartment;


impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: this value exists only after a successful `CoInitializeEx` on this thread, and nothing else uninitialises it.
        unsafe { CoUninitialize() };
    }
}


struct Value {
    variant: VARIANT,
}


impl Drop for Value {
    fn drop(&mut self) {
        // SAFETY: the variant is zeroed or was filled by `IWbemClassObject::Get`, and this is its only owner.
        if let Err(error) = unsafe { VariantClear(&mut self.variant) } {
            tracing::warn!(code = error.code().0, "VariantClear failed");
        }
    }
}


fn unreadable(operation: &'static str, error: &windows::core::Error) -> IsolationError {
    tracing::warn!(operation, code = error.code().0, "the dynamic port range could not be read");
    IsolationError::PortRange(PortRangeFault::Unreadable)
}


fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}


fn enter_apartment() -> Result<Apartment, IsolationError> {
    // SAFETY: a fresh worker thread, no reserved pointer; the matching `CoUninitialize` is in `Apartment::drop`.
    let code = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    if code.is_ok() {
        Ok(Apartment)
    } else {
        Err(unreadable("CoInitializeEx", &windows::core::Error::from(code)))
    }
}


fn property(object: &IWbemClassObject, property_name: &str) -> Result<Option<u32>, IsolationError> {
    let name = wide(property_name);
    let mut value = Value { variant: VARIANT::default() };
    // SAFETY: `name` is a NUL-terminated buffer that outlives the call and `value.variant` is a zeroed local the call fills.
    unsafe { object.Get(PCWSTR(name.as_ptr()), 0, &mut value.variant, None, None) }.map_err(|error| unreadable("IWbemClassObject::Get", &error))?;
    // SAFETY: the `VARIANT` was filled by `Get`, so its typed members are the live arm of the outer union.
    let fields = unsafe { &value.variant.Anonymous.Anonymous };
    let tag = fields.vt.0;
    // SAFETY: any 32 bits are a valid `u32`; the bits are used only when the type tag says a 32-bit number.
    let bits = unsafe { fields.Anonymous.ulVal };
    variant_number(tag, bits)
}


fn next_row(enumerator: &IEnumWbemClassObject) -> Result<Option<SettingRow>, IsolationError> {
    let mut objects: [Option<IWbemClassObject>; 1] = [None];
    let mut returned = 0u32;
    // SAFETY: `objects` and `returned` are locals valid for the call; the enumerator is a live interface.
    let code = unsafe { enumerator.Next(NEXT_TIMEOUT_MILLIS, &mut objects, &mut returned) };
    if code.0 == WBEM_S_TIMEDOUT {
        tracing::warn!("the dynamic port range query timed out");
        Err(IsolationError::PortRange(PortRangeFault::Timeout))
    } else if code.is_err() {
        Err(unreadable("IEnumWbemClassObject::Next", &windows::core::Error::from(code)))
    } else {
        let [first] = objects;
        first
            .filter(|_object| returned == 1)
            .map(|object| Ok((property(&object, START_PROPERTY)?, property(&object, COUNT_PROPERTY)?)))
            .transpose()
    }
}


fn collect_rows(enumerator: &IEnumWbemClassObject) -> Result<Vec<SettingRow>, IsolationError> {
    let (rows, _finished) = (0..=MAX_SETTING_ROWS).try_fold((Vec::new(), false), |(mut rows, finished), _round| {
        if finished {
            Ok((rows, true))
        } else {
            let row = next_row(enumerator)?;
            let ended = row.is_none();
            rows.extend(row);
            Ok::<_, IsolationError>((rows, ended))
        }
    })?;
    Ok(rows)
}


fn create_locator() -> Result<IWbemLocator, IsolationError> {
    // SAFETY: the class id is a constant of the `windows` crate; the apartment is initialised on this thread.
    let created = unsafe { CoCreateInstance::<_, IWbemLocator>(&WbemLocator, None, CLSCTX_INPROC_SERVER) };
    created.map_err(|error| unreadable("CoCreateInstance", &error))
}


fn read_rows() -> Result<Vec<SettingRow>, IsolationError> {
    let _apartment = enter_apartment()?;
    let locator = create_locator()?;
    let empty = BSTR::new();
    // SAFETY: every argument is a live local; no context object is passed.
    let services = unsafe { locator.ConnectServer(&BSTR::from(NAMESPACE), &empty, &empty, &empty, 0, &empty, None) }
        .map_err(|error| unreadable("IWbemLocator::ConnectServer", &error))?;
    // SAFETY: `services` is a live proxy; the blanket asks for the caller's identity on this machine with no server principal.
    unsafe {
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(|error| unreadable("CoSetProxyBlanket", &error))?;
    // SAFETY: every argument is a live local; no context object is passed.
    let enumerator = unsafe {
        services.ExecQuery(
            &BSTR::from(QUERY_LANGUAGE),
            &BSTR::from(QUERY),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            None,
        )
    }
    .map_err(|error| unreadable("IWbemServices::ExecQuery", &error))?;
    collect_rows(&enumerator)
}


/// The machine's dynamic TCP port range, read from every `MSFT_NetTCPSetting` row on a bounded worker: rows that disagree, a failure or the deadline are a `PortRange` error.
pub fn read_port_ranges(deadline: Duration) -> Result<PortRanges, IsolationError> {
    let rows = run_bounded(deadline, spawn_thread, Box::new(read_rows)).map_err(bounded_fault)??;
    ranges_from_rows(&rows)
}


/// `read_port_ranges` under a cap on abandoned workers: at the cap no thread starts (`Busy`), and a worker that outlives its deadline keeps its slot until it ends.
pub fn read_port_ranges_capped(deadline: Duration, workers: &RangeWorkers) -> Result<PortRanges, IsolationError> {
    read_capped(deadline, workers, spawn_thread, Box::new(read_rows))
}
