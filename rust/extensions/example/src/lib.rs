// SPDX-License-Identifier: MIT OR Apache-2.0
//! A minimal Ark extension (interface version 1). It shows an extension author the pattern and
//! is Ark's test fixture; it does nothing useful in production. Its `options`:
//!
//! - `marker` (string) and `context` (bytes, default 0): the text selection keeps every
//!   occurrence of `marker` with `context` bytes on each side (widened to character
//!   boundaries, overlaps merged). Without `marker`, or without an occurrence, it keeps the
//!   whole text.
//! - `execution` (`{"library", "provider"}`): what the session-execution hook names; without
//!   it the hook names no provider.
//! - `fail` (`"create"` or `"select"`): that call fails, to test Ark's error paths.
//! - `invalid_ranges` (bool): the selection returns a range past the end of the text.
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

use patronus_ark_extension_abi::{ArkExtensionV1, ArkRange, ArkRanges, ABI_VERSION};

struct Instance {
    marker: Option<String>,
    context: usize,
    execution: Option<serde_json::Value>,
    fail_select: bool,
    invalid_ranges: bool,
}

static DESCRIPTION: &CStr =
    c"{\"name\":\"example\",\"version\":\"1.0.0\",\"hooks\":[\"text_selection\",\"session_execution\"]}";

static TABLE: ArkExtensionV1 = ArkExtensionV1 {
    abi: ABI_VERSION,
    describe,
    create,
    destroy,
    free_string,
    select_text: Some(select_text),
    free_ranges: Some(free_ranges),
    session_execution: Some(session_execution),
};

/// The entry point Ark looks up.
#[no_mangle]
pub extern "C" fn ark_extension_v1() -> *const ArkExtensionV1 {
    &TABLE
}

fn error(message: impl Into<String>) -> *mut c_char {
    CString::new(message.into().replace('\0', " "))
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Run `body`, turning an error or a panic into an error string.
fn guarded(body: impl FnOnce() -> Result<(), String>) -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => std::ptr::null_mut(),
        Ok(Err(message)) => error(message),
        Err(_) => error("the example extension panicked"),
    }
}

extern "C" fn describe() -> *const c_char {
    DESCRIPTION.as_ptr()
}

extern "C" fn create(
    options: *const c_char,
    _directory: *const c_char,
    instance: *mut *mut c_void,
) -> *mut c_char {
    guarded(|| {
        // SAFETY: Ark passes a NUL-terminated string that lives for this call.
        let options = unsafe { CStr::from_ptr(options) }
            .to_str()
            .map_err(|error| error.to_string())?;
        let options: serde_json::Value =
            serde_json::from_str(options).map_err(|error| error.to_string())?;
        if options.get("fail").and_then(|fail| fail.as_str()) == Some("create") {
            return Err("create failed as configured".into());
        }
        let created = Instance {
            marker: options
                .get("marker")
                .and_then(|marker| marker.as_str())
                .filter(|marker| !marker.is_empty())
                .map(str::to_owned),
            context: options
                .get("context")
                .and_then(|context| context.as_u64())
                .unwrap_or(0) as usize,
            execution: options.get("execution").cloned(),
            fail_select: options.get("fail").and_then(|fail| fail.as_str()) == Some("select"),
            invalid_ranges: options
                .get("invalid_ranges")
                .and_then(|invalid| invalid.as_bool())
                .unwrap_or(false),
        };
        // SAFETY: Ark passes a valid out pointer.
        unsafe { *instance = Box::into_raw(Box::new(created)).cast() };
        Ok(())
    })
}

extern "C" fn destroy(instance: *mut c_void) {
    if !instance.is_null() {
        // SAFETY: `instance` came from `create` and is released once.
        drop(unsafe { Box::from_raw(instance.cast::<Instance>()) });
    }
}

extern "C" fn free_string(value: *mut c_char) {
    if !value.is_null() {
        // SAFETY: every string this library hands out comes from `CString::into_raw`.
        drop(unsafe { CString::from_raw(value) });
    }
}

/// The byte ranges `selection` keeps of `text` for `instance`.
pub fn selection(text: &str, marker: Option<&str>, context: usize) -> Vec<ArkRange> {
    let whole = vec![ArkRange {
        start: 0,
        end: text.len(),
    }];
    let Some(marker) = marker else {
        return whole;
    };
    let mut ranges: Vec<ArkRange> = Vec::new();
    for (at, found) in text.match_indices(marker) {
        let mut start = at.saturating_sub(context);
        while !text.is_char_boundary(start) {
            start -= 1;
        }
        let mut end = (at + found.len() + context).min(text.len());
        while !text.is_char_boundary(end) {
            end += 1;
        }
        match ranges.last_mut() {
            Some(last) if start <= last.end => last.end = last.end.max(end),
            _ => ranges.push(ArkRange { start, end }),
        }
    }
    if ranges.is_empty() {
        whole
    } else {
        ranges
    }
}

extern "C" fn select_text(
    instance: *mut c_void,
    _category: *const c_char,
    text: *const u8,
    len: usize,
    out: *mut ArkRanges,
) -> *mut c_char {
    guarded(|| {
        // SAFETY: `instance` came from `create`; Ark keeps it alive during the call.
        let instance = unsafe { &*instance.cast::<Instance>() };
        if instance.fail_select {
            return Err("select failed as configured".into());
        }
        // SAFETY: Ark passes `len` bytes of UTF-8 that live for this call.
        let text = std::str::from_utf8(unsafe { std::slice::from_raw_parts(text, len) })
            .map_err(|error| error.to_string())?;
        let mut ranges = selection(text, instance.marker.as_deref(), instance.context);
        if instance.invalid_ranges {
            ranges = vec![ArkRange {
                start: 0,
                end: text.len() + 1,
            }];
        }
        let mut ranges = ranges.into_boxed_slice();
        let filled = ArkRanges {
            ptr: ranges.as_mut_ptr(),
            len: ranges.len(),
        };
        std::mem::forget(ranges);
        // SAFETY: Ark passes a valid out pointer.
        unsafe { *out = filled };
        Ok(())
    })
}

extern "C" fn free_ranges(ranges: *mut ArkRanges) {
    // SAFETY: Ark passes back what `select_text` filled, once.
    let ranges = unsafe { &mut *ranges };
    if !ranges.ptr.is_null() {
        // SAFETY: `ptr` and `len` describe the boxed slice `select_text` leaked.
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ranges.ptr, ranges.len)) });
    }
    *ranges = ArkRanges::empty();
}

extern "C" fn session_execution(instance: *mut c_void, json: *mut *mut c_char) -> *mut c_char {
    guarded(|| {
        // SAFETY: `instance` came from `create`; Ark keeps it alive during the call.
        let instance = unsafe { &*instance.cast::<Instance>() };
        let value = match &instance.execution {
            Some(execution) => CString::new(execution.to_string())
                .map_err(|error| error.to_string())?
                .into_raw(),
            None => std::ptr::null_mut(),
        };
        // SAFETY: Ark passes a valid out pointer.
        unsafe { *json = value };
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_selection_keeps_each_marker_with_its_context_and_merges_overlaps() {
        let text = "aaaa MARK bbbb MARK cccc";
        let ranges = selection(text, Some("MARK"), 2);
        assert_eq!(ranges, vec![ArkRange { start: 3, end: 21 }]);
        let ranges = selection(text, Some("MARK"), 0);
        assert_eq!(
            ranges,
            vec![
                ArkRange { start: 5, end: 9 },
                ArkRange { start: 15, end: 19 }
            ]
        );
    }

    #[test]
    fn without_a_marker_or_an_occurrence_the_selection_keeps_the_whole_text() {
        assert_eq!(
            selection("abc", None, 3),
            vec![ArkRange { start: 0, end: 3 }]
        );
        assert_eq!(
            selection("abc", Some("x"), 3),
            vec![ArkRange { start: 0, end: 3 }]
        );
    }

    #[test]
    fn the_selection_widens_to_character_boundaries() {
        let text = "ééMARKéé";
        for range in selection(text, Some("MARK"), 1) {
            assert!(text.is_char_boundary(range.start) && text.is_char_boundary(range.end));
        }
    }
}
