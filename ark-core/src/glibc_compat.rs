//! glibc symbols that pyke's prebuilt ONNX Runtime needs but a `manylinux_2_28` host lacks.
//!
//! The static ONNX Runtime that `ort-download` links was compiled against glibc 2.38. It calls
//! the C23 `strtol` family (`__isoc23_*`, glibc 2.38) and reads `__libc_single_threaded`
//! (glibc 2.32). Linked in the `manylinux_2_28` build container these references stay undefined,
//! so the wheel only loaded on glibc 2.38 and newer although its tag promises 2.28.
//!
//! The definitions below close those references. On a glibc that has the symbols, the dynamic
//! linker still binds to glibc's own definitions first; ours are the fallback for older hosts.
//! The C23 functions differ from the classic ones only by accepting a `0b` prefix, which ONNX
//! Runtime never parses. `__libc_single_threaded = 0` makes libstdc++ always use atomic
//! reference counts, which is correct in every process.
//!
//! Enabled by the `manylinux-compat` feature, which only the Python wheel crates turn on.

use std::ffi::{c_char, c_int, c_long, c_longlong, c_ulonglong};

extern "C" {
    fn strtol(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> c_long;
    fn strtoll(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> c_longlong;
    fn strtoull(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> c_ulonglong;
}

/// glibc 2.38 C23 `strtol`.
///
/// # Safety
/// Same contract as C `strtol`.
#[no_mangle]
pub unsafe extern "C" fn __isoc23_strtol(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_long {
    strtol(nptr, endptr, base)
}

/// glibc 2.38 C23 `strtoll`.
///
/// # Safety
/// Same contract as C `strtoll`.
#[no_mangle]
pub unsafe extern "C" fn __isoc23_strtoll(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_longlong {
    strtoll(nptr, endptr, base)
}

/// glibc 2.38 C23 `strtoull`.
///
/// # Safety
/// Same contract as C `strtoull`.
#[no_mangle]
pub unsafe extern "C" fn __isoc23_strtoull(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    base: c_int,
) -> c_ulonglong {
    strtoull(nptr, endptr, base)
}

/// glibc 2.32 flag; 0 = "maybe multi-threaded", the safe answer. Writable: where this definition
/// interposes glibc's (an executable that enables the feature), glibc writes to it.
#[no_mangle]
#[allow(non_upper_case_globals)]
pub static mut __libc_single_threaded: c_char = 0;

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn parse<T>(
        text: &CStr,
        base: c_int,
        f: unsafe extern "C" fn(*const c_char, *mut *mut c_char, c_int) -> T,
    ) -> (T, usize) {
        let mut end = std::ptr::null_mut();
        let value = unsafe { f(text.as_ptr(), &mut end, base) };
        (value, end as usize - text.as_ptr() as usize)
    }

    #[test]
    fn c23_strto_family_matches_classic_parsing() {
        assert_eq!(parse(c"  -42xyz", 10, __isoc23_strtol), (-42, 5));
        assert_eq!(parse(c"0x7f", 0, __isoc23_strtol), (127, 4));
        assert_eq!(
            parse(c"-9223372036854775807", 10, __isoc23_strtoll),
            (-9_223_372_036_854_775_807, 20)
        );
        assert_eq!(
            parse(c"18446744073709551615", 10, __isoc23_strtoull),
            (u64::MAX as c_ulonglong, 20)
        );
        assert_eq!(parse(c"abc", 10, __isoc23_strtol), (0, 0));
    }
}
