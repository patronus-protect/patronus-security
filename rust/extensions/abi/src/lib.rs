// SPDX-License-Identifier: MIT OR Apache-2.0
//! The C interface between Patronus Ark and an extension it loads (interface version 1).
//!
//! An extension is a shared library that exports one symbol, [`ENTRY_SYMBOL`]
//! (`ark_extension_v1`), an `extern "C" fn() -> *const ArkExtensionV1`. The table it returns
//! lives as long as the library and holds the extension's functions:
//!
//! - [`ArkExtensionV1::describe`]: a static JSON object, `{"name", "version", "hooks"}`, where
//!   `hooks` lists the hooks the extension serves ([`HOOK_TEXT_SELECTION`],
//!   [`HOOK_SESSION_EXECUTION`]).
//! - [`ArkExtensionV1::create`] / [`ArkExtensionV1::destroy`]: one instance per configured use,
//!   made from the `options` JSON of Ark's config (passed through unread) and the directory
//!   that holds the extension's verified files.
//! - One function per hook; a hook the extension does not serve is `None`.
//!
//! Errors come back as a string the extension allocated; Ark frees it with
//! [`ArkExtensionV1::free_string`]. A function returns a null pointer on success. Ark may call
//! a hook of one instance from several threads at once: the extension synchronizes itself.
//! No function may unwind across the boundary.
//!
//! The crate is MIT or Apache-2.0, so an extension under any licence can use it.
use std::ffi::{c_char, c_void};

/// The exported symbol of an extension, NUL-terminated for the loader.
pub const ENTRY_SYMBOL: &[u8] = b"ark_extension_v1\0";

/// The interface version [`ArkExtensionV1::abi`] carries.
pub const ABI_VERSION: u32 = 1;

/// The hook that picks the parts of a text the model-backed levels (L2 and L3) read.
pub const HOOK_TEXT_SELECTION: &str = "text_selection";

/// The hook that names an ONNX Runtime plugin execution provider for Ark's L3 sessions.
pub const HOOK_SESSION_EXECUTION: &str = "session_execution";

/// A byte range `[start, end)` of the text passed to [`ArkExtensionV1::select_text`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArkRange {
    pub start: usize,
    pub end: usize,
}

/// Ranges the extension allocated; Ark returns them through [`ArkExtensionV1::free_ranges`].
#[repr(C)]
#[derive(Debug)]
pub struct ArkRanges {
    pub ptr: *mut ArkRange,
    pub len: usize,
}

impl ArkRanges {
    /// No ranges: what Ark passes in, for the extension to fill.
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
        }
    }
}

/// The function table of interface version 1.
#[repr(C)]
pub struct ArkExtensionV1 {
    /// [`ABI_VERSION`]; Ark refuses a table of another version.
    pub abi: u32,
    /// A static, NUL-terminated JSON object (`name`, `version`, `hooks`) owned by the library.
    pub describe: extern "C" fn() -> *const c_char,
    /// Make an instance from `options_json` and the extension's directory (both NUL-terminated
    /// UTF-8) into `*instance`; null on success, else an error string.
    pub create: extern "C" fn(
        options_json: *const c_char,
        directory: *const c_char,
        instance: *mut *mut c_void,
    ) -> *mut c_char,
    /// Release an instance [`Self::create`] made.
    pub destroy: extern "C" fn(instance: *mut c_void),
    /// Release an error or result string the extension returned.
    pub free_string: extern "C" fn(value: *mut c_char),
    /// [`HOOK_TEXT_SELECTION`]: for the UTF-8 `text` (`len` bytes, not NUL-terminated) of the
    /// category `category`, fill `*ranges` with the byte ranges to keep, ascending, not
    /// overlapping, on character boundaries; one range over the whole text keeps it whole.
    pub select_text: Option<
        extern "C" fn(
            instance: *mut c_void,
            category: *const c_char,
            text: *const u8,
            len: usize,
            ranges: *mut ArkRanges,
        ) -> *mut c_char,
    >,
    /// Release ranges [`Self::select_text`] filled.
    pub free_ranges: Option<extern "C" fn(ranges: *mut ArkRanges)>,
    /// [`HOOK_SESSION_EXECUTION`]: write a JSON object `{"library", "provider"}` into `*json`:
    /// the plugin library, relative to the extension's directory, and the name of the execution
    /// provider it registers. Ark frees the string with [`Self::free_string`].
    pub session_execution:
        Option<extern "C" fn(instance: *mut c_void, json: *mut *mut c_char) -> *mut c_char>,
}

/// The type of the exported [`ENTRY_SYMBOL`].
pub type EntryFn = unsafe extern "C" fn() -> *const ArkExtensionV1;
