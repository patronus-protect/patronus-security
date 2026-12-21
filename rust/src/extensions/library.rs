// SPDX-License-Identifier: AGPL-3.0-only
//! An extension library loaded through the C interface of `patronus_ark_extension_abi`, with
//! one instance made from its config.
use std::ffi::{c_char, c_void, CStr, CString};
use std::ops::Range;
use std::path::PathBuf;

use patronus_ark_extension_abi::{
    ArkExtensionV1, ArkRanges, EntryFn, ABI_VERSION, ENTRY_SYMBOL, HOOK_SESSION_EXECUTION,
    HOOK_TEXT_SELECTION,
};
use serde::Deserialize;

use super::package::VerifiedPackage;

/// What an extension says about itself (`describe`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExtensionDescription {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub hooks: Vec<String>,
}

/// The plugin execution provider an extension names for Ark's L3 sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionExecution {
    /// The plugin library, a verified file of the extension's package.
    pub library: PathBuf,
    /// The name of the execution provider the library registers.
    pub provider: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionExecutionJson {
    library: String,
    provider: String,
}

/// One loaded extension and its instance. The library stays loaded for the life of the
/// process: unloading a library whose threads or thread-local destructors may still run is
/// not safe, and a process configures its extensions once.
pub struct LoadedExtension {
    table: &'static ArkExtensionV1,
    instance: *mut c_void,
    description: ExtensionDescription,
    package: VerifiedPackage,
}

// SAFETY: the interface requires an extension to accept calls on one instance from several
// threads at once (`patronus_ark_extension_abi`); Ark never hands the raw pointer out.
unsafe impl Send for LoadedExtension {}
// SAFETY: as above.
unsafe impl Sync for LoadedExtension {}

impl std::fmt::Debug for LoadedExtension {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoadedExtension")
            .field("description", &self.description)
            .field("dir", &self.package.dir)
            .finish()
    }
}

impl Drop for LoadedExtension {
    fn drop(&mut self) {
        (self.table.destroy)(self.instance);
    }
}

/// Take an error string the extension returned, freeing it.
fn taken_error(table: &ArkExtensionV1, error: *mut c_char) -> Result<(), String> {
    if error.is_null() {
        return Ok(());
    }
    // SAFETY: a non-null error is a NUL-terminated string the extension allocated.
    let message = unsafe { CStr::from_ptr(error) }
        .to_string_lossy()
        .into_owned();
    (table.free_string)(error);
    Err(message)
}

impl LoadedExtension {
    /// Load the library of `package` (verified again right before it is loaded) and make an
    /// instance from `options`.
    pub fn load(package: VerifiedPackage, options: &serde_json::Value) -> Result<Self, String> {
        let relative = package
            .library
            .as_deref()
            .ok_or("the package has no library")?
            .strip_prefix(&package.dir)
            .map_err(|_| "the library is outside its package".to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let path = package.verified_file(&relative)?;
        // SAFETY: loading runs the library's initializers; the library is the verified file
        // of a package signed by a trusted key.
        let library = unsafe { libloading::Library::new(&path) }
            .map_err(|error| format!("{} did not load: {error}", path.display()))?;
        // Kept for the life of the process (see the type's documentation).
        let library: &'static libloading::Library = Box::leak(Box::new(library));
        // SAFETY: the symbol has the type the interface defines.
        let entry = unsafe { library.get::<EntryFn>(ENTRY_SYMBOL) }
            .map_err(|error| format!("{} exports no extension entry: {error}", path.display()))?;
        // SAFETY: the entry returns a table that lives as long as the library, which is never
        // unloaded.
        let table = unsafe { entry().as_ref() }
            .ok_or_else(|| format!("{} returned no function table", path.display()))?;
        Self::from_table(table, package, options)
    }

    /// Check `table` and make an instance from `options`.
    pub(super) fn from_table(
        table: &'static ArkExtensionV1,
        package: VerifiedPackage,
        options: &serde_json::Value,
    ) -> Result<Self, String> {
        if table.abi != ABI_VERSION {
            return Err(format!(
                "the library implements interface version {}, Ark {ABI_VERSION}",
                table.abi
            ));
        }
        // SAFETY: `describe` returns a static NUL-terminated string.
        let description = unsafe { CStr::from_ptr((table.describe)()) };
        let description: ExtensionDescription = serde_json::from_slice(description.to_bytes())
            .map_err(|error| format!("invalid description: {error}"))?;
        for hook in &description.hooks {
            let served = match hook.as_str() {
                HOOK_TEXT_SELECTION => table.select_text.is_some() && table.free_ranges.is_some(),
                HOOK_SESSION_EXECUTION => table.session_execution.is_some(),
                other => return Err(format!("unknown hook {other}")),
            };
            if !served {
                return Err(format!(
                    "the description lists {hook}, the table has no function for it"
                ));
            }
        }
        let options = CString::new(options.to_string()).map_err(|error| error.to_string())?;
        let directory = CString::new(package.dir.to_string_lossy().as_bytes())
            .map_err(|error| error.to_string())?;
        let mut instance = std::ptr::null_mut();
        taken_error(
            table,
            (table.create)(options.as_ptr(), directory.as_ptr(), &mut instance),
        )
        .map_err(|error| format!("{} failed to start: {error}", description.name))?;
        if instance.is_null() {
            return Err(format!("{} made no instance", description.name));
        }
        Ok(Self {
            table,
            instance,
            description,
            package,
        })
    }

    pub fn description(&self) -> &ExtensionDescription {
        &self.description
    }

    /// Whether this extension serves `hook`.
    pub fn serves(&self, hook: &str) -> bool {
        self.description.hooks.iter().any(|served| served == hook)
    }

    /// The byte ranges of `text` the model-backed levels read for `category`: ascending, not
    /// overlapping, non-empty, on character boundaries and inside the text; anything else is an
    /// error.
    pub fn select_text(&self, category: &str, text: &str) -> Result<Vec<Range<usize>>, String> {
        let (Some(select), Some(free)) = (self.table.select_text, self.table.free_ranges) else {
            return Err(format!(
                "{} serves no text selection",
                self.description.name
            ));
        };
        let category = CString::new(category).map_err(|error| error.to_string())?;
        let mut ranges = ArkRanges::empty();
        taken_error(
            self.table,
            select(
                self.instance,
                category.as_ptr(),
                text.as_ptr(),
                text.len(),
                &mut ranges,
            ),
        )?;
        let kept = if ranges.ptr.is_null() {
            Vec::new()
        } else {
            // SAFETY: the extension filled `len` ranges at `ptr`; they live until `free`.
            unsafe { std::slice::from_raw_parts(ranges.ptr, ranges.len) }
                .iter()
                .map(|range| range.start..range.end)
                .collect::<Vec<_>>()
        };
        free(&mut ranges);
        check_ranges(&kept, text)?;
        Ok(kept)
    }

    /// The plugin execution provider this extension names, if any; its library must be a
    /// verified file of the package.
    pub fn session_execution(&self) -> Result<Option<SessionExecution>, String> {
        let Some(execution) = self.table.session_execution else {
            return Ok(None);
        };
        let mut json = std::ptr::null_mut();
        taken_error(self.table, execution(self.instance, &mut json))?;
        if json.is_null() {
            return Ok(None);
        }
        // SAFETY: a non-null result is a NUL-terminated string the extension allocated.
        let text = unsafe { CStr::from_ptr(json) }
            .to_string_lossy()
            .into_owned();
        (self.table.free_string)(json);
        let named: SessionExecutionJson = serde_json::from_str(&text)
            .map_err(|error| format!("invalid session execution: {error}"))?;
        Ok(Some(SessionExecution {
            library: self.package.verified_file(&named.library)?,
            provider: named.provider,
        }))
    }
}

fn check_ranges(ranges: &[Range<usize>], text: &str) -> Result<(), String> {
    if ranges.is_empty() {
        return Err("the text selection kept nothing".into());
    }
    let mut previous_end = 0;
    for (index, range) in ranges.iter().enumerate() {
        let valid = range.start < range.end
            && range.end <= text.len()
            && (index == 0 || range.start >= previous_end)
            && text.is_char_boundary(range.start)
            && text.is_char_boundary(range.end);
        if !valid {
            return Err(format!(
                "the text selection returned an invalid range {range:?}"
            ));
        }
        previous_end = range.end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::single_range_in_vec_init)] // one range is the case under test
    fn ranges_must_be_ascending_disjoint_and_on_character_boundaries() {
        let text = "aé bc";
        assert!(check_ranges(&[0..1, 3..6], text).is_ok());
        assert!(check_ranges(&[], text).is_err());
        assert!(check_ranges(&[0..7], text).is_err());
        assert!(check_ranges(&[0..2], text).is_err(), "inside é");
        assert!(check_ranges(&[3..6, 0..1], text).is_err());
        assert!(check_ranges(&[0..4, 3..6], text).is_err());
        assert!(check_ranges(&[2..2], text).is_err());
    }
}
