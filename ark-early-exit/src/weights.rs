//! Minimal safetensors reader: the file is memory-mapped, the token embedding matrix stays in
//! the map (only the rows of a text are read), every other tensor is copied out as `f32`.

use crate::Error;
use memmap2::Mmap;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;

#[derive(Debug, Deserialize)]
struct Entry {
    dtype: String,
    shape: Vec<usize>,
    data_offsets: [usize; 2],
}

pub struct SafeTensors {
    map: Mmap,
    data_start: usize,
    entries: HashMap<String, Entry>,
}

impl SafeTensors {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let file = File::open(path).map_err(|e| Error::new(format!("{}: {e}", path.display())))?;
        // SAFETY: the map is read-only; the weight file must not be truncated while loaded.
        let map = unsafe { Mmap::map(&file) }.map_err(|e| Error::new(e.to_string()))?;
        if map.len() < 8 {
            return Err(Error::new("safetensors file too short"));
        }
        let header_len = u64::from_le_bytes(map[..8].try_into().expect("8 bytes")) as usize;
        let data_start = 8usize
            .checked_add(header_len)
            .filter(|&end| end <= map.len())
            .ok_or_else(|| Error::new("safetensors header out of bounds"))?;
        let header: HashMap<String, serde_json::Value> =
            serde_json::from_slice(&map[8..data_start])
                .map_err(|e| Error::new(format!("safetensors header: {e}")))?;
        let mut entries = HashMap::new();
        for (name, value) in header {
            if name == "__metadata__" {
                continue;
            }
            let entry: Entry = serde_json::from_value(value)
                .map_err(|e| Error::new(format!("safetensors entry {name}: {e}")))?;
            let [begin, end] = entry.data_offsets;
            let numel: usize = entry.shape.iter().product();
            if entry.dtype != "F32" || end < begin || end - begin != numel * 4 {
                return Err(Error::new(format!(
                    "{name}: only consistent F32 tensors are supported"
                )));
            }
            if data_start + end > map.len() {
                return Err(Error::new(format!("{name}: data out of bounds")));
            }
            entries.insert(name, entry);
        }
        Ok(Self {
            map,
            data_start,
            entries,
        })
    }

    fn entry(&self, name: &str, shape: &[usize]) -> Result<&Entry, Error> {
        let entry = self
            .entries
            .get(name)
            .ok_or_else(|| Error::new(format!("missing tensor {name}")))?;
        if entry.shape != shape {
            return Err(Error::new(format!(
                "{name}: shape {:?}, expected {shape:?}",
                entry.shape
            )));
        }
        Ok(entry)
    }

    pub fn has(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    pub fn shape(&self, name: &str) -> Option<&[usize]> {
        self.entries.get(name).map(|e| e.shape.as_slice())
    }

    /// Copies a tensor of the given shape out as `f32`.
    pub fn tensor(&self, name: &str, shape: &[usize]) -> Result<Vec<f32>, Error> {
        let entry = self.entry(name, shape)?;
        Ok(self
            .bytes(entry)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| f32::from_le_bytes(*b))
            .collect())
    }

    /// Byte offset of a 2-D tensor inside the map, for row access without a copy.
    pub fn offset(&self, name: &str, shape: &[usize]) -> Result<usize, Error> {
        Ok(self.data_start + self.entry(name, shape)?.data_offsets[0])
    }

    /// Reads `len` floats starting at byte `offset` of the map.
    pub fn read_row(&self, offset: usize, len: usize, out: &mut [f32]) {
        for (dst, src) in out[..len]
            .iter_mut()
            .zip(self.map[offset..offset + len * 4].as_chunks::<4>().0)
        {
            *dst = f32::from_le_bytes(*src);
        }
    }

    fn bytes(&self, entry: &Entry) -> &[u8] {
        &self.map[self.data_start + entry.data_offsets[0]..self.data_start + entry.data_offsets[1]]
    }
}

/// Writes F32 tensors as a safetensors file (used for test models and fitted heads).
pub fn write_safetensors(path: &Path, tensors: &[(&str, &[usize], &[f32])]) -> Result<(), Error> {
    let mut header = serde_json::Map::new();
    let mut offset = 0usize;
    for (name, shape, data) in tensors {
        let end = offset + data.len() * 4;
        header.insert(
            (*name).to_owned(),
            serde_json::json!({"dtype": "F32", "shape": shape, "data_offsets": [offset, end]}),
        );
        offset = end;
    }
    let header = serde_json::to_vec(&header).map_err(|e| Error::new(e.to_string()))?;
    let mut bytes = Vec::with_capacity(8 + header.len() + offset);
    bytes.extend_from_slice(&(header.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&header);
    for (_, _, data) in tensors {
        for value in data.iter() {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
    }
    std::fs::write(path, bytes).map_err(|e| Error::new(format!("{}: {e}", path.display())))
}
