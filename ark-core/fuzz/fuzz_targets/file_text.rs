// SPDX-License-Identifier: MIT OR Apache-2.0
//! The text of files from any bytes: whole files, and the bytes as the parts of
//! Office files and as the page of a PDF, which random bytes would not reach.
#![no_main]

use libfuzzer_sys::fuzz_target;
use patronus_ark_core::files::{extract, undecodable};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipWriter};

const WORD: [&str; 1] = ["word/document.xml"];
const WORKBOOK: [&str; 5] = [
    "xl/workbook.xml",
    "xl/worksheets/sheet1.xml",
    "xl/sharedStrings.xml",
    "xl/_rels/workbook.xml.rels",
    "_rels/.rels",
];

/// An Office file with the parts `names`, whose contents `parts` holds between `|`.
fn office(names: &[&str], parts: &[u8]) -> Vec<u8> {
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    archive.start_file("[Content_Types].xml", stored).unwrap();
    for (name, part) in names.iter().zip(parts.split(|&byte| byte == b'|')) {
        archive.start_file(*name, stored).unwrap();
        archive.write_all(part).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

/// A PDF with `content` as its page; its cross-reference table is rebuilt.
fn pdf(content: &[u8]) -> Vec<u8> {
    let mut file = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n\
        2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n\
        3 0 obj<</Type/Page/Parent 2 0 R/Contents 5 0 R/Resources<</Font<</F1 4 0 R>>>>>>endobj\n\
        4 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n"
        .to_vec();
    file.extend(format!("5 0 obj<</Length {}>>stream\n", content.len()).bytes());
    file.extend(content);
    file.extend(b"\nendstream endobj\ntrailer<</Root 1 0 R/Size 6>>\n%%EOF");
    file
}

fuzz_target!(|data: &[u8]| {
    extract(data);
    undecodable(&String::from_utf8_lossy(data));
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    extract(&match kind % 3 {
        0 => office(&WORD, data),
        1 => office(&WORKBOOK, data),
        _ => pdf(data),
    });
});
