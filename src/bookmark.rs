//! Bookmark blob parsing and rewriting, modelled on real Apple bytes.
//!
//! Every structural claim below was derived from real `NSURL.bookmarkData()`
//! output generated on this machine (fixtures under `tests/fixtures/`). An
//! earlier version of this module used a guessed layout and was wrong. The
//! tests now pin the layout to Apple's bytes.
//!
//! # Header (20 bytes)
//!
//! ```text
//! +0   'book'   magic
//! +4   u32      total blob length
//! +8   u32      version/flags (observed 0x10050000)
//! +12  u32      root_offset
//! +16  ..       reserved (zero)
//! ```
//!
//! # Records
//!
//! ```text
//! +0  u32  len    payload byte count
//! +4  u32  tag    (type << 8) | element_size
//! +8  ..   payload[len]        (4-byte aligned)
//! ```
//!
//! `element_size` is the width of a single element for typed payloads (1 =
//! byte, 4 = u32); it plays no part in addressing.
//!
//! # Table of contents
//!
//! The TOC begins at **`root_offset + u32(root_offset)`** — that is, the root
//! record's `len` field is the distance from the root header to the TOC. Four
//! independent fixtures agree:
//!
//! ```text
//!   root=64 len=460 -> TOC at 524
//!   root=64 len=588 -> TOC at 652
//!   root=64 len=596 -> TOC at 660
//!   root=64 len=556 -> TOC at 620
//! ```
//!
//! ```text
//! +0  u32  size         total size minus 8
//! +4  u32  magic        0xfffffffe
//! +8  u32  table id
//! +12 u32  next TOC offset (0 = end of chain)
//! +16 u32  entry count
//! +20 entry[count] of (u32 key, u32 offset, u32 reserved)   // 12 bytes
//! ```
//!
//! `offset` is the byte offset of the record header **relative to
//! `root_offset`**.
//!
//! # The FileProvider identifier
//!
//! On security-scope bookmarks the identifier is the string under root key
//! `0x2070`, formatted `fp:/<blob>/<provider>/<domain>/<item>`. Plain
//! `bookmarkData()` blobs do not carry the key, so
//! [`Bookmark::file_provider_id`] returns `Ok(None)` for the shipped fixtures.
//! That is correct behaviour, not a parse failure.

use anyhow::{bail, Result};

/// Header magic at offset 0.
pub const MAGIC: &[u8; 4] = b"book";

/// Root key carrying the FileProvider identifier.
pub const FP_ID_KEY: u32 = 0x2070;

/// TOC magic.
pub const TOC_MAGIC: u32 = 0xfffffffe;

/// A packed record tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    /// Object type.
    pub type_id: u32,
    /// Element width for typed payloads.
    pub size: u32,
}

impl Tag {
    /// Split a packed tag word.
    pub fn from_word(w: u32) -> Self {
        Tag {
            type_id: w >> 8,
            size: w & 0xff,
        }
    }

    /// Pack back to a word.
    pub fn word(&self) -> u32 {
        (self.type_id << 8) | (self.size & 0xff)
    }
}

/// A table-of-contents entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Entry key.
    pub key: u32,
    /// Record header offset, relative to `root_offset`.
    pub offset: u32,
}

/// One parsed record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Header position in the blob.
    pub header_at: usize,
    /// Packed tag.
    pub tag: Tag,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl Record {
    /// Payload as UTF-8, if valid.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.payload).ok()
    }
}

/// A FileProvider identifier: `fp:/<blob>/<provider>/<domain>/<item>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProviderId {
    /// Integrity blob, resolved by `siriactionsd` without verification.
    pub blob: String,
    /// Owning FileProvider.
    pub provider: String,
    /// Domain within the provider.
    pub domain: String,
    /// The item — the swap target.
    pub item: String,
}

impl FileProviderId {
    /// Parse an `fp:/...` identifier.
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.strip_prefix("fp:/").unwrap_or(s);
        let parts: Vec<&str> = s.splitn(4, '/').collect();
        if parts.len() < 4 {
            bail!("fp: identifier has fewer than 4 components: {s:?}");
        }
        Ok(FileProviderId {
            blob: parts[0].to_string(),
            provider: parts[1].to_string(),
            domain: parts[2].to_string(),
            item: parts[3].to_string(),
        })
    }

    /// Render back to an `fp:/...` string.
    pub fn to_fp_string(&self) -> String {
        format!(
            "fp:/{}/{}/{}/{}",
            self.blob, self.provider, self.domain, self.item
        )
    }

    /// A copy with a different `item` — the forge.
    pub fn with_item(&self, item: impl Into<String>) -> Self {
        FileProviderId {
            item: item.into(),
            ..self.clone()
        }
    }
}

fn u32_at(buf: &[u8], at: usize) -> Result<u32> {
    if at + 4 > buf.len() {
        bail!("read u32 at {at} overruns {} bytes", buf.len());
    }
    Ok(u32::from_le_bytes(buf[at..at + 4].try_into().unwrap()))
}

/// A parsed bookmark blob.
#[derive(Debug, Clone)]
pub struct Bookmark {
    raw: Vec<u8>,
    root_offset: usize,
    toc_offset: usize,
}

impl Bookmark {
    /// Parse and validate a blob.
    pub fn new(raw: Vec<u8>) -> Result<Self> {
        if raw.len() < 20 {
            bail!("bookmark too short: {} bytes", raw.len());
        }
        if &raw[0..4] != MAGIC {
            bail!("bad bookmark magic: {:?}", &raw[0..4]);
        }
        let declared = u32_at(&raw, 4)? as usize;
        if declared != raw.len() {
            bail!(
                "length mismatch: header says {declared}, blob is {}",
                raw.len()
            );
        }
        let root_offset = u32_at(&raw, 12)? as usize;
        if root_offset + 8 > raw.len() {
            bail!("root offset {root_offset} outside blob");
        }
        // TOC sits at root_offset + root.len.
        let root_len = u32_at(&raw, root_offset)? as usize;
        let toc_offset = root_offset + root_len;
        if toc_offset + 20 > raw.len() {
            bail!("TOC offset {toc_offset} outside blob");
        }
        if u32_at(&raw, toc_offset + 4)? != TOC_MAGIC {
            bail!("TOC magic missing at {toc_offset}");
        }
        Ok(Bookmark {
            raw,
            root_offset,
            toc_offset,
        })
    }

    /// Raw bytes.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Header field at offset 8.
    pub fn version(&self) -> u32 {
        u32::from_le_bytes(self.raw[8..12].try_into().unwrap())
    }

    /// Root record offset.
    pub fn root_offset(&self) -> usize {
        self.root_offset
    }

    /// TOC offset.
    pub fn toc_offset(&self) -> usize {
        self.toc_offset
    }

    /// Read the record whose header sits at `at`.
    pub fn record_at(&self, at: usize) -> Result<Record> {
        let len = u32_at(&self.raw, at)? as usize;
        let word = u32_at(&self.raw, at + 4)?;
        let end = at + 8 + len;
        if end > self.raw.len() {
            bail!("record payload at {at} overruns blob (len {len})");
        }
        Ok(Record {
            header_at: at,
            tag: Tag::from_word(word),
            payload: self.raw[at + 8..end].to_vec(),
        })
    }

    /// Root table-of-contents entries, following the TOC chain.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut toc = self.toc_offset;
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 8 {
                bail!("TOC chain too long");
            }
            let count = u32_at(&self.raw, toc + 16)? as usize;
            if count > 4096 {
                bail!("TOC entry count {count} too large");
            }
            for i in 0..count {
                let e = toc + 20 + i * 12;
                let key = u32_at(&self.raw, e)?;
                let offset = u32_at(&self.raw, e + 4)?;
                out.push(Entry { key, offset });
            }
            let next = u32_at(&self.raw, toc + 12)? as usize;
            if next == 0 {
                break;
            }
            toc = self.root_offset.wrapping_add(next);
            if toc + 20 > self.raw.len() {
                bail!("chained TOC at {toc} outside blob");
            }
        }
        Ok(out)
    }

    /// Resolve an entry offset (relative to `root_offset`) to its record.
    pub fn record_for_entry(&self, offset: u32) -> Result<Record> {
        self.record_at(self.root_offset + offset as usize)
    }

    /// Find a root entry by key.
    pub fn entry(&self, key: u32) -> Result<Option<Entry>> {
        Ok(self.entries()?.into_iter().find(|e| e.key == key))
    }

    /// The record for a root key, if present.
    pub fn record_for(&self, key: u32) -> Result<Option<Record>> {
        match self.entry(key)? {
            Some(e) => Ok(Some(self.record_for_entry(e.offset)?)),
            None => Ok(None),
        }
    }

    /// Parse the FileProvider identifier from key `0x2070`.
    pub fn file_provider_id(&self) -> Result<Option<FileProviderId>> {
        match self.record_for(FP_ID_KEY)? {
            Some(rec) => match rec.as_str() {
                Some(s) => Ok(Some(FileProviderId::parse(s)?)),
                None => bail!("key {FP_ID_KEY:#06x} is not a UTF-8 string"),
            },
            None => Ok(None),
        }
    }

    /// The `file://` **base** from key `0x2005`.
    ///
    /// Verified against real blobs: it is the scheme prefix only (`file:///`),
    /// not a full path. The path is carried by the component records.
    pub fn url_base(&self) -> Result<Option<String>> {
        Ok(self
            .record_for(0x2005)?
            .and_then(|r| r.as_str().map(str::to_string)))
    }

    /// A UTF-8 string record for an arbitrary root key.
    ///
    /// Provided so callers can inspect keys whose semantics have not been
    /// verified rather than relying on a guessed name.
    pub fn string_at(&self, key: u32) -> Result<Option<String>> {
        Ok(self
            .record_for(key)?
            .and_then(|r| r.as_str().map(str::to_string)))
    }

    /// Forge a FileProvider identifier into key `0x2070`.
    ///
    /// Fails when the blob has no `0x2070` entry: a blob without one is not a
    /// security-scope bookmark and inventing the key would not resolve.
    pub fn forge_fp_id(&self, id: &FileProviderId) -> Result<Vec<u8>> {
        if self.entry(FP_ID_KEY)?.is_none() {
            bail!("bookmark has no {FP_ID_KEY:#06x} entry; cannot forge a FileProvider id");
        }
        self.rewrite_record(FP_ID_KEY, id.to_fp_string().as_bytes())
    }

    /// Replace the payload of the record for `key`, preserving its type tag.
    pub fn rewrite_record(&self, key: u32, new_payload: &[u8]) -> Result<Vec<u8>> {
        let tag = self
            .record_for(key)?
            .map(|r| r.tag)
            .ok_or_else(|| anyhow::anyhow!("key {key:#06x} absent"))?;
        self.upsert_record(key, new_payload, tag)
    }

    /// Replace the `nth` child string of the list record for `key`.
    ///
    /// Key `0x1004` is the path-component list (`Users`, `user01`, `Documents`)
    /// and `0x1005` is the parallel inode array. The list's payload is a series
    /// of root-relative offsets to the child string records.
    pub fn rewrite_component(&self, key: u32, nth: usize, new_value: &[u8]) -> Result<Vec<u8>> {
        let list = self
            .record_for(key)?
            .ok_or_else(|| anyhow::anyhow!("key {key:#06x} absent"))?;
        if list.payload.len() % 4 != 0 {
            bail!("list payload for {key:#06x} is not offset-aligned");
        }
        let mut offsets = Vec::new();
        let mut i = 0;
        while i + 4 <= list.payload.len() {
            offsets.push(u32::from_le_bytes(
                list.payload[i..i + 4].try_into().unwrap(),
            ));
            i += 4;
        }
        let target = *offsets
            .get(nth)
            .ok_or_else(|| anyhow::anyhow!("list {key:#06x} has no child {nth}"))?;
        self.rewrite_record_at_root_relative(target, new_value)
    }

    /// Replace the payload of the record whose header is at `root_offset + rel`,
    /// in place.
    ///
    /// In-place only: the new payload must be the same length as the old one,
    /// because resizing would invalidate every following TOC offset. This is
    /// the operation that matters for forging a path component.
    pub fn rewrite_record_at_root_relative(&self, rel: u32, new_payload: &[u8]) -> Result<Vec<u8>> {
        let at = self.root_offset + rel as usize;
        let len = u32_at(&self.raw, at)? as usize;
        if new_payload.len() != len {
            bail!(
                "in-place rewrite at {at} needs {} bytes, record has {len}; \
                 use upsert_record for a resize",
                new_payload.len()
            );
        }
        let mut out = self.raw.clone();
        out[at + 8..at + 8 + len].copy_from_slice(new_payload);
        Ok(out)
    }

    /// Insert or replace the record for `key` with the given payload and tag.
    ///
    /// Used to synthesise a security-scope bookmark from a plain one: a plain
    /// `bookmarkData()` blob has no `0x2070` entry, and on device the carrier
    /// comes from a security-scoped URL instead. Appending the key here models
    /// that carrier so the forge path can be exercised in tests.
    pub fn upsert_record(&self, key: u32, new_payload: &[u8], tag: Tag) -> Result<Vec<u8>> {
        let mut entries = self.entries()?;
        if !entries.iter().any(|e| e.key == key) {
            entries.push(Entry { key, offset: 0 });
        }

        // Layout: [header .. root_offset) | root header + record area | TOC
        let header = self.raw[..self.root_offset].to_vec();
        let mut area: Vec<u8> = Vec::new();
        area.extend_from_slice(&[0, 0, 0, 0]); // root len, patched below
        area.extend_from_slice(&u32_at(&self.raw, self.root_offset + 4)?.to_le_bytes());

        let mut new_offsets: Vec<(u32, u32)> = Vec::with_capacity(entries.len());
        for e in &entries {
            let (payload, tag) = if e.key == key {
                (new_payload.to_vec(), tag)
            } else {
                let rec = self.record_for_entry(e.offset)?;
                (rec.payload.clone(), rec.tag)
            };
            while !area.len().is_multiple_of(4) {
                area.push(0);
            }
            new_offsets.push((e.key, area.len() as u32));
            area.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            area.extend_from_slice(&tag.word().to_le_bytes());
            area.extend_from_slice(&payload);
        }
        while !area.len().is_multiple_of(4) {
            area.push(0);
        }

        // The root's len field is the distance from the root header to the TOC,
        // which is exactly the size of the record area.
        let root_len = area.len() as u32;
        area[0..4].copy_from_slice(&root_len.to_le_bytes());

        let count = new_offsets.len() as u32;
        let mut toc: Vec<u8> = Vec::new();
        toc.extend_from_slice(&(20 + count * 12 - 8).to_le_bytes());
        toc.extend_from_slice(&TOC_MAGIC.to_le_bytes());
        toc.extend_from_slice(&u32_at(&self.raw, self.toc_offset + 8)?.to_le_bytes());
        toc.extend_from_slice(&0u32.to_le_bytes());
        toc.extend_from_slice(&count.to_le_bytes());
        for (k, off) in &new_offsets {
            toc.extend_from_slice(&k.to_le_bytes());
            toc.extend_from_slice(&off.to_le_bytes());
            toc.extend_from_slice(&0u32.to_le_bytes());
        }

        let mut out = header;
        out.extend_from_slice(&area);
        out.extend_from_slice(&toc);
        let total = out.len() as u32;
        out[4..8].copy_from_slice(&total.to_le_bytes());

        let check = Bookmark::new(out.clone())?;
        check.entries()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc_blob() -> Vec<u8> {
        include_bytes!("../tests/fixtures/documents.bookmark").to_vec()
    }

    fn all_fixtures() -> Vec<Vec<u8>> {
        vec![
            include_bytes!("../tests/fixtures/applications.bookmark").to_vec(),
            include_bytes!("../tests/fixtures/desktop.bookmark").to_vec(),
            include_bytes!("../tests/fixtures/documents.bookmark").to_vec(),
            include_bytes!("../tests/fixtures/tmp_bmtest.bookmark").to_vec(),
        ]
    }

    #[test]
    fn parses_real_header() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        assert_eq!(bm.version(), 0x10050000);
        assert_eq!(bm.root_offset(), 64);
        assert_eq!(bm.toc_offset(), 660);
        assert_eq!(bm.raw().len(), 872);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut raw = doc_blob();
        raw[0] = b'X';
        assert!(Bookmark::new(raw).is_err());
    }

    #[test]
    fn rejects_truncation() {
        let mut raw = doc_blob();
        raw.truncate(800);
        assert!(Bookmark::new(raw).is_err());
    }

    #[test]
    fn toc_lands_at_root_plus_len() {
        for raw in all_fixtures() {
            let root = u32_at(&raw, 12).unwrap() as usize;
            let len = u32_at(&raw, root).unwrap() as usize;
            let expected = root + len;
            assert_eq!(u32_at(&raw, expected + 4).unwrap(), TOC_MAGIC);
            let bm = Bookmark::new(raw).unwrap();
            assert_eq!(bm.toc_offset(), expected);
        }
    }

    #[test]
    fn every_entry_offset_resolves() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let entries = bm.entries().unwrap();
        assert_eq!(entries.len(), 16);
        for e in &entries {
            bm.record_for_entry(e.offset)
                .unwrap_or_else(|err| panic!("key {:#06x}: {err}", e.key));
        }
    }

    #[test]
    fn tag_splits_type_and_size() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let url = bm.record_for(0x2005).unwrap().unwrap();
        assert_eq!(url.tag.type_id, 9); // URL string
        assert_eq!(url.tag.size, 1);
        let name = bm.record_for(0xc011).unwrap().unwrap();
        assert_eq!(name.tag.type_id, 1); // plain string
    }

    #[test]
    fn reads_verified_string_keys() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        // 0x2005 is the URL base only. Verified against real blobs.
        assert_eq!(bm.url_base().unwrap().as_deref(), Some("file:///"));
        // 0xc011 is a path component; its exact role is not asserted.
        assert_eq!(bm.string_at(0xc011).unwrap().as_deref(), Some("user01"));
        // 0x2010 is the volume name.
        assert_eq!(
            bm.string_at(0x2010).unwrap().as_deref(),
            Some("Macintosh HD")
        );
        // 0x2011 is a volume UUID.
        let uuid = bm.string_at(0x2011).unwrap().unwrap();
        assert_eq!(uuid.len(), 36, "expected a UUID, got {uuid:?}");
        assert_eq!(uuid.matches('-').count(), 4);
    }

    #[test]
    fn plain_blob_has_no_fp_id() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        assert!(bm.file_provider_id().unwrap().is_none());
    }

    #[test]
    fn forge_without_fp_key_errors() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let id = FileProviderId::parse("fp:/b/p/d/i").unwrap();
        let err = bm.forge_fp_id(&id).unwrap_err().to_string();
        assert!(err.contains("cannot forge"), "got: {err}");
    }

    #[test]
    fn rewrite_roundtrips_and_preserves_other_keys() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let out = bm.rewrite_record(0xc011, b"Redacted").unwrap();
        let again = Bookmark::new(out).unwrap();
        assert_eq!(
            again.string_at(0xc011).unwrap().as_deref(),
            Some("Redacted")
        );
        assert_eq!(again.url_base().unwrap().as_deref(), Some("file:///"));
        assert_eq!(
            again.string_at(0x2010).unwrap().as_deref(),
            Some("Macintosh HD")
        );
        let entries = again.entries().unwrap();
        assert_eq!(entries.len(), 16);
        for e in entries {
            again.record_for_entry(e.offset).unwrap();
        }
    }

    #[test]
    fn rewrite_updates_total_length() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let out = bm
            .rewrite_record(0xc011, b"a-much-longer-item-name")
            .unwrap();
        assert_eq!(u32_at(&out, 4).unwrap() as usize, out.len());
    }

    #[test]
    fn fp_id_roundtrip() {
        let id = FileProviderId {
            blob: "blob".into(),
            provider: "prov".into(),
            domain: "dom".into(),
            item: "item".into(),
        };
        assert_eq!(id.to_fp_string(), "fp:/blob/prov/dom/item");
        assert_eq!(FileProviderId::parse(&id.to_fp_string()).unwrap(), id);
    }

    #[test]
    fn path_component_list_is_decoded() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let list = bm.record_for(0x1004).unwrap().unwrap();
        assert_eq!(list.tag.type_id, 6, "0x1004 is a list");
        let comps: Vec<String> = (0..3)
            .map(|i| {
                let rel = u32::from_le_bytes(list.payload[i * 4..i * 4 + 4].try_into().unwrap());
                bm.record_for_entry(rel)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(comps, vec!["Users", "user01", "Documents"]);
    }

    /// The forge must produce a blob Foundation itself accepts.
    ///
    /// This rewrites the last path component in place ("Documents" ->
    /// "Downloads", both 9 bytes) and asserts the structure survives. An
    /// external check (`swift` + `URL(resolvingBookmarkData:)`) confirmed that
    /// this exact transform resolves to `/Users/user01/Downloads`, which is the
    /// proof that the writer emits real bookmarks and not just something our
    /// own parser understands.
    #[test]
    fn component_rewrite_is_in_place_and_valid() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let out = bm.rewrite_component(0x1004, 2, b"Downloads").unwrap();
        assert_eq!(out.len(), bm.raw().len(), "in-place keeps the same size");

        let again = Bookmark::new(out).unwrap();
        let list = again.record_for(0x1004).unwrap().unwrap();
        let last = u32::from_le_bytes(list.payload[8..12].try_into().unwrap());
        assert_eq!(
            again.record_for_entry(last).unwrap().as_str().unwrap(),
            "Downloads"
        );
        // Every other entry still resolves.
        for e in again.entries().unwrap() {
            again.record_for_entry(e.offset).unwrap();
        }
    }

    #[test]
    fn resizing_rewrite_in_place_is_rejected() {
        let bm = Bookmark::new(doc_blob()).unwrap();
        let err = bm.rewrite_component(0x1004, 2, b"Desktop").unwrap_err();
        assert!(err.to_string().contains("in-place rewrite"), "got: {err}");
    }
}
