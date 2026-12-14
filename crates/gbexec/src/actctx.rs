//! Process default activation context (Windows side-by-side) built from an image manifest.
//!
//! On Windows, process creation turns the executable's manifest (RT_MANIFEST resource 1 or
//! `<exe>.manifest`) into an ACTIVATION_CONTEXT_DATA blob and stores it in
//! `PEB->ActivationContextData`. ntdll's loader consults it before the DLL search path: a DLL
//! listed as a `<file>` of the application's private assembly loads from the application
//! directory even when the image restricts dependent loads to System32.
//!
//! This module parses the manifest and emits the same binary layout ntdll reads:
//! header, assembly roster, table of contents and the sections Glassbone currently needs
//! (assembly information, DLL redirection, compatibility). Dependent assemblies need a
//! WinSxS store, which Glassbone sysroots do not ship; they are skipped.

use std::collections::BTreeMap;

// ---- ACTIVATION_CONTEXT_DATA layout ----

const ACTX_MAGIC: &[u8; 4] = b"Actx";
const STRING_SECTION_MAGIC: &[u8; 4] = b"SsHd";
const ACTX_HEADER_LEN: usize = 0x20;
const ACTX_FORMAT_VERSION: u32 = 1;
const ROSTER_HEADER_LEN: usize = 0x14;
const ROSTER_ENTRY_LEN: usize = 0x18;
/// Roster index 0 is a placeholder entry; the application's own assembly is index 1.
const ROSTER_ROOT_INDEX: u32 = 1;
const ROSTER_FLAG_INVALID: u32 = 0x1;
const ROSTER_FLAG_ROOT: u32 = 0x2;
const TOC_HEADER_LEN: usize = 0x10;
const TOC_ENTRY_LEN: usize = 0x10;
/// TOC flag: entries are sorted by section id.
const TOC_FLAG_INORDER: u32 = 0x2;
const SECTION_FORMAT_STRING_TABLE: u32 = 1;
const STRING_SECTION_HEADER_LEN: usize = 0x2c;
const STRING_SECTION_FORMAT_VERSION: u32 = 1;
const STRING_SECTION_DATA_FORMAT_VERSION: u32 = 1;
/// String keys compare case-insensitively.
const STRING_SECTION_FLAG_CASE_INSENSITIVE: u32 = 0x1;
const STRING_ENTRY_LEN: usize = 0x18;
/// HASH_STRING_ALGORITHM_X65599
const HASH_ALGORITHM_X65599: u32 = 1;
const X65599: u32 = 65599;

/// ACTIVATION_CONTEXT_SECTION_* ids.
const SECTION_ASSEMBLY_INFORMATION: u32 = 1;
const SECTION_DLL_REDIRECTION: u32 = 2;
const SECTION_WINDOW_CLASS_REDIRECTION: u32 = 3;
const SECTION_COMPATIBILITY_INFO: u32 = 11;
/// ACTIVATION_CONTEXT_DATA_WINDOW_CLASS_REDIRECTION header size (24 bytes).
const WINDOW_CLASS_REDIRECTION_LEN: u32 = 0x18;

/// ACTIVATION_CONTEXT_DATA_ASSEMBLY_GLOBAL_INFORMATION
const GLOBAL_INFO_LEN: usize = 0x38;
/// ACTIVATION_CONTEXT_DATA_ASSEMBLY_INFORMATION
const ASSEMBLY_INFO_LEN: usize = 0x6c;
const ASSEMBLY_INFO_FLAG_ROOT: u32 = 0x1;
const ASSEMBLY_INFO_FLAG_PRIVATE: u32 = 0x10;
const PATH_TYPE_NONE: u32 = 1;
const PATH_TYPE_WIN32_FILE: u32 = 2;
const MANIFEST_VERSION_MAJOR: u32 = 1;
/// CREATEPROCESS_MANIFEST_RESOURCE_ID
pub const PROCESS_MANIFEST_RESOURCE_ID: u32 = 1;
/// ACTIVATION_CONTEXT_DATA_DLL_REDIRECTION
const DLL_REDIRECTION_LEN: u32 = 0x14;
/// The DLL lives in the assembly's own directory (no path segments).
const DLL_REDIRECTION_FLAG_OMITS_ASSEMBLY_ROOT: u32 = 0x2;
/// Compatibility section: element count + reserved, then 32-byte elements.
const COMPAT_HEADER_LEN: usize = 8;
const COMPAT_ELEMENT_LEN: usize = 0x20;
const COMPAT_TYPE_OS: u32 = 1;

/// ACTCTX_REQUESTED_RUN_LEVEL
const RUN_LEVEL_UNSPECIFIED: u32 = 0;
const RUN_LEVEL_AS_INVOKER: u32 = 1;
const RUN_LEVEL_HIGHEST_AVAILABLE: u32 = 2;
const RUN_LEVEL_REQUIRE_ADMIN: u32 = 3;

// ---- PE resources ----

const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
const DATA_DIRECTORY_LEN: usize = 8;
const RT_MANIFEST: u32 = 24;
const RESOURCE_DIR_HEADER_LEN: usize = 16;
const RESOURCE_DIR_ENTRY_LEN: usize = 8;
const RESOURCE_SUBDIR_FLAG: u32 = 0x8000_0000;

// ---- manifest model ----

/// The parts of an application manifest the activation context carries.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// assemblyIdentity attributes (lower-case names), including `name`.
    pub identity: BTreeMap<String, String>,
    /// `<file name=...>` entries of the application's own assembly.
    pub files: Vec<String>,
    /// `(dll_file_name, window_class_name)` pairs from `<file name=...><windowClass>...</windowClass></file>`.
    pub window_classes: Vec<(String, String)>,
    /// assemblyIdentity of each `<dependentAssembly>` (name attribute).
    pub dependencies: Vec<String>,
    /// Full assemblyIdentity attribute maps of each `<dependentAssembly>`.
    pub dep_identities: Vec<BTreeMap<String, String>>,
    pub run_level: u32,
    pub ui_access: bool,
    /// `<supportedOS Id=...>` GUIDs in binary (little-endian GUID) form.
    pub supported_os: Vec<[u8; 16]>,
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let ent = &tail[1..end];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                u32::from_str_radix(&ent[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

fn local_name(qname: &str) -> String {
    qname
        .rsplit(':')
        .next()
        .unwrap_or(qname)
        .to_ascii_lowercase()
}

/// Parse `name="v" other='w'` into (local lower-case name, decoded value) pairs.
fn parse_attributes(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && b[i] != b'=' && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        let name = &s[start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() || (b[i] != b'"' && b[i] != b'\'') {
            continue;
        }
        let quote = b[i];
        i += 1;
        let vstart = i;
        while i < b.len() && b[i] != quote {
            i += 1;
        }
        if !name.is_empty() && !name.starts_with("xmlns") {
            out.insert(local_name(name), decode_entities(&s[vstart..i]));
        }
        i += 1;
    }
    out
}

/// Parse a little-endian binary GUID from `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`.
fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 32 {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok();
    let mut g = [0u8; 16];
    // Data1 (4 bytes), Data2 (2), Data3 (2) are little-endian; Data4 keeps byte order.
    for (dst, src) in [
        (0, 3),
        (1, 2),
        (2, 1),
        (3, 0),
        (4, 5),
        (5, 4),
        (6, 7),
        (7, 6),
    ] {
        g[dst] = byte(src)?;
    }
    for (k, item) in g.iter_mut().enumerate().skip(8) {
        *item = byte(k)?;
    }
    Some(g)
}

/// Decode manifest bytes (UTF-8 with or without BOM, or UTF-16LE with BOM).
fn manifest_text(raw: &[u8]) -> String {
    const UTF16LE_BOM: [u8; 2] = [0xFF, 0xFE];
    const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
    if raw.starts_with(&UTF16LE_BOM) {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let body = raw.strip_prefix(&UTF8_BOM).unwrap_or(raw);
    String::from_utf8_lossy(body).into_owned()
}

/// Parse the subset of a Win32 application manifest used for activation contexts.
pub fn parse_manifest(raw: &[u8]) -> Option<Manifest> {
    let text = manifest_text(raw);
    let mut m = Manifest::default();
    let mut stack: Vec<String> = Vec::new();
    let mut current_file: Option<String> = None;
    let mut seen_assembly = false;
    let mut rest = text.as_str();
    while let Some(lt) = rest.find('<') {
        let between = &rest[..lt];
        if stack.last().map(String::as_str) == Some("windowclass")
            && let Some(ref cur_f) = current_file
        {
            let cls = decode_entities(between).trim().to_string();
            if !cls.is_empty() {
                m.window_classes.push((cur_f.clone(), cls));
            }
        }
        rest = &rest[lt..];
        if let Some(body) = rest.strip_prefix("<!--") {
            rest = body.find("-->").map(|e| &body[e + 3..]).unwrap_or("");
            continue;
        }
        if rest.starts_with("<?") || rest.starts_with("<!") {
            rest = rest.find('>').map(|e| &rest[e + 1..]).unwrap_or("");
            continue;
        }
        let Some(gt) = rest.find('>') else { break };
        let tag = &rest[1..gt];
        rest = &rest[gt + 1..];
        if let Some(name) = tag.strip_prefix('/') {
            let ln = local_name(name.trim());
            if ln == "file" {
                current_file = None;
            }
            if let Some(pos) = stack.iter().rposition(|s| *s == ln) {
                stack.truncate(pos);
            }
            continue;
        }
        let self_closing = tag.ends_with('/');
        let tag = tag.trim_end_matches('/');
        let (qname, attr_text) = tag
            .split_once(|c: char| c.is_ascii_whitespace())
            .unwrap_or((tag, ""));
        let name = local_name(qname);
        let attrs = parse_attributes(attr_text);
        let parent = stack.last().map(String::as_str);
        match name.as_str() {
            "assembly" => seen_assembly = true,
            "assemblyidentity" if parent == Some("assembly") => m.identity = attrs,
            "assemblyidentity" if parent == Some("dependentassembly") => {
                if let Some(n) = attrs.get("name") {
                    m.dependencies.push(n.clone());
                }
                m.dep_identities.push(attrs);
            }
            "file" if parent == Some("assembly") => {
                if let Some(n) = attrs.get("name")
                    && !n.is_empty()
                {
                    m.files.push(n.clone());
                    if !self_closing {
                        current_file = Some(n.clone());
                    }
                }
            }
            "requestedexecutionlevel" => {
                m.run_level = match attrs.get("level").map(String::as_str) {
                    Some("asInvoker") => RUN_LEVEL_AS_INVOKER,
                    Some("highestAvailable") => RUN_LEVEL_HIGHEST_AVAILABLE,
                    Some("requireAdministrator") => RUN_LEVEL_REQUIRE_ADMIN,
                    _ => RUN_LEVEL_UNSPECIFIED,
                };
                m.ui_access = attrs
                    .get("uiaccess")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            }
            "supportedos" => {
                if let Some(g) = attrs.get("id").and_then(|v| parse_guid(v)) {
                    m.supported_os.push(g);
                }
            }
            _ => {}
        }
        if !self_closing {
            stack.push(name);
        }
    }
    seen_assembly.then_some(m)
}

/// `Name,attr="value",...` with attributes sorted by name (the identity encoding sxs uses).
fn encoded_identity(identity: &BTreeMap<String, String>) -> String {
    let escape = |v: &str| -> String {
        v.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                    c.to_string()
                } else {
                    format!("&#x{:x};", u32::from(c))
                }
            })
            .collect()
    };
    fn canonical(k: &str) -> &str {
        match k {
            "processorarchitecture" => "processorArchitecture",
            "publickeytoken" => "publicKeyToken",
            other => other,
        }
    }
    let mut out = identity.get("name").map(|n| escape(n)).unwrap_or_default();
    for (k, v) in identity.iter().filter(|(k, _)| k.as_str() != "name") {
        out.push_str(&format!(",{}=\"{}\"", canonical(k), escape(v)));
    }
    out
}

// ---- binary building ----

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// x65599 pseudo-key over the upper-cased string (RtlHashUnicodeString, case-insensitive).
pub fn pseudo_key(s: &str) -> u32 {
    s.chars().flat_map(char::to_uppercase).fold(0u32, |h, c| {
        h.wrapping_mul(X65599).wrapping_add(u32::from(c))
    })
}

fn align4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

fn put_u32(v: &mut [u8], off: usize, x: u32) {
    v[off..off + 4].copy_from_slice(&x.to_le_bytes());
}

/// One element of a string section: key plus opaque data.
struct StringElement {
    key: String,
    data: Vec<u8>,
}

/// Number of hash buckets for `n` elements (a small prime, roughly n/5).
fn bucket_count(n: usize) -> usize {
    const PRIMES: [usize; 8] = [3, 11, 31, 61, 127, 251, 509, 1021];
    const ELEMENTS_PER_BUCKET: usize = 5;
    PRIMES
        .iter()
        .copied()
        .find(|&p| p * ELEMENTS_PER_BUCKET >= n)
        .unwrap_or(PRIMES[PRIMES.len() - 1])
}

/// Build an ACTIVATION_CONTEXT_STRING_SECTION with an x65599 hash search structure.
/// `user_data` follows the header; each element's key is stored before its data.
fn string_section(elements: &[StringElement], user_data: &[u8]) -> Vec<u8> {
    let mut s = vec![0u8; STRING_SECTION_HEADER_LEN];
    let user_off = if user_data.is_empty() { 0 } else { s.len() };
    s.extend_from_slice(user_data);
    align4(&mut s);
    let list_off = s.len();
    s.resize(list_off + elements.len() * STRING_ENTRY_LEN, 0);
    let mut keys = Vec::with_capacity(elements.len());
    for (i, e) in elements.iter().enumerate() {
        let key = utf16(&e.key);
        let (key_off, key_len) = if key.is_empty() {
            (0, 0)
        } else {
            let off = s.len();
            s.extend_from_slice(&key);
            s.extend_from_slice(&[0, 0]);
            align4(&mut s);
            (off, key.len())
        };
        let data_off = s.len();
        s.extend_from_slice(&e.data);
        align4(&mut s);
        let pk = if e.key.is_empty() {
            0
        } else {
            pseudo_key(&e.key)
        };
        keys.push(pk);
        let ent = list_off + i * STRING_ENTRY_LEN;
        put_u32(&mut s, ent, pk);
        put_u32(&mut s, ent + 4, key_off as u32);
        put_u32(&mut s, ent + 8, key_len as u32);
        put_u32(&mut s, ent + 12, data_off as u32);
        put_u32(&mut s, ent + 16, e.data.len() as u32);
        put_u32(&mut s, ent + 20, ROSTER_ROOT_INDEX);
    }
    // Hash buckets: (count, offset) per bucket, each listing element-entry offsets.
    let nb = bucket_count(elements.len());
    let search_off = s.len();
    s.resize(search_off + 8, 0);
    let table_off = s.len();
    put_u32(&mut s, search_off, nb as u32);
    put_u32(&mut s, search_off + 4, table_off as u32);
    s.resize(table_off + nb * 8, 0);
    for b in 0..nb {
        let members: Vec<u32> = keys
            .iter()
            .enumerate()
            .filter(|(_, pk)| (**pk as usize) % nb == b)
            .map(|(i, _)| (list_off + i * STRING_ENTRY_LEN) as u32)
            .collect();
        if members.is_empty() {
            continue;
        }
        let off = s.len();
        for m in &members {
            s.extend_from_slice(&m.to_le_bytes());
        }
        put_u32(&mut s, table_off + b * 8, members.len() as u32);
        put_u32(&mut s, table_off + b * 8 + 4, off as u32);
    }
    s[0..4].copy_from_slice(STRING_SECTION_MAGIC);
    put_u32(&mut s, 4, STRING_SECTION_HEADER_LEN as u32);
    put_u32(&mut s, 8, STRING_SECTION_FORMAT_VERSION);
    put_u32(&mut s, 12, STRING_SECTION_DATA_FORMAT_VERSION);
    put_u32(&mut s, 16, STRING_SECTION_FLAG_CASE_INSENSITIVE);
    put_u32(&mut s, 20, elements.len() as u32);
    put_u32(&mut s, 24, list_off as u32);
    put_u32(&mut s, 28, HASH_ALGORITHM_X65599);
    put_u32(&mut s, 32, search_off as u32);
    put_u32(&mut s, 36, user_off as u32);
    put_u32(&mut s, 40, user_data.len() as u32);
    s
}

/// ACTIVATION_CONTEXT_DATA_ASSEMBLY_GLOBAL_INFORMATION with the application directory.
fn global_information(app_dir: &str) -> Vec<u8> {
    let dir = utf16(app_dir);
    let mut g = vec![0u8; GLOBAL_INFO_LEN];
    put_u32(&mut g, 0, (GLOBAL_INFO_LEN + dir.len() + 2) as u32);
    put_u32(&mut g, 0x28, PATH_TYPE_WIN32_FILE);
    put_u32(&mut g, 0x2c, dir.len() as u32);
    put_u32(&mut g, 0x30, GLOBAL_INFO_LEN as u32);
    put_u32(&mut g, 0x34, PROCESS_MANIFEST_RESOURCE_ID);
    g.extend_from_slice(&dir);
    g.extend_from_slice(&[0, 0]);
    g
}

/// Assembly-information element data for the root assembly. Offsets inside it are relative
/// to the section start, so the caller passes where this data will land (`data_off`).
fn root_assembly_information(m: &Manifest, manifest_path: &str, data_off: usize) -> Vec<u8> {
    let enc = utf16(&encoded_identity(&m.identity));
    let path = utf16(manifest_path);
    let mut d = vec![0u8; ASSEMBLY_INFO_LEN];
    let enc_off = data_off + d.len();
    d.extend_from_slice(&enc);
    d.extend_from_slice(&[0, 0]);
    let path_off = data_off + d.len();
    d.extend_from_slice(&path);
    d.extend_from_slice(&[0, 0]);
    let fields: [(usize, u32); 11] = [
        (0x00, ASSEMBLY_INFO_LEN as u32),
        (0x04, ASSEMBLY_INFO_FLAG_ROOT | ASSEMBLY_INFO_FLAG_PRIVATE),
        (0x08, enc.len() as u32),
        (0x0c, enc_off as u32),
        (0x10, PATH_TYPE_WIN32_FILE),
        (0x14, path.len() as u32),
        (0x18, path_off as u32),
        (0x24, PATH_TYPE_NONE),
        (0x40, MANIFEST_VERSION_MAJOR),
        (0x64, m.run_level),
        (0x68, u32::from(m.ui_access)),
    ];
    for (off, v) in fields {
        put_u32(&mut d, off, v);
    }
    d
}

fn compatibility_section(m: &Manifest) -> Vec<u8> {
    let mut s = vec![0u8; COMPAT_HEADER_LEN];
    put_u32(&mut s, 0, m.supported_os.len() as u32);
    for g in &m.supported_os {
        let mut e = [0u8; COMPAT_ELEMENT_LEN];
        e[..16].copy_from_slice(g);
        e[16..20].copy_from_slice(&COMPAT_TYPE_OS.to_le_bytes());
        s.extend_from_slice(&e);
    }
    s
}

/// Parse a dotted 4-part Windows assembly version `"6.0.26100.9278"` into a comparable tuple.
fn parse_version_tuple(v: &str) -> Option<(u32, u32, u32, u32)> {
    let mut parts = v.split('.').filter_map(|p| p.parse::<u32>().ok());
    let a = parts.next()?;
    let b = parts.next().unwrap_or(0);
    let c = parts.next().unwrap_or(0);
    let d = parts.next().unwrap_or(0);
    Some((a, b, c, d))
}

struct ResolvedWinSxs {
    /// `(dll_file_name, win32_dir_with_trailing_backslash)`
    dlls: Vec<(String, String)>,
    /// `(class_name, versioned_class_name, dll_file_name)`
    window_classes: Vec<(String, String, String)>,
    unresolved: Vec<String>,
}

/// Resolve `<dependentAssembly>` entries against a Windows `WinSxS` store (`<win_dir>/WinSxS`).
fn resolve_winsxs_dependencies(
    m: &Manifest,
    win_dir: Option<&std::path::Path>,
    is_pe32: bool,
) -> ResolvedWinSxs {
    let Some(wdir) = win_dir else {
        return ResolvedWinSxs {
            dlls: Vec::new(),
            window_classes: Vec::new(),
            unresolved: m.dependencies.clone(),
        };
    };
    let sxs_dir = wdir.join("WinSxS");
    let Ok(entries) = std::fs::read_dir(&sxs_dir) else {
        return ResolvedWinSxs {
            dlls: Vec::new(),
            window_classes: Vec::new(),
            unresolved: m.dependencies.clone(),
        };
    };
    let mut dirs: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    dirs.sort();

    let want_arch = if is_pe32 { "x86" } else { "amd64" };
    let mut resolved_dlls: Vec<(String, String)> = Vec::new();
    let mut resolved_classes: Vec<(String, String, String)> = Vec::new();
    let mut unresolved: Vec<String> = Vec::new();

    for dep in &m.dep_identities {
        let Some(name) = dep.get("name") else {
            continue;
        };
        let lower_name = name.to_ascii_lowercase();
        let req_arch = dep
            .get("processorarchitecture")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "*".to_string());
        let arch = if req_arch == "*" || req_arch.is_empty() {
            want_arch
        } else {
            req_arch.as_str()
        };
        let req_pkt = dep
            .get("publickeytoken")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let req_ver = dep.get("version").and_then(|v| parse_version_tuple(v));

        // WinSxS directory naming: <arch>_<name>_<publicKeyToken>_<version>_<lang>_<hash>
        type WinSxSCandidate = ((u32, u32, u32, u32), String, String);
        let prefix = format!("{arch}_{lower_name}_");
        let mut best: Option<WinSxSCandidate> = None;
        for d in &dirs {
            let dl = d.to_ascii_lowercase();
            let Some(rest) = dl.strip_prefix(&prefix) else {
                continue;
            };
            let mut segs = rest.split('_');
            let Some(pkt) = segs.next() else { continue };
            let Some(ver_str) = segs.next() else { continue };
            if !req_pkt.is_empty() && pkt != req_pkt {
                continue;
            }
            let Some(ver) = parse_version_tuple(ver_str) else {
                continue;
            };
            if let Some(rv) = req_ver
                && (ver.0 != rv.0 || ver.1 < rv.1)
            {
                continue;
            }
            if best.as_ref().is_none_or(|(bv, _, _)| ver > *bv) {
                best = Some((ver, ver_str.to_string(), d.clone()));
            }
        }

        let Some((_, ver_str, dir_name)) = best else {
            unresolved.push(name.clone());
            continue;
        };

        let full_dir = sxs_dir.join(&dir_name);
        let Ok(files) = std::fs::read_dir(&full_dir) else {
            unresolved.push(name.clone());
            continue;
        };
        let mut found_any = false;
        let win_sxs_path = format!("C:\\Windows\\WinSxS\\{dir_name}\\");
        let mut dll_names: Vec<String> = files
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.to_ascii_lowercase().ends_with(".dll"))
            .collect();
        dll_names.sort();
        for dll in dll_names {
            resolved_dlls.push((dll, win_sxs_path.clone()));
            found_any = true;
        }
        if !found_any {
            unresolved.push(name.clone());
            continue;
        }

        // Parse the WinSxS assembly's own manifest (if uncompressed XML) for <windowClass> redirections.
        let mf_path = sxs_dir
            .join("Manifests")
            .join(format!("{dir_name}.manifest"));
        if let Ok(mf_raw) = std::fs::read(&mf_path)
            && let Some(dep_m) = parse_manifest(&mf_raw)
        {
            let asm_ver = dep_m.identity.get("version").cloned().unwrap_or(ver_str);
            for (dll, cls) in dep_m.window_classes {
                let versioned = format!("{asm_ver}!{cls}");
                resolved_classes.push((cls, versioned, dll));
            }
        }
    }
    ResolvedWinSxs {
        dlls: resolved_dlls,
        window_classes: resolved_classes,
        unresolved,
    }
}

/// Build an ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION (section id 3) string section.
/// Matches user32!ClassNameToVersion: `VersionSpecificClassNameOffset` is relative to the
/// element struct (`0x18`), while `DllNameOffset` is relative to the section start (`user_data`).
fn window_class_section(classes: &[(String, String, String)]) -> Vec<u8> {
    let mut user_data = Vec::new();
    let mut dll_offsets: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    let mut elements: Vec<StringElement> = Vec::with_capacity(classes.len());

    for (cls, versioned, dll) in classes {
        if elements.iter().any(|e| e.key.eq_ignore_ascii_case(cls)) {
            continue;
        }
        let dll_key = dll.to_ascii_lowercase();
        let (dll_len, dll_off) = *dll_offsets.entry(dll_key).or_insert_with(|| {
            align4(&mut user_data);
            let off = (STRING_SECTION_HEADER_LEN + user_data.len()) as u32;
            let u16_bytes = utf16(dll);
            let len = u16_bytes.len() as u32;
            user_data.extend_from_slice(&u16_bytes);
            user_data.extend_from_slice(&[0, 0]);
            align4(&mut user_data);
            (len, off)
        });
        let ver_u16 = utf16(versioned);
        let mut entry = vec![0u8; WINDOW_CLASS_REDIRECTION_LEN as usize];
        put_u32(&mut entry, 0x00, WINDOW_CLASS_REDIRECTION_LEN);
        put_u32(&mut entry, 0x04, 0);
        put_u32(&mut entry, 0x08, ver_u16.len() as u32);
        put_u32(&mut entry, 0x0C, WINDOW_CLASS_REDIRECTION_LEN);
        put_u32(&mut entry, 0x10, dll_len);
        put_u32(&mut entry, 0x14, dll_off);
        entry.extend_from_slice(&ver_u16);
        entry.extend_from_slice(&[0, 0]);
        align4(&mut entry);
        elements.push(StringElement {
            key: cls.clone(),
            data: entry,
        });
    }
    string_section(&elements, &user_data)
}

/// Build the ACTIVATION_CONTEXT_DATA for an application manifest, optionally resolving
/// `<dependentAssembly>` DLL redirections from `<win_dir>/WinSxS`.
/// `app_dir` must end with a path separator; `manifest_path` is the image (or manifest file).
pub fn build_with_winsxs(
    m: &Manifest,
    app_dir: &str,
    manifest_path: &str,
    win_dir: Option<&std::path::Path>,
    is_pe32: bool,
) -> (Vec<u8>, usize, Vec<String>) {
    // Assembly information section: one element (empty key) for the root assembly.
    let global = global_information(app_dir);
    let probe = string_section(
        &[StringElement {
            key: String::new(),
            data: vec![0u8; ASSEMBLY_INFO_LEN],
        }],
        &global,
    );
    // Element data offsets depend only on the header, user data and list sizes, so a probe
    // build with placeholder data tells where the real assembly information will land.
    let list_off = u32::from_le_bytes(probe[24..28].try_into().expect("4 bytes")) as usize;
    let data_off = u32::from_le_bytes(
        probe[list_off + 12..list_off + 16]
            .try_into()
            .expect("4 bytes"),
    ) as usize;
    let info = root_assembly_information(m, manifest_path, data_off);
    let info_len = info.len();
    let asm_section = string_section(
        &[StringElement {
            key: String::new(),
            data: info,
        }],
        &global,
    );

    let resolved = resolve_winsxs_dependencies(m, win_dir, is_pe32);
    let sxs_count = resolved.dlls.len();
    let sxs_dlls = resolved.dlls;
    let mut all_classes: Vec<(String, String, String)> = Vec::new();
    let root_ver = m
        .identity
        .get("version")
        .cloned()
        .unwrap_or_else(|| "1.0.0.0".to_string());
    for (dll, cls) in &m.window_classes {
        all_classes.push((cls.clone(), format!("{root_ver}!{cls}"), dll.clone()));
    }
    all_classes.extend(resolved.window_classes);
    let unresolved = resolved.unresolved;

    let mut sections: Vec<(u32, Vec<u8>)> = vec![(SECTION_ASSEMBLY_INFORMATION, asm_section)];
    if !m.files.is_empty() || !sxs_dlls.is_empty() {
        let mut redir_user = Vec::new();
        let mut elements: Vec<StringElement> = Vec::with_capacity(m.files.len() + sxs_dlls.len());

        let mut priv_redir = [0u8; DLL_REDIRECTION_LEN as usize];
        priv_redir[0..4].copy_from_slice(&DLL_REDIRECTION_LEN.to_le_bytes());
        priv_redir[4..8].copy_from_slice(&DLL_REDIRECTION_FLAG_OMITS_ASSEMBLY_ROOT.to_le_bytes());
        for f in &m.files {
            elements.push(StringElement {
                key: f.clone(),
                data: priv_redir.to_vec(),
            });
        }

        // For each WinSxS DLL, store PATH_SEGMENT + UTF-16LE directory string in the section's
        // user_data (starting at STRING_SECTION_HEADER_LEN), so section-relative offsets are exact.
        for (dll, dir) in &sxs_dlls {
            if elements.iter().any(|e| e.key.eq_ignore_ascii_case(dll)) {
                continue;
            }
            let dir_u16 = utf16(dir);
            align4(&mut redir_user);
            let seg_off = STRING_SECTION_HEADER_LEN + redir_user.len();
            let str_off = seg_off + 8;
            redir_user.extend_from_slice(&(dir_u16.len() as u32).to_le_bytes());
            redir_user.extend_from_slice(&(str_off as u32).to_le_bytes());
            redir_user.extend_from_slice(&dir_u16);
            redir_user.extend_from_slice(&[0, 0]);
            align4(&mut redir_user);

            let mut sxs_redir = [0u8; DLL_REDIRECTION_LEN as usize];
            put_u32(&mut sxs_redir, 0, DLL_REDIRECTION_LEN);
            put_u32(&mut sxs_redir, 4, 0); // Flags = 0: explicit path segments + append DLL name
            put_u32(&mut sxs_redir, 8, dir_u16.len() as u32);
            put_u32(&mut sxs_redir, 12, 1); // PathSegmentCount = 1
            put_u32(&mut sxs_redir, 16, seg_off as u32);
            elements.push(StringElement {
                key: dll.clone(),
                data: sxs_redir.to_vec(),
            });
        }
        sections.push((
            SECTION_DLL_REDIRECTION,
            string_section(&elements, &redir_user),
        ));
    }
    if !all_classes.is_empty() {
        sections.push((
            SECTION_WINDOW_CLASS_REDIRECTION,
            window_class_section(&all_classes),
        ));
    }
    sections.push((SECTION_COMPATIBILITY_INFO, compatibility_section(m)));

    // Layout: header, roster, TOC, sections.
    let roster_off = ACTX_HEADER_LEN;
    let roster_entries = 2usize;
    let toc_off = roster_off + ROSTER_HEADER_LEN + roster_entries * ROSTER_ENTRY_LEN;
    let mut blob = vec![0u8; toc_off + TOC_HEADER_LEN + sections.len() * TOC_ENTRY_LEN];
    let mut section_offsets = Vec::with_capacity(sections.len());
    for (id, data) in &sections {
        align4(&mut blob);
        section_offsets.push((*id, blob.len(), data.len()));
        blob.extend_from_slice(data);
    }
    align4(&mut blob);

    blob[0..4].copy_from_slice(ACTX_MAGIC);
    put_u32(&mut blob, 4, ACTX_HEADER_LEN as u32);
    put_u32(&mut blob, 8, ACTX_FORMAT_VERSION);
    let total = blob.len() as u32;
    put_u32(&mut blob, 12, total);
    put_u32(&mut blob, 16, toc_off as u32);
    put_u32(&mut blob, 24, roster_off as u32);

    let asm_section_off = section_offsets[0].1;
    put_u32(&mut blob, roster_off, ROSTER_HEADER_LEN as u32);
    put_u32(&mut blob, roster_off + 4, HASH_ALGORITHM_X65599);
    put_u32(&mut blob, roster_off + 8, roster_entries as u32);
    put_u32(
        &mut blob,
        roster_off + 12,
        (roster_off + ROSTER_HEADER_LEN) as u32,
    );
    put_u32(&mut blob, roster_off + 16, asm_section_off as u32);
    let e0 = roster_off + ROSTER_HEADER_LEN;
    put_u32(&mut blob, e0, ROSTER_FLAG_INVALID);
    let e1 = e0 + ROSTER_ENTRY_LEN;
    put_u32(&mut blob, e1, ROSTER_FLAG_ROOT);
    put_u32(&mut blob, e1 + 16, (asm_section_off + data_off) as u32);
    put_u32(&mut blob, e1 + 20, info_len as u32);

    put_u32(&mut blob, toc_off, TOC_HEADER_LEN as u32);
    put_u32(&mut blob, toc_off + 4, section_offsets.len() as u32);
    put_u32(&mut blob, toc_off + 8, (toc_off + TOC_HEADER_LEN) as u32);
    put_u32(&mut blob, toc_off + 12, TOC_FLAG_INORDER);
    for (i, (id, off, len)) in section_offsets.iter().enumerate() {
        let t = toc_off + TOC_HEADER_LEN + i * TOC_ENTRY_LEN;
        put_u32(&mut blob, t, *id);
        put_u32(&mut blob, t + 4, *off as u32);
        put_u32(&mut blob, t + 8, *len as u32);
        put_u32(&mut blob, t + 12, SECTION_FORMAT_STRING_TABLE);
    }
    (blob, sxs_count, unresolved)
}

/// Build the ACTIVATION_CONTEXT_DATA for an application manifest.
/// `app_dir` must end with a path separator; `manifest_path` is the image (or manifest file).
#[cfg_attr(not(test), allow(dead_code))]
pub fn build(m: &Manifest, app_dir: &str, manifest_path: &str) -> Vec<u8> {
    build_with_winsxs(m, app_dir, manifest_path, None, false).0
}

/// Find a resource's bytes in a mapped image (RVA == offset). `name_id` None takes the first.
pub fn find_resource(
    image: &[u8],
    data_dir_offset: usize,
    type_id: u32,
    name_id: Option<u32>,
) -> Option<&[u8]> {
    let rd = data_dir_offset + IMAGE_DIRECTORY_ENTRY_RESOURCE * DATA_DIRECTORY_LEN;
    let rva = u32::from_le_bytes(image.get(rd..rd + 4)?.try_into().ok()?) as usize;
    if rva == 0 {
        return None;
    }
    let entries = |dir: usize| -> Vec<(u32, u32)> {
        let Some(h) = image.get(rva + dir..rva + dir + RESOURCE_DIR_HEADER_LEN) else {
            return Vec::new();
        };
        let n = usize::from(u16::from_le_bytes([h[12], h[13]]))
            + usize::from(u16::from_le_bytes([h[14], h[15]]));
        (0..n)
            .filter_map(|i| {
                let e = rva + dir + RESOURCE_DIR_HEADER_LEN + i * RESOURCE_DIR_ENTRY_LEN;
                let b = image.get(e..e + RESOURCE_DIR_ENTRY_LEN)?;
                Some((
                    u32::from_le_bytes(b[0..4].try_into().ok()?),
                    u32::from_le_bytes(b[4..8].try_into().ok()?),
                ))
            })
            .collect()
    };
    let (_, type_dir) = entries(0)
        .into_iter()
        .find(|(id, off)| *id == type_id && off & RESOURCE_SUBDIR_FLAG != 0)?;
    let (_, name_dir) = entries((type_dir & !RESOURCE_SUBDIR_FLAG) as usize)
        .into_iter()
        .find(|(id, off)| name_id.is_none_or(|n| *id == n) && off & RESOURCE_SUBDIR_FLAG != 0)?;
    let (_, leaf) = entries((name_dir & !RESOURCE_SUBDIR_FLAG) as usize)
        .into_iter()
        .next()?;
    let de = rva + leaf as usize;
    let d = image.get(de..de + 8)?;
    let data_rva = u32::from_le_bytes(d[0..4].try_into().ok()?) as usize;
    let size = u32::from_le_bytes(d[4..8].try_into().ok()?) as usize;
    image.get(data_rva..data_rva + size)
}

/// The process manifest of a mapped image: RT_MANIFEST id 1, else `<exe>.manifest`.
pub fn process_manifest(
    image: &[u8],
    data_dir_offset: usize,
    exe_path: &std::path::Path,
) -> Option<Vec<u8>> {
    if let Some(r) = find_resource(
        image,
        data_dir_offset,
        RT_MANIFEST,
        Some(PROCESS_MANIFEST_RESOURCE_ID),
    ) {
        return Some(r.to_vec());
    }
    let mut ext = exe_path.as_os_str().to_os_string();
    ext.push(".manifest");
    std::fs::read(ext).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<!-- comment <file name="ignored.dll"/> -->
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity processorArchitecture="*" type="win32" name="Firefly" version="16.0.0.0" />
  <dependency><dependentAssembly>
    <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.1.0" />
  </dependentAssembly></dependency>
  <file name="ApiClient.dll" />
  <file name="vcruntime140_1.dll"><comClass clsid="{00000000-0000-0000-0000-000000000000}"/></file>
  <asmv3:trustInfo><security><requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
  </requestedPrivileges></security></asmv3:trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>
    <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
  </application></compatibility>
</assembly>"#;

    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    /// Mirror ntdll's lookup: TOC -> string section -> hash bucket -> element.
    fn lookup(blob: &[u8], section_id: u32, key: &str) -> Option<(Vec<u8>, u32)> {
        let toc = u32_at(blob, 16) as usize;
        let count = u32_at(blob, toc + 4) as usize;
        let first = u32_at(blob, toc + 8) as usize;
        let sec = (0..count)
            .map(|i| first + i * TOC_ENTRY_LEN)
            .find(|&t| u32_at(blob, t) == section_id)
            .map(|t| u32_at(blob, t + 4) as usize)?;
        assert_eq!(&blob[sec..sec + 4], STRING_SECTION_MAGIC);
        let pk = pseudo_key(key);
        let search = sec + u32_at(blob, sec + 32) as usize;
        let nb = u32_at(blob, search) as usize;
        let table = sec + u32_at(blob, search + 4) as usize;
        let b = (pk as usize) % nb;
        let n = u32_at(blob, table + b * 8) as usize;
        let list = sec + u32_at(blob, table + b * 8 + 4) as usize;
        (0..n).find_map(|i| {
            let ent = sec + u32_at(blob, list + i * 4) as usize;
            let ko = sec + u32_at(blob, ent + 4) as usize;
            let kl = u32_at(blob, ent + 8) as usize;
            let k: Vec<u16> = blob[ko..ko + kl]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            (u32_at(blob, ent) == pk && String::from_utf16_lossy(&k).eq_ignore_ascii_case(key))
                .then(|| {
                    let d = sec + u32_at(blob, ent + 12) as usize;
                    let l = u32_at(blob, ent + 16) as usize;
                    (blob[d..d + l].to_vec(), u32_at(blob, ent + 20))
                })
        })
    }

    #[test]
    fn pseudo_key_matches_windows_x65599() {
        // Values taken from a Windows 11 process default activation context.
        assert_eq!(pseudo_key("ApiClient.dll"), 0x20cd_8adb);
        assert_eq!(pseudo_key("msoxmlmf.dll"), 0xdc83_389d);
        assert_eq!(pseudo_key("Microsoft.Windows.Common-Controls"), 0x32ce_eacd);
    }

    #[test]
    fn parses_identity_files_run_level_and_supported_os() {
        let m = parse_manifest(SAMPLE.as_bytes()).unwrap();
        assert_eq!(m.identity.get("name").map(String::as_str), Some("Firefly"));
        assert_eq!(m.files, vec!["ApiClient.dll", "vcruntime140_1.dll"]);
        assert_eq!(m.dependencies, vec!["Microsoft.Windows.Common-Controls"]);
        assert_eq!(m.run_level, RUN_LEVEL_AS_INVOKER);
        assert!(!m.ui_access);
        assert_eq!(m.supported_os.len(), 1);
        assert_eq!(
            m.supported_os[0],
            [
                0x12, 0x7a, 0x0f, 0x8e, 0xb3, 0xbf, 0xe8, 0x4f, 0xb9, 0xa5, 0x48, 0xfd, 0x50, 0xa1,
                0x5a, 0x9a
            ]
        );
        assert_eq!(
            encoded_identity(&m.identity),
            "Firefly,processorArchitecture=\"&#x2a;\",type=\"win32\",version=\"16.0.0.0\""
        );
    }

    #[test]
    fn parses_utf16_manifests_and_rejects_non_manifests() {
        let mut raw = vec![0xFF, 0xFE];
        raw.extend(SAMPLE.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(parse_manifest(&raw).unwrap().files.len(), 2);
        assert!(parse_manifest(b"<html></html>").is_none());
    }

    #[test]
    fn built_context_redirects_private_dlls_to_the_application_directory() {
        let m = parse_manifest(SAMPLE.as_bytes()).unwrap();
        let app_dir = "Z:\\opt\\app\\";
        let blob = build(&m, app_dir, "Z:\\opt\\app\\app.exe");
        assert_eq!(&blob[0..4], ACTX_MAGIC);
        assert_eq!(u32_at(&blob, 12) as usize, blob.len());

        let (redir, roster) = lookup(&blob, SECTION_DLL_REDIRECTION, "APICLIENT.DLL").unwrap();
        assert_eq!(roster, ROSTER_ROOT_INDEX);
        assert_eq!(u32_at(&redir, 0), DLL_REDIRECTION_LEN);
        assert_eq!(u32_at(&redir, 4), DLL_REDIRECTION_FLAG_OMITS_ASSEMBLY_ROOT);
        assert!(lookup(&blob, SECTION_DLL_REDIRECTION, "vcruntime140_1.dll").is_some());
        assert!(lookup(&blob, SECTION_DLL_REDIRECTION, "kernel32.dll").is_none());

        // Roster entry 1 points at the root assembly information.
        let roster_off = u32_at(&blob, 24) as usize;
        let e1 = roster_off + ROSTER_HEADER_LEN + ROSTER_ENTRY_LEN;
        assert_eq!(u32_at(&blob, e1), ROSTER_FLAG_ROOT);
        let info = u32_at(&blob, e1 + 16) as usize;
        assert_eq!(u32_at(&blob, info), ASSEMBLY_INFO_LEN as u32);
        assert_eq!(u32_at(&blob, info + 0x64), RUN_LEVEL_AS_INVOKER);
        let sec = u32_at(&blob, roster_off + 16) as usize;
        let path_len = u32_at(&blob, info + 0x14) as usize;
        let path_off = sec + u32_at(&blob, info + 0x18) as usize;
        let path: Vec<u16> = blob[path_off..path_off + path_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16_lossy(&path), "Z:\\opt\\app\\app.exe");

        // Global information carries the application directory.
        let user = sec + u32_at(&blob, sec + 36) as usize;
        let dlen = u32_at(&blob, user + 0x2c) as usize;
        let doff = user + u32_at(&blob, user + 0x30) as usize;
        let dir: Vec<u16> = blob[doff..doff + dlen]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16_lossy(&dir), app_dir);
    }

    #[test]
    fn built_context_resolves_winsxs_dll_and_window_class_redirection() {
        let tmp = std::env::temp_dir().join(format!("gb_actctx_test_{}", std::process::id()));
        let asm_dir =
            "amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.26100.9278_none_test";
        let sxs_asm = tmp.join("WinSxS").join(asm_dir);
        let sxs_mf = tmp.join("WinSxS").join("Manifests");
        std::fs::create_dir_all(&sxs_asm).unwrap();
        std::fs::create_dir_all(&sxs_mf).unwrap();
        std::fs::write(sxs_asm.join("comctl32.dll"), b"MZ").unwrap();
        std::fs::write(
            sxs_mf.join(format!("{asm_dir}.manifest")),
            br#"<?xml version="1.0" encoding="utf-8"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity name="Microsoft.Windows.Common-Controls" version="6.0.26100.9278" processorArchitecture="amd64" publicKeyToken="6595b64144ccf1df" type="win32"/>
  <file name="comctl32.dll">
    <windowClass>Edit</windowClass>
    <windowClass>SysTreeView32</windowClass>
  </file>
</assembly>"#,
        )
        .unwrap();

        let m = parse_manifest(SAMPLE.as_bytes()).unwrap();
        let (blob, count, unresolved) = build_with_winsxs(
            &m,
            "C:\\Windows\\",
            "C:\\Windows\\app.exe",
            Some(&tmp),
            false,
        );
        let _ = std::fs::remove_dir_all(&tmp);

        assert_eq!(count, 1);
        assert!(unresolved.is_empty());

        let (dll_redir, _) = lookup(&blob, SECTION_DLL_REDIRECTION, "COMCTL32.DLL").unwrap();
        assert_eq!(u32_at(&dll_redir, 0), DLL_REDIRECTION_LEN);
        assert_eq!(u32_at(&dll_redir, 4), 0);
        assert_eq!(u32_at(&dll_redir, 12), 1);

        let (cls_redir, _) = lookup(&blob, SECTION_WINDOW_CLASS_REDIRECTION, "edit").unwrap();
        assert_eq!(u32_at(&cls_redir, 0), WINDOW_CLASS_REDIRECTION_LEN);
        let ver_len = u32_at(&cls_redir, 8) as usize;
        let ver_off = u32_at(&cls_redir, 12) as usize;
        let ver_u16: Vec<u16> = cls_redir[ver_off..ver_off + ver_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16_lossy(&ver_u16), "6.0.26100.9278!Edit");

        // Verify DllNameOffset is relative to the section start.
        let toc_off = u32_at(&blob, 16) as usize;
        let toc_count = u32_at(&blob, toc_off + 4) as usize;
        let toc_list = u32_at(&blob, toc_off + 8) as usize;
        let sec = (0..toc_count)
            .map(|i| toc_list + i * TOC_ENTRY_LEN)
            .find(|&e| u32_at(&blob, e) == SECTION_WINDOW_CLASS_REDIRECTION)
            .map(|e| u32_at(&blob, e + 4) as usize)
            .unwrap();
        let dll_len = u32_at(&cls_redir, 16) as usize;
        let dll_off = sec + u32_at(&cls_redir, 20) as usize;
        let dll_u16: Vec<u16> = blob[dll_off..dll_off + dll_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16_lossy(&dll_u16), "comctl32.dll");
    }
}
