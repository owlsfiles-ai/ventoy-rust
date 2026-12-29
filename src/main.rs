// ventoy-rust — original Rust seed inspired by Ventoy (referenced upstream: v1.1.19, 2026-12-04).
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Scope honesty: this is NOT Ventoy and cannot boot anything. There is no
// bootloader here and this program NEVER writes to block devices (or to any
// file at all: every command is read-only and prints to stdout/stderr).
// It implements a testable core: image scan, partition-layout planning,
// ventoy.json generation/validation, plus original innovations:
// preflight health report, deterministic menu preview, and a SHA-256
// image catalog with verification. No upstream code was copied.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const UPSTREAM_REFERENCE: &str = "Ventoy v1.1.19 (2026-12-04)";
mod install;

const MIB: u64 = 1024 * 1024;
const EFI_PART_MIB: u64 = 32;
const MIN_DATA_MIB: u64 = 64;
const MAX_JSON_BYTES: u64 = 4 * MIB;
const MAX_DEPTH: usize = 64;
const MAX_ENTRIES: usize = 1_000_000;
/// Bootable image extensions in current Ventoy, incl. Linux vDisk (.vtoy).
const IMAGE_EXTS: &[&str] = &["iso", "wim", "img", "vhd", "vhdx", "efi", "vtoy"];
/// The 15 ventoy.json plugins of current Ventoy.
const PLUGINS: &[&str] = &[
    "control", "theme", "auto_install", "persistence", "menu_alias", "menu_tip",
    "menu_class", "injection", "auto_memdisk", "image_list", "image_blacklist",
    "conf_replace", "dud", "password", "custom_boot",
];
/// Multi-mode suffixes: e.g. `theme_uefi`, `image_list_legacy` win on that firmware.
const MODE_SUFFIXES: &[&str] = &["_legacy", "_uefi", "_ia32", "_aa64", "_mips"];

fn base_plugin(key: &str) -> Option<&str> {
    if PLUGINS.contains(&key) {
        return Some(key);
    }
    for suf in MODE_SUFFIXES {
        if let Some(base) = key.strip_suffix(suf) {
            if PLUGINS.contains(&base) {
                return Some(base);
            }
        }
    }
    None
}

// ---------- JSON value + parser (std only, depth/size bounded) ----------
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}
impl Json {
    fn get<'a>(&'a self, key: &str) -> Option<&'a Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self { Json::Str(s) => Some(s), _ => None }
    }
    fn as_arr(&self) -> Option<&Vec<Json>> {
        match self { Json::Arr(a) => Some(a), _ => None }
    }
}

struct Parser<'a> { b: &'a [u8], i: usize }
impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') { self.i += 1; }
    }
    fn peek(&mut self) -> Result<u8, String> {
        self.ws();
        self.b.get(self.i).copied().ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn expect(&mut self, c: u8) -> Result<(), String> {
        if self.peek()? == c { self.i += 1; Ok(()) } else { Err(format!("expected '{}' at byte {}", c as char, self.i)) }
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_DEPTH { return Err("JSON nested too deeply".into()); }
        match self.peek()? {
            b'{' => {
                self.i += 1;
                let mut pairs = Vec::new();
                if self.peek()? == b'}' { self.i += 1; return Ok(Json::Obj(pairs)); }
                loop {
                    let key = match self.value(depth + 1)? {
                        Json::Str(s) => s,
                        _ => return Err(format!("object key must be string at byte {}", self.i)),
                    };
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    match self.peek()? {
                        b',' => { self.i += 1; }
                        b'}' => { self.i += 1; return Ok(Json::Obj(pairs)); }
                        c => return Err(format!("expected ',' or '}}' got '{}' at byte {}", c as char, self.i)),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' { self.i += 1; return Ok(Json::Arr(items)); }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => { self.i += 1; }
                        b']' => { self.i += 1; return Ok(Json::Arr(items)); }
                        c => return Err(format!("expected ',' or ']' got '{}' at byte {}", c as char, self.i)),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'n' => self.lit("null", Json::Null),
            b'-' | b'0'..=b'9' => self.number(),
            c => Err(format!("unexpected character '{}' at byte {}", c as char, self.i)),
        }
    }
    fn lit(&mut self, word: &str, val: Json) -> Result<Json, String> {
        if self.b[self.i..].starts_with(word.as_bytes()) { self.i += word.len(); Ok(val) }
        else { Err(format!("invalid literal at byte {}", self.i)) }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.i;
        while self.i < self.b.len() && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') { self.i += 1; }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "bad number")?;
        s.parse::<f64>().map_err(|_| format!("invalid number '{s}'"))?;
        Ok(Json::Num(s.to_string()))
    }
    fn hex4(&mut self) -> Result<u32, String> {
        if self.i + 4 > self.b.len() { return Err("truncated \\u escape".into()); }
        let s = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| "bad \\u escape")?;
        let v = u32::from_str_radix(s, 16).map_err(|_| "bad \\u escape")?;
        self.i += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = *self.b.get(self.i).ok_or("unterminated string")?;
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("unterminated escape")?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.b[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) { return Err("bad surrogate pair".into()); }
                                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                    out.push(char::from_u32(cp).ok_or("bad code point")?);
                                } else { return Err("lone high surrogate".into()); }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("lone low surrogate".into());
                            } else {
                                out.push(char::from_u32(hi).ok_or("bad code point")?);
                            }
                        }
                        _ => return Err("invalid escape".into()),
                    }
                }
                0x00..=0x1F => return Err("raw control character in string".into()),
                _ => {
                    // Re-decode one UTF-8 char starting at i-1.
                    let rest = std::str::from_utf8(&self.b[self.i - 1..]).map_err(|_| "invalid UTF-8")?;
                    let ch = rest.chars().next().ok_or("invalid UTF-8")?;
                    out.push(ch);
                    self.i = self.i - 1 + ch.len_utf8();
                }
            }
        }
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    let mut p = Parser { b: text.as_bytes(), i: 0 };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() { return Err(format!("trailing data at byte {}", p.i)); }
    Ok(v)
}

/// Escape a string for JSON output, incl. control characters in file names.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ---------- SHA-256 (original std-only implementation, for catalog) ----------
pub(crate) struct Sha256 { h: [u32; 8], buf: [u8; 64], buflen: usize, total: u64 }
const K256: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];
impl Sha256 {
    pub(crate) fn new() -> Self {
        Self { h: [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19],
               buf: [0; 64], buflen: 0, total: 0 }
    }
    fn block(h: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) { *hi = hi.wrapping_add(v); }
    }
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 { let b = self.buf; Self::block(&mut self.h, &b); self.buflen = 0; }
        }
        while data.len() >= 64 { Self::block(&mut self.h, &data[..64]); data = &data[64..]; }
        if !data.is_empty() { self.buf[..data.len()].copy_from_slice(data); self.buflen = data.len(); }
    }
    pub(crate) fn finish(mut self) -> String {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buflen != 56 { self.update(&[0]); }
        // Append length without counting it in total (update() already ran; use raw block path).
        self.buf[56..64].copy_from_slice(&bitlen.to_be_bytes());
        let b = self.buf;
        Self::block(&mut self.h, &b);
        self.h.iter().map(|v| format!("{v:08x}")).collect()
    }
}
#[cfg(test)]
fn sha256_hex(data: &[u8]) -> String { let mut s = Sha256::new(); s.update(data); s.finish() }
pub(crate) fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut s = Sha256::new();
    let mut chunk = [0u8; 65536];
    loop {
        let n = f.read(&mut chunk).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 { break; }
        s.update(&chunk[..n]);
    }
    Ok(s.finish())
}

// ---------- Scan ----------
#[derive(Debug, Clone)]
struct Image { rel: String, size: u64, ext: String }
#[derive(Debug, Default)]
struct Scan { images: Vec<Image>, warnings: Vec<String>, skipped_symlinks: usize, ignored_dirs: usize }

fn image_ext(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let ext = lower.rsplit('.').next()?;
    if lower.contains('.') && IMAGE_EXTS.contains(&ext) { Some(ext.to_string()) } else { None }
}
fn rel_string(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>().join("/")
}

/// Walk without following symlinks (loop/escape proof), honouring
/// `.ventoyignore` directories as current Ventoy does. Returns
/// (relative paths of all entries, scan of images).
fn walk(root: &Path) -> Result<(Vec<String>, Scan), String> {
    let meta = fs::symlink_metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if !meta.is_dir() { return Err(format!("{} is not a directory", root.display())); }
    let mut all: Vec<String> = Vec::new();
    let mut scan = Scan::default();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let mut entries: Vec<PathBuf> = Vec::new();
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => { scan.warnings.push(format!("cannot read {}: {e}", dir.display())); continue; }
        };
        for ent in rd {
            match ent { Ok(e) => entries.push(e.path()), Err(e) => scan.warnings.push(format!("entry error: {e}")) }
        }
        entries.sort();
        // Push subdirs in reverse so traversal is deterministic.
        let mut subdirs: Vec<PathBuf> = Vec::new();
        for path in entries {
            seen += 1;
            if seen > MAX_ENTRIES { return Err(format!("more than {MAX_ENTRIES} entries; refusing")); }
            let md = match fs::symlink_metadata(&path) { Ok(m) => m, Err(_) => continue };
            let rel = rel_string(root, &path);
            if md.file_type().is_symlink() {
                scan.skipped_symlinks += 1;
                scan.warnings.push(format!("symlink skipped (never followed): {rel}"));
                continue;
            }
            all.push(rel.clone());
            if md.is_dir() {
                if depth >= MAX_DEPTH {
                    scan.warnings.push(format!("too deep, skipped: {rel}"));
                } else if path.join(".ventoyignore").is_file() {
                    scan.ignored_dirs += 1;
                    scan.warnings.push(format!(".ventoyignore directory excluded: {rel}"));
                } else {
                    subdirs.push(path);
                }
            } else if md.is_file() {
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if path.file_name().map(|n| n.to_str().is_none()).unwrap_or(false) {
                    scan.warnings.push(format!("non-UTF-8 file name (shown lossily): {rel}"));
                }
                if let Some(ext) = image_ext(&name) {
                    if name.starts_with("._") {
                        scan.warnings.push(format!("dot-underscore file is not a real image: {rel}"));
                    }
                    scan.images.push(Image { rel, size: md.len(), ext });
                }
            }
        }
        for d in subdirs.into_iter().rev() { stack.push((d, depth + 1)); }
    }
    scan.images.sort_by(|a, b| a.rel.to_ascii_lowercase().cmp(&b.rel.to_ascii_lowercase()).then(a.rel.cmp(&b.rel)));
    all.sort();
    // Warnings: zero-byte + duplicate basenames (case-insensitive: FAT/exFAT semantics).
    let mut by_base: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for img in &scan.images {
        if img.size == 0 { scan.warnings.push(format!("zero-byte image: {}", img.rel)); }
        let base = img.rel.rsplit('/').next().unwrap_or(&img.rel).to_ascii_lowercase();
        by_base.entry(base).or_default().push(img.rel.clone());
    }
    for (base, paths) in by_base {
        if paths.len() > 1 {
            scan.warnings.push(format!("duplicate basename '{base}': {}", paths.join(", ")));
        }
    }
    scan.warnings.sort();
    scan.warnings.dedup();
    Ok((all, scan))
}

fn human(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 { v /= 1024.0; u += 1; }
    if u == 0 { format!("{bytes} B") } else { format!("{v:.2} {}", UNITS[u]) }
}

// ---------- Partition plan (planning only; never writes) ----------
#[derive(Debug, Clone, PartialEq)]
struct Partition { index: u32, role: &'static str, start: u64, size: u64 }
#[derive(Debug, Clone, PartialEq)]
struct Plan { style: String, disk_size: u64, reserve: u64, partitions: Vec<Partition> }

fn compute_plan(size_bytes: u64, style: &str, reserve_mib: u64) -> Result<Plan, String> {
    if style != "gpt" && style != "mbr" { return Err(format!("style must be gpt or mbr, got '{style}'")); }
    // MBR partition entries address at most 2^32 512-byte sectors.
    if style == "mbr" && size_bytes > (1u64 << 32) * 512 {
        return Err("disk too large for MBR (>2 TiB); use gpt".into());
    }
    let reserve = reserve_mib.checked_mul(MIB).ok_or("reserve size overflows u64")?;
    let aligned_end = size_bytes / MIB * MIB;
    let gpt_tail = if style == "gpt" { MIB } else { 0 }; // backup GPT, 1 MiB aligned
    let usable_end = aligned_end.checked_sub(reserve).and_then(|v| v.checked_sub(gpt_tail))
        .ok_or("disk too small: reserve/GPT tail exceed disk size")?;
    let efi_size = EFI_PART_MIB * MIB;
    let data_start = MIB; // first partition starts at 1 MiB (boot code / GPT head room)
    let efi_start = usable_end.checked_sub(efi_size).ok_or("disk too small for EFI partition")?;
    if efi_start <= data_start || efi_start - data_start < MIN_DATA_MIB * MIB {
        return Err(format!(
            "disk too small: data partition would be {} MiB, need at least {MIN_DATA_MIB} MiB plus {EFI_PART_MIB} MiB EFI, 1 MiB head, {} MiB reserve{}",
            efi_start.saturating_sub(data_start) / MIB, reserve_mib,
            if style == "gpt" { ", 1 MiB GPT tail" } else { "" }));
    }
    Ok(Plan {
        style: style.to_string(), disk_size: size_bytes, reserve,
        partitions: vec![
            Partition { index: 1, role: "data (exFAT, images + ventoy/ventoy.json)", start: data_start, size: efi_start - data_start },
            Partition { index: 2, role: "VTOYEFI (FAT, EFI loaders)", start: efi_start, size: efi_size },
        ],
    })
}

fn print_plan(plan: &Plan) {
    println!("plan only — nothing is written to any device");
    println!("style={} disk={} bytes ({}) reserve={} MiB", plan.style, plan.disk_size, human(plan.disk_size), plan.reserve / MIB);
    for p in &plan.partitions {
        println!("part{} {:<42} start={:>14} ({:>6} MiB) size={:>14} ({}) end={} sectors512={}..{}",
            p.index, p.role, p.start, p.start / MIB, p.size, human(p.size), p.start + p.size,
            p.start / 512, (p.start + p.size) / 512);
    }
    if plan.reserve > 0 { println!("reserved (unpartitioned, at end): {} MiB", plan.reserve / MIB); }
}

// ---------- ventoy.json validation ----------
#[derive(Debug, Default)]
struct Report { errors: Vec<String>, warnings: Vec<String>, checked_paths: usize }
impl Report {
    fn err(&mut self, m: String) { self.errors.push(m); }
    fn warn(&mut self, m: String) { self.warnings.push(m); }
}

/// Simple wildcard match: `*` = any run (incl. `/`), `?` = one char.
/// Ventoy path matching supports fuzzy patterns; a literal existence test
/// would false-alarm on them (the class of bug fixed upstream for
/// conf_replace checks in v1.1.18/v1.1.19), so patterns match the tree.
fn wildcard_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Iterative DP-free two-pointer with star backtracking.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) { pi += 1; ti += 1; }
        else if pi < p.len() && p[pi] == '*' { star = pi; mark = ti; pi += 1; }
        else if star != usize::MAX { pi = star + 1; mark += 1; ti = mark; }
        else { return false; }
    }
    while pi < p.len() && p[pi] == '*' { pi += 1; }
    pi == p.len()
}

/// Validate one referenced path that must live under `root`.
/// `all` = relative paths of every entry under root (for fuzzy/case hints).
fn check_ref(root: &Path, all: &[String], ctx: &str, raw: &str, rep: &mut Report) {
    rep.checked_paths += 1;
    if raw.chars().any(|c| (c as u32) < 0x20) {
        rep.err(format!("{ctx}: path contains control characters: {raw:?}"));
        return;
    }
    if !raw.starts_with('/') {
        rep.err(format!("{ctx}: path must begin with '/': {raw}"));
        return;
    }
    let rel = &raw[1..];
    if rel.is_empty() {
        // "/" itself = the data-partition root; valid for search-root style keys.
        return;
    }
    for comp in rel.split('/') {
        if comp == ".." || comp == "." {
            rep.err(format!("{ctx}: path traversal component in {raw}"));
            return;
        }
        if comp.is_empty() {
            rep.err(format!("{ctx}: empty path component (// or trailing /) in {raw}"));
            return;
        }
        if comp.contains('\\') {
            rep.warn(format!("{ctx}: backslash in path (Ventoy paths use '/'): {raw}"));
        }
    }
    if rel.contains('*') || rel.contains('?') {
        if all.iter().any(|e| wildcard_match(rel, e)) {
            return;
        }
        rep.err(format!("{ctx}: fuzzy path matches nothing under the directory: {raw}"));
        return;
    }
    let target = root.join(rel);
    match fs::symlink_metadata(&target) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                // A referenced symlink must not escape the data directory.
                match (fs::canonicalize(root), fs::canonicalize(&target)) {
                    (Ok(cr), Ok(ct)) if ct.starts_with(&cr) => {}
                    _ => rep.err(format!("{ctx}: symlink escapes the directory: {raw}")),
                }
            }
        }
        Err(_) => {
            if let Some(hit) = all.iter().find(|e| e.eq_ignore_ascii_case(rel)) {
                rep.err(format!("{ctx}: not found (case mismatch? on disk it is /{hit}): {raw}"));
            } else {
                rep.err(format!("{ctx}: referenced path does not exist: {raw}"));
            }
        }
    }
}

fn str_field<'a>(obj: &'a Json, keys: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for k in keys {
        match obj.get(k) {
            Some(Json::Str(s)) => out.push(s.as_str()),
            Some(Json::Arr(items)) => {
                for it in items { if let Some(s) = it.as_str() { out.push(s); } }
            }
            _ => {}
        }
    }
    out
}

/// Validate a parsed ventoy.json against the tree at `root`.
fn validate_config(root: &Path, all: &[String], cfg: &Json) -> Report {
    let mut rep = Report::default();
    let pairs = match cfg {
        Json::Obj(p) => p,
        _ => { rep.err("ventoy.json top level must be a JSON object".into()); return rep; }
    };
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    let mut has_list = false;
    let mut has_blacklist = false;
    for (key, val) in pairs {
        if !seen_keys.insert(key.as_str()) {
            rep.err(format!("duplicate top-level key: {key}"));
        }
        let base = match base_plugin(key) {
            Some(b) => b,
            None => {
                rep.err(format!("unknown plugin key: {key} (known: {} plus _legacy/_uefi/_ia32/_aa64/_mips variants)",
                    PLUGINS.join(", ")));
                continue;
            }
        };
        match base {
            "control" => {
                // Array of single-key objects. Only two values are paths.
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for k in ["VTOY_DEFAULT_IMAGE", "VTOY_DEFAULT_SEARCH_ROOT"] {
                            if let Some(s) = item.get(k).and_then(|v| v.as_str()) {
                                check_ref(root, all, &format!("{key}.{k}"), s, &mut rep);
                            }
                        }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "theme" => {
                // Object, or array of theme objects.
                let objs: Vec<&Json> = match val { Json::Arr(a) => a.iter().collect(), other => vec![other] };
                for o in objs {
                    for s in str_field(o, &["file", "fonts", "default_file"]) {
                        check_ref(root, all, &format!("{key}"), s, &mut rep);
                    }
                }
            }
            "image_list" | "image_blacklist" => {
                if base == "image_list" { has_list = true; } else { has_blacklist = true; }
                match val.as_arr() {
                    Some(items) => {
                        for it in items {
                            match it.as_str() {
                                Some(s) => {
                                    if s.contains(' ') || !s.is_ascii() {
                                        rep.warn(format!("{key}: path has space/non-ASCII, which upstream documents as unsupported here: {s}"));
                                    }
                                    check_ref(root, all, key, s, &mut rep);
                                }
                                None => rep.err(format!("{key}: entries must be path strings")),
                            }
                        }
                    }
                    None => rep.err(format!("{key}: must be an array of path strings")),
                }
            }
            "conf_replace" => {
                // `iso` and `new` live on the data partition; `org` is a path
                // INSIDE the ISO and must NOT be required to exist on disk.
                // (Upstream Plugson conf-replace check needed fixing in
                // v1.1.18 #3727/#3593 and again v1.1.19 #3793.)
                let mut per_iso: HashMap<String, usize> = HashMap::new();
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for s in str_field(item, &["iso", "image"]) {
                            *per_iso.entry(s.to_string()).or_default() += 1;
                            check_ref(root, all, &format!("{key}.iso"), s, &mut rep);
                        }
                        match item.get("org").and_then(|v| v.as_str()) {
                            Some(org) => {
                                if !org.starts_with('/') || org.split('/').any(|c| c == "..") {
                                    rep.err(format!("{key}.org: must be an absolute in-ISO path without '..': {org}"));
                                }
                            }
                            None => rep.err(format!("{key}: entry missing 'org' (in-ISO path)")),
                        }
                        match item.get("new").and_then(|v| v.as_str()) {
                            Some(new) => {
                                check_ref(root, all, &format!("{key}.new"), new, &mut rep);
                                let p = root.join(new.trim_start_matches('/'));
                                if let Ok(md) = fs::metadata(&p) {
                                    if md.len() >= 2 * MIB {
                                        rep.err(format!("{key}.new: replacement file must be < 2 MiB: {new}"));
                                    }
                                }
                            }
                            None => rep.err(format!("{key}: entry missing 'new'")),
                        }
                    }
                    for (iso, n) in per_iso {
                        if n > 2 { rep.warn(format!("{key}: {n} replacements for {iso}; upstream supports at most 2 per ISO")); }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "persistence" => {
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for s in str_field(item, &["image"]) { check_ref(root, all, &format!("{key}.image"), s, &mut rep); }
                        let backends = str_field(item, &["backend"]);
                        if backends.is_empty() { rep.err(format!("{key}: entry missing 'backend'")); }
                        for s in backends {
                            check_ref(root, all, &format!("{key}.backend"), s, &mut rep);
                            if !s.to_ascii_lowercase().ends_with(".dat") {
                                rep.warn(format!("{key}.backend: persistence backend usually ends .dat: {s}"));
                            }
                        }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "auto_install" => {
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for s in str_field(item, &["image"]) { check_ref(root, all, &format!("{key}.image"), s, &mut rep); }
                        for s in str_field(item, &["template"]) { check_ref(root, all, &format!("{key}.template"), s, &mut rep); }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "injection" | "dud" => {
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for s in str_field(item, &["image"]) { check_ref(root, all, &format!("{key}.image"), s, &mut rep); }
                        for s in str_field(item, &["archive", "file"]) { check_ref(root, all, &format!("{key}.archive/file"), s, &mut rep); }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "menu_alias" => {
                let mut aliases: BTreeSet<String> = BTreeSet::new();
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for s in str_field(item, &["image"]) { check_ref(root, all, &format!("{key}.image"), s, &mut rep); }
                        if let Some(alias) = item.get("alias").and_then(|v| v.as_str()) {
                            if !alias.is_ascii() {
                                rep.warn(format!("{key}: non-ASCII alias may not render in the boot menu: {alias}"));
                            }
                            if !aliases.insert(alias.to_string()) {
                                rep.warn(format!("{key}: duplicate alias: {alias}"));
                            }
                        }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "menu_tip" | "menu_class" | "password" => {
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for s in str_field(item, &["image"]) { check_ref(root, all, &format!("{key}.image"), s, &mut rep); }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "auto_memdisk" => {
                if let Some(items) = val.as_arr() {
                    for item in items {
                        match item.as_str() {
                            Some(s) => check_ref(root, all, key, s, &mut rep),
                            None => for s in str_field(item, &["image"]) { check_ref(root, all, &format!("{key}.image"), s, &mut rep); },
                        }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            "custom_boot" => {
                if let Some(items) = val.as_arr() {
                    for item in items {
                        for s in str_field(item, &["file", "image"]) { check_ref(root, all, &format!("{key}.file"), s, &mut rep); }
                    }
                } else { rep.err(format!("{key}: must be an array")); }
            }
            _ => {}
        }
    }
    if has_list && has_blacklist {
        rep.err("image_list and image_blacklist are mutually exclusive".into());
    }
    rep.errors.sort(); rep.errors.dedup();
    rep.warnings.sort(); rep.warnings.dedup();
    rep
}

fn load_config(root: &Path) -> Result<Option<Json>, String> {
    let path = root.join("ventoy").join("ventoy.json");
    let md = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if md.file_type().is_symlink() {
        // Refuse to follow a symlinked config out of the tree.
        match (fs::canonicalize(root), fs::canonicalize(&path)) {
            (Ok(cr), Ok(ct)) if ct.starts_with(&cr) => {}
            _ => return Err("ventoy/ventoy.json is a symlink escaping the directory".into()),
        }
    }
    if md.len() > MAX_JSON_BYTES { return Err(format!("ventoy.json larger than {} MiB; refusing", MAX_JSON_BYTES / MIB)); }
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    parse_json(&text).map(Some).map_err(|e| format!("ventoy.json: {e}"))
}

fn generate_config(scan: &Scan) -> String {
    let mut out = String::from("{\n    \"control\": [\n        { \"VTOY_DEFAULT_SEARCH_ROOT\": \"/\" }\n    ]");
    let aliases: Vec<&Image> = scan.images.iter()
        .filter(|i| i.rel.is_ascii())
        .collect();
    if !aliases.is_empty() {
        out.push_str(",\n    \"menu_alias\": [");
        for (n, img) in aliases.iter().enumerate() {
            let base = img.rel.rsplit('/').next().unwrap_or(&img.rel);
            out.push_str(&format!("{}\n        {{ \"image\": \"/{}\", \"alias\": \"{}\" }}",
                if n == 0 { "" } else { "," }, json_escape(&img.rel), json_escape(base)));
        }
        out.push_str("\n    ]");
    }
    out.push_str("\n}\n");
    out
}

// ---------- Innovations beyond upstream scope ----------
// 1) Deterministic menu preview: what the boot menu would list, applying
//    menu_alias / image_list / image_blacklist / default image, offline.
// 2) SHA-256 catalog manifest + verify (upstream shows a per-file checksum
//    in-menu; an offline, diffable manifest for the whole stick is new).
// 3) Preflight health report: scan + config + duplicate-content detection
//    (hashing only same-size candidates) + config-drift detection.

fn menu_preview(scan: &Scan, cfg: Option<&Json>) -> Vec<String> {
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut whitelist: Option<BTreeSet<String>> = None;
    let mut blacklist: BTreeSet<String> = BTreeSet::new();
    let mut default_image: Option<String> = None;
    if let Some(cfg) = cfg {
        if let Some(items) = cfg.get("menu_alias").and_then(|v| v.as_arr()) {
            for item in items {
                if let (Some(img), Some(alias)) = (
                    item.get("image").and_then(|v| v.as_str()),
                    item.get("alias").and_then(|v| v.as_str()),
                ) { aliases.insert(img.trim_start_matches('/').to_string(), alias.to_string()); }
            }
        }
        if let Some(items) = cfg.get("image_list").and_then(|v| v.as_arr()) {
            whitelist = Some(items.iter().filter_map(|v| v.as_str())
                .map(|s| s.trim_start_matches('/').to_string()).collect());
        }
        if let Some(items) = cfg.get("image_blacklist").and_then(|v| v.as_arr()) {
            blacklist = items.iter().filter_map(|v| v.as_str())
                .map(|s| s.trim_start_matches('/').to_string()).collect();
        }
        if let Some(items) = cfg.get("control").and_then(|v| v.as_arr()) {
            for item in items {
                if let Some(s) = item.get("VTOY_DEFAULT_IMAGE").and_then(|v| v.as_str()) {
                    default_image = Some(s.trim_start_matches('/').to_string());
                }
            }
        }
    }
    let mut lines = Vec::new();
    for img in &scan.images {
        if let Some(wl) = &whitelist {
            if !wl.iter().any(|p| p == &img.rel || wildcard_match(p, &img.rel)) { continue; }
        }
        if blacklist.iter().any(|p| p == &img.rel || wildcard_match(p, &img.rel)) { continue; }
        let marker = if default_image.as_deref() == Some(img.rel.as_str()) { "*" } else { " " };
        let label = aliases.get(&img.rel).cloned()
            .unwrap_or_else(|| img.rel.rsplit('/').next().unwrap_or(&img.rel).to_string());
        lines.push(format!("{marker} {:>3}. {:<48} /{} ({})", lines.len() + 1, label, img.rel, human(img.size)));
    }
    lines
}

fn catalog_json(root: &Path, scan: &Scan) -> Result<String, String> {
    let mut out = String::from("{\n    \"catalog_version\": 1,\n    \"tool\": \"ventoy-rust\",\n    \"images\": [");
    for (n, img) in scan.images.iter().enumerate() {
        let hash = sha256_file(&root.join(&img.rel))?;
        out.push_str(&format!("{}\n        {{ \"path\": \"/{}\", \"size\": {}, \"sha256\": \"{}\" }}",
            if n == 0 { "" } else { "," }, json_escape(&img.rel), img.size, hash));
    }
    out.push_str(if scan.images.is_empty() { "]\n}\n" } else { "\n    ]\n}\n" });
    Ok(out)
}

fn verify_catalog(root: &Path, scan: &Scan, manifest: &Json) -> Report {
    let mut rep = Report::default();
    let mut listed: BTreeSet<String> = BTreeSet::new();
    let items = match manifest.get("images").and_then(|v| v.as_arr()) {
        Some(a) => a.clone(),
        None => { rep.err("manifest has no 'images' array".into()); return rep; }
    };
    for item in &items {
        let (path, size, hash) = (
            item.get("path").and_then(|v| v.as_str()).unwrap_or(""),
            item.get("size").and_then(|v| if let Json::Num(n) = v { n.parse::<u64>().ok() } else { None }),
            item.get("sha256").and_then(|v| v.as_str()).unwrap_or(""),
        );
        let rel = path.trim_start_matches('/');
        if rel.split('/').any(|c| c == ".." || c == ".") || path.chars().any(|c| (c as u32) < 0x20) {
            rep.err(format!("manifest path traversal/control: {path:?}"));
            continue;
        }
        listed.insert(rel.to_string());
        rep.checked_paths += 1;
        let target = root.join(rel);
        match fs::symlink_metadata(&target) {
            Ok(md) if md.is_file() && !md.file_type().is_symlink() => {
                if size != Some(md.len()) {
                    rep.err(format!("size mismatch: {path} manifest={:?} disk={}", size, md.len()));
                    continue;
                }
                match sha256_file(&target) {
                    Ok(h) if h == hash => {}
                    Ok(h) => rep.err(format!("sha256 mismatch: {path} manifest={hash} disk={h}")),
                    Err(e) => rep.err(e),
                }
            }
            _ => rep.err(format!("missing on disk: {path}")),
        }
    }
    for img in &scan.images {
        if !listed.contains(&img.rel) {
            rep.warn(format!("image on disk not in catalog (drift): /{}", img.rel));
        }
    }
    rep
}

fn preflight(root: &Path) -> Result<(Vec<String>, Report), String> {
    let (all, scan) = walk(root)?;
    let mut rep = Report::default();
    for w in &scan.warnings { rep.warn(w.clone()); }
    let cfg = load_config(root)?;
    match &cfg {
        Some(cfg) => {
            let r = validate_config(root, &all, cfg);
            rep.errors.extend(r.errors);
            rep.warnings.extend(r.warnings);
            rep.checked_paths += r.checked_paths;
            // Config drift: whitelist hides images that exist on disk.
            if let Some(items) = cfg.get("image_list").and_then(|v| v.as_arr()) {
                let wl: Vec<String> = items.iter().filter_map(|v| v.as_str())
                    .map(|s| s.trim_start_matches('/').to_string()).collect();
                for img in &scan.images {
                    if !wl.iter().any(|p| p == &img.rel || wildcard_match(p, &img.rel)) {
                        rep.warn(format!("config drift: image hidden by image_list whitelist: /{}", img.rel));
                    }
                }
            }
        }
        None => rep.warn("no ventoy/ventoy.json (defaults will apply)".into()),
    }
    // Duplicate content: hash only same-size, non-zero candidates.
    let mut by_size: BTreeMap<u64, Vec<&Image>> = BTreeMap::new();
    for img in &scan.images { if img.size > 0 { by_size.entry(img.size).or_default().push(img); } }
    let mut dup_groups = 0usize;
    for group in by_size.values().filter(|g| g.len() > 1) {
        let mut by_hash: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for img in group {
            if let Ok(h) = sha256_file(&root.join(&img.rel)) {
                by_hash.entry(h).or_default().push(img.rel.clone());
            }
        }
        for paths in by_hash.values().filter(|p| p.len() > 1) {
            dup_groups += 1;
            rep.warn(format!("duplicate content (identical SHA-256): {}", paths.join(", ")));
        }
    }
    let total: u64 = scan.images.iter().map(|i| i.size).sum();
    let verdict = if !rep.errors.is_empty() { "FAIL" } else if !rep.warnings.is_empty() { "WARN" } else { "PASS" };
    let lines = vec![
        format!("preflight: {} image(s), {} total, {} symlink(s) skipped, {} .ventoyignore dir(s)",
            scan.images.len(), human(total), scan.skipped_symlinks, scan.ignored_dirs),
        format!("config paths checked: {}, duplicate-content groups: {}", rep.checked_paths, dup_groups),
        format!("verdict: {verdict} ({} error(s), {} warning(s))", rep.errors.len(), rep.warnings.len()),
    ];
    rep.errors.sort(); rep.errors.dedup();
    rep.warnings.sort(); rep.warnings.dedup();
    Ok((lines, rep))
}

// ---------- CLI ----------
// Exit codes: 0 ok, 1 validation/planning failure, 2 usage or I/O error.
const USAGE: &str = "\
ventoy-rust 0.2.0 — Ventoy rewrite in Rust (upstream boot payload: Ventoy v1.1.19, GPL)
install-image builds a bootable disk image FILE (never a real device).

USAGE:
  ventoy-rust install-image <out.img> --size-mib N [--gpt|--mbr] [--iso FILE]... [--force]
  ventoy-rust verify-image <img>               verify partitions, payload hash, ISO list
  ventoy-rust scan <dir>                       list iso/wim/img/vhd/vhdx/efi/vtoy images
  ventoy-rust plan --size-bytes N [--style gpt|mbr] [--reserve-mib N]
  ventoy-rust config <dir>                     print a ventoy.json skeleton
  ventoy-rust check <dir>                      validate ventoy/ventoy.json if present
  ventoy-rust menu <dir>                       deterministic boot-menu preview (innovation)
  ventoy-rust catalog <dir>                    SHA-256 image catalog manifest (innovation)
  ventoy-rust verify-catalog <dir> <manifest>  verify disk against catalog (innovation)
  ventoy-rust preflight <dir>                  health report: scan+config+drift+duplicates (innovation)
  ventoy-rust --help | --version
Exit codes: 0 ok, 1 validation/planning failure, 2 usage or I/O error.";

fn print_report(rep: &Report) {
    for e in &rep.errors { eprintln!("error: {e}"); }
    for w in &rep.warnings { eprintln!("warning: {w}"); }
}

fn run(args: &[String]) -> u8 {
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        eprintln!("{USAGE}");
        return 2;
    };
    match cmd {
        "--help" | "-h" | "help" => { println!("{USAGE}"); 0 }
        "--version" | "-V" => { println!("ventoy-rust 0.2.0 (upstream reference: {UPSTREAM_REFERENCE})"); 0 }
        "install-image" => install::install_image(&args[1..]),
        "verify-image" => install::verify_image(&args[1..]),
        "scan" => {
            let Some(dir) = args.get(1) else { eprintln!("usage: scan <dir>"); return 2; };
            if args.len() > 2 { eprintln!("usage: scan <dir>"); return 2; }
            match walk(Path::new(dir)) {
                Ok((_, scan)) => {
                    for img in &scan.images {
                        println!("{:>14}  {:<10}  {:<5}  {}", img.size, human(img.size), img.ext, img.rel);
                    }
                    let total: u64 = scan.images.iter().map(|i| i.size).sum();
                    println!("{} image(s), {} total", scan.images.len(), human(total));
                    for w in &scan.warnings { eprintln!("warning: {w}"); }
                    0
                }
                Err(e) => { eprintln!("error: {e}"); 2 }
            }
        }
        "plan" => {
            let (mut size, mut style, mut reserve) = (None::<u64>, "gpt".to_string(), 0u64);
            let mut i = 1;
            while i < args.len() {
                let (flag, val) = match args[i].split_once('=') {
                    Some((f, v)) => (f.to_string(), Some(v.to_string())),
                    None => (args[i].clone(), args.get(i + 1).cloned()),
                };
                let Some(val) = val else { eprintln!("missing value for {flag}"); return 2; };
                match flag.as_str() {
                    "--size-bytes" => match val.parse::<u64>() {
                        Ok(v) => size = Some(v),
                        Err(_) => { eprintln!("--size-bytes must be an unsigned integer"); return 2; }
                    },
                    "--style" => style = val.to_ascii_lowercase(),
                    "--reserve-mib" => match val.parse::<u64>() {
                        Ok(v) => reserve = v,
                        Err(_) => { eprintln!("--reserve-mib must be an unsigned integer"); return 2; }
                    },
                    other => { eprintln!("unknown option: {other}"); return 2; }
                }
                i += if args[i].contains('=') { 1 } else { 2 };
            }
            let Some(size) = size else { eprintln!("usage: plan --size-bytes N [--style gpt|mbr] [--reserve-mib N]"); return 2; };
            match compute_plan(size, &style, reserve) {
                Ok(plan) => { print_plan(&plan); 0 }
                Err(e) => { eprintln!("error: {e}"); 1 }
            }
        }
        "config" => {
            let Some(dir) = args.get(1) else { eprintln!("usage: config <dir>"); return 2; };
            match walk(Path::new(dir)) {
                Ok((_, scan)) => { print!("{}", generate_config(&scan)); 0 }
                Err(e) => { eprintln!("error: {e}"); 2 }
            }
        }
        "check" => {
            let Some(dir) = args.get(1) else { eprintln!("usage: check <dir>"); return 2; };
            let root = Path::new(dir);
            let (all, _) = match walk(root) { Ok(v) => v, Err(e) => { eprintln!("error: {e}"); return 2; } };
            match load_config(root) {
                Ok(None) => { println!("no ventoy/ventoy.json present; nothing to validate"); 0 }
                Ok(Some(cfg)) => {
                    let rep = validate_config(root, &all, &cfg);
                    print_report(&rep);
                    if rep.errors.is_empty() {
                        println!("ventoy.json OK ({} referenced path(s) checked)", rep.checked_paths);
                        0
                    } else { 1 }
                }
                Err(e) => { eprintln!("error: {e}"); 1 }
            }
        }
        "menu" => {
            let Some(dir) = args.get(1) else { eprintln!("usage: menu <dir>"); return 2; };
            let root = Path::new(dir);
            let (_, scan) = match walk(root) { Ok(v) => v, Err(e) => { eprintln!("error: {e}"); return 2; } };
            let cfg = match load_config(root) { Ok(c) => c, Err(e) => { eprintln!("error: {e}"); return 1; } };
            let lines = menu_preview(&scan, cfg.as_ref());
            if lines.is_empty() { println!("(menu would be empty)"); }
            for l in lines { println!("{l}"); }
            0
        }
        "catalog" => {
            let Some(dir) = args.get(1) else { eprintln!("usage: catalog <dir>"); return 2; };
            let root = Path::new(dir);
            match walk(root).and_then(|(_, scan)| catalog_json(root, &scan)) {
                Ok(json) => { print!("{json}"); 0 }
                Err(e) => { eprintln!("error: {e}"); 2 }
            }
        }
        "verify-catalog" => {
            let (Some(dir), Some(manifest)) = (args.get(1), args.get(2)) else {
                eprintln!("usage: verify-catalog <dir> <manifest.json>");
                return 2;
            };
            let root = Path::new(dir);
            if fs::metadata(manifest).map(|m| m.len() > MAX_JSON_BYTES).unwrap_or(false) {
                eprintln!("error: manifest larger than {} MiB; refusing", MAX_JSON_BYTES / MIB);
                return 2;
            }
            let text = match fs::read_to_string(manifest) {
                Ok(t) => t,
                Err(e) => { eprintln!("error: read {manifest}: {e}"); return 2; }
            };
            let parsed = match parse_json(&text) { Ok(j) => j, Err(e) => { eprintln!("error: manifest: {e}"); return 1; } };
            match walk(root) {
                Ok((_, scan)) => {
                    let rep = verify_catalog(root, &scan, &parsed);
                    print_report(&rep);
                    if rep.errors.is_empty() {
                        println!("catalog OK ({} image(s) verified)", rep.checked_paths);
                        0
                    } else { 1 }
                }
                Err(e) => { eprintln!("error: {e}"); 2 }
            }
        }
        "preflight" => {
            let Some(dir) = args.get(1) else { eprintln!("usage: preflight <dir>"); return 2; };
            match preflight(Path::new(dir)) {
                Ok((lines, rep)) => {
                    for l in lines { println!("{l}"); }
                    print_report(&rep);
                    if rep.errors.is_empty() { 0 } else { 1 }
                }
                Err(e) => { eprintln!("error: {e}"); 1 }
            }
        }
        other => { eprintln!("unknown command: {other}\n{USAGE}"); 2 }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn tempdir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("ventoy-rust-test-{}-{tag}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }
    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, data).unwrap();
    }
    fn check_cfg(root: &Path, json: &str) -> Report {
        write(root, "ventoy/ventoy.json", json.as_bytes());
        let (all, _) = walk(root).unwrap();
        let cfg = load_config(root).unwrap().unwrap();
        validate_config(root, &all, &cfg)
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    #[test]
    fn scan_extensions_sorted_zero_duplicate() {
        let d = tempdir("scan");
        write(&d, "b/ubuntu.ISO", b"1234");
        write(&d, "a/debian.iso", b"12");
        write(&d, "a/win.wim", b"");
        write(&d, "c/ubuntu.iso", b"xy");
        write(&d, "disk.vtoy", b"v");
        write(&d, "boot.efi", b"e");
        write(&d, "notes.txt", b"no");
        let (_, scan) = walk(&d).unwrap();
        let rels: Vec<&str> = scan.images.iter().map(|i| i.rel.as_str()).collect();
        assert_eq!(rels, ["a/debian.iso", "a/win.wim", "b/ubuntu.ISO", "boot.efi", "c/ubuntu.iso", "disk.vtoy"]);
        assert!(scan.warnings.iter().any(|w| w.contains("zero-byte") && w.contains("win.wim")));
        assert!(scan.warnings.iter().any(|w| w.contains("duplicate basename 'ubuntu.iso'")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn scan_ventoyignore_and_symlink_not_followed() {
        let d = tempdir("ignore");
        write(&d, "keep.iso", b"k");
        write(&d, "hidden/secret.iso", b"s");
        write(&d, "hidden/.ventoyignore", b"");
        #[cfg(unix)]
        {
            write(&d, "real/target.iso", b"t");
            std::os::unix::fs::symlink(d.join("real"), d.join("loop")).unwrap();
            std::os::unix::fs::symlink(d.join("keep.iso"), d.join("link.iso")).unwrap();
        }
        let (_, scan) = walk(&d).unwrap();
        let rels: Vec<&str> = scan.images.iter().map(|i| i.rel.as_str()).collect();
        assert!(rels.contains(&"keep.iso"));
        assert!(!rels.iter().any(|r| r.contains("secret")), "{rels:?}");
        assert!(!rels.iter().any(|r| r.starts_with("loop/") || *r == "link.iso"), "{rels:?}");
        assert_eq!(scan.ignored_dirs, 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn plan_alignment_reserve_and_styles() {
        let gib = 1024 * MIB;
        let plan = compute_plan(16 * gib, "gpt", 1024).unwrap();
        assert_eq!(plan.partitions[0].start, MIB);
        assert_eq!(plan.partitions[1].size, 32 * MIB);
        assert_eq!(plan.partitions[1].start % MIB, 0);
        // EFI ends 1 GiB reserve + 1 MiB GPT tail before the (aligned) disk end.
        assert_eq!(plan.partitions[1].start + plan.partitions[1].size, 16 * gib - 1024 * MIB - MIB);
        assert_eq!(plan.partitions[0].start + plan.partitions[0].size, plan.partitions[1].start);
        let mbr = compute_plan(16 * gib + 12345, "mbr", 0).unwrap();
        assert_eq!(mbr.partitions[1].start + mbr.partitions[1].size, 16 * gib); // aligned down
    }

    #[test]
    fn plan_refuses_too_small_overflow_and_mbr_huge() {
        assert!(compute_plan(64 * MIB, "gpt", 0).is_err());
        assert!(compute_plan(1024 * MIB, "gpt", 2000).is_err());
        assert!(compute_plan(u64::MAX, "gpt", u64::MAX).is_err());
        assert!(compute_plan(u64::MAX, "mbr", 0).is_err());
        assert!(compute_plan(16 * 1024 * MIB, "bogus", 0).is_err());
        // Huge GPT size must not overflow/panic.
        let big = compute_plan(u64::MAX, "gpt", 0).unwrap();
        assert_eq!(big.partitions[1].size, 32 * MIB);
    }

    #[test]
    fn config_generation_escapes_and_validates() {
        let d = tempdir("gen");
        write(&d, "my \"quoted\" \u{1}disk.iso", b"x");
        let (_, scan) = walk(&d).unwrap();
        let text = generate_config(&scan);
        assert!(text.contains("\\u0001"), "{text}");
        assert!(text.contains("\\\"quoted\\\""), "{text}");
        let parsed = parse_json(&text).unwrap();
        assert!(parsed.get("control").is_some());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn check_unknown_key_missing_and_traversal() {
        let d = tempdir("check1");
        write(&d, "iso/a.iso", b"a");
        let rep = check_cfg(&d, r#"{"bogus_plugin":[],"menu_alias":[{"image":"/iso/missing.iso","alias":"X"}]}"#);
        assert!(rep.errors.iter().any(|e| e.contains("unknown plugin key")), "{:?}", rep.errors);
        assert!(rep.errors.iter().any(|e| e.contains("does not exist")), "{:?}", rep.errors);
        let rep = check_cfg(&d, r#"{"persistence":[{"image":"/iso/a.iso","backend":"/../etc/passwd"}]}"#);
        assert!(rep.errors.iter().any(|e| e.contains("traversal")), "{:?}", rep.errors);
        let rep = check_cfg(&d, r#"{"image_list":["relative.iso"]}"#);
        assert!(rep.errors.iter().any(|e| e.contains("begin with '/'")), "{:?}", rep.errors);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn check_conf_replace_org_is_in_iso_not_on_disk() {
        // Regression class of upstream v1.1.18/v1.1.19 Plugson check fixes:
        // `org` lives inside the ISO; only `iso` + `new` exist on disk.
        let d = tempdir("confreplace");
        write(&d, "iso/a.iso", b"a");
        write(&d, "ventoy/grub.cfg", b"menu");
        let rep = check_cfg(&d, r#"{"conf_replace":[{"iso":"/iso/a.iso","org":"/boot/grub/grub.cfg","new":"/ventoy/grub.cfg"}]}"#);
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        let rep = check_cfg(&d, r#"{"conf_replace":[{"iso":"/iso/a.iso","org":"boot/grub.cfg","new":"/ventoy/nope.cfg"}]}"#);
        assert_eq!(rep.errors.len(), 2, "{:?}", rep.errors);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn check_mode_suffixes_fuzzy_case_and_exclusivity() {
        let d = tempdir("modes");
        write(&d, "ISO/Ubuntu.iso", b"u");
        let rep = check_cfg(&d, r#"{"image_list_uefi":["/ISO/*.iso"],"theme_legacy":{"file":"/ISO/Ubuntu.iso"}}"#);
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        let rep = check_cfg(&d, r#"{"menu_alias":[{"image":"/iso/ubuntu.iso","alias":"U"}]}"#);
        assert!(rep.errors.iter().any(|e| e.contains("case mismatch")), "{:?}", rep.errors);
        let rep = check_cfg(&d, r#"{"image_list":["/ISO/Ubuntu.iso"],"image_blacklist":[]}"#);
        assert!(rep.errors.iter().any(|e| e.contains("mutually exclusive")), "{:?}", rep.errors);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn json_parser_rejects_garbage_and_deep_nesting() {
        assert!(parse_json("{").is_err());
        assert!(parse_json("{} extra").is_err());
        assert!(parse_json(&"[".repeat(200)).is_err());
        assert_eq!(parse_json(r#""A""#).unwrap(), Json::Str("A".into()));
        assert!(parse_json("\"\u{1}\"").is_err());
    }

    #[test]
    fn menu_preview_alias_whitelist_default() {
        let d = tempdir("menu");
        write(&d, "a.iso", b"1");
        write(&d, "b.iso", b"22");
        write(&d, "c.iso", b"333");
        let cfg = parse_json(r#"{
            "control":[{"VTOY_DEFAULT_IMAGE":"/b.iso"}],
            "menu_alias":[{"image":"/b.iso","alias":"Bee"}],
            "image_blacklist":["/c.iso"]}"#).unwrap();
        let (_, scan) = walk(&d).unwrap();
        let lines = menu_preview(&scan, Some(&cfg));
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("*") && lines[1].contains("Bee"), "{lines:?}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn catalog_verify_detects_tamper_and_drift() {
        let d = tempdir("catalog");
        write(&d, "a.iso", b"alpha");
        write(&d, "b.iso", b"beta!");
        let (_, scan) = walk(&d).unwrap();
        let manifest = parse_json(&catalog_json(&d, &scan).unwrap()).unwrap();
        assert!(verify_catalog(&d, &scan, &manifest).errors.is_empty());
        write(&d, "a.iso", b"ALPHA"); // same size, different bytes
        let (_, scan2) = walk(&d).unwrap();
        let rep = verify_catalog(&d, &scan2, &manifest);
        assert!(rep.errors.iter().any(|e| e.contains("sha256 mismatch")), "{:?}", rep.errors);
        write(&d, "new.iso", b"n");
        let (_, scan3) = walk(&d).unwrap();
        let rep = verify_catalog(&d, &scan3, &manifest);
        assert!(rep.warnings.iter().any(|w| w.contains("drift")), "{:?}", rep.warnings);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn preflight_duplicate_content_and_drift() {
        let d = tempdir("preflight");
        write(&d, "x/a.iso", b"same-bytes");
        write(&d, "y/b.iso", b"same-bytes");
        write(&d, "z/c.iso", b"different!");
        write(&d, "ventoy/ventoy.json", br#"{"image_list":["/x/a.iso"]}"#);
        let (lines, rep) = preflight(&d).unwrap();
        assert!(lines.iter().any(|l| l.contains("verdict: WARN")), "{lines:?}");
        assert!(rep.warnings.iter().any(|w| w.contains("duplicate content")), "{:?}", rep.warnings);
        assert!(rep.warnings.iter().any(|w| w.contains("config drift")), "{:?}", rep.warnings);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn wildcard_matching() {
        assert!(wildcard_match("ISO/*.iso", "ISO/a/b.iso"));
        assert!(wildcard_match("ISO/?.iso", "ISO/a.iso"));
        assert!(!wildcard_match("ISO/?.iso", "ISO/ab.iso"));
        assert!(!wildcard_match("*.wim", "a.iso"));
    }
}
