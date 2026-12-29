
// install-image / verify-image: build a bootable Ventoy disk *image file*
// (never a real device). Boot payload is the official upstream Ventoy
// v1.1.19 GPL payload (boot.img + core.img + ventoy.disk.img), pinned by
// SHA-256 and shipped beside the binary in payload/ with attribution.
// Data partition is FAT32 formatted by this code (4 GiB single-file limit,
// stated honestly; upstream exFAT has no such limit).
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const PAYLOAD_SHA256: [(&str, &str); 3] = [
    ("ventoy.disk.img", "3fa7895d8128cd9965e674c8eeb01737d20e3271ee3f9888e2715840139b6d4f"),
    ("core.img", "6859cac8791ddddf96baa60b914efa2ef1a5b2d51c4ce91dc190eff5ffbccd23"),
    ("boot.img", "b57001cea0d773ecafbb81c6f96d1ff81b5c93da3eb10f1b28f52195a382da2d"),
];
const SECTOR: u64 = 512;
const EFI_SECTORS: u64 = 32 * 1024 * 1024 / SECTOR;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}
fn put16(b: &mut [u8], o: usize, v: u16) { b[o..o + 2].copy_from_slice(&v.to_le_bytes()); }
fn put32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
fn put64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }
fn get16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes([b[o], b[o + 1]]) }
fn get32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
fn get64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }

pub fn find_payload(explicit: Option<&str>) -> Result<PathBuf, String> {
    let mut cands: Vec<PathBuf> = Vec::new();
    if let Some(p) = explicit { cands.push(PathBuf::from(p)); }
    if let Ok(p) = std::env::var("VENTOY_PAYLOAD_DIR") { cands.push(PathBuf::from(p)); }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            cands.push(d.join("payload"));
            if let Some(p) = d.parent() { cands.push(p.join("payload")); }
        }
    }
    cands.push(PathBuf::from("payload"));
    for c in &cands {
        if PAYLOAD_SHA256.iter().all(|(n, _)| c.join(n).is_file()) {
            for (n, want) in PAYLOAD_SHA256 {
                let got = crate::sha256_file(&c.join(n))?;
                if got != want {
                    return Err(format!("payload {n} SHA-256 mismatch (got {got}); refusing"));
                }
            }
            return Ok(c.clone());
        }
    }
    Err("boot payload not found: expected payload/{ventoy.disk.img,core.img,boot.img} beside the binary or --payload-dir DIR (official Ventoy v1.1.19 GPL payload)".into())
}

struct Layout { data_start: u64, data_sectors: u64, efi_start: u64 }

fn layout(total_sectors: u64, gpt: bool) -> Result<Layout, String> {
    let data_start = 2048u64; // 1 MiB
    let tail = if gpt { 33 } else { 0 };
    if total_sectors < data_start + EFI_SECTORS + tail + 64 * 2048 {
        return Err("image too small: need at least 256 MiB".into());
    }
    let efi_start = total_sectors - tail - EFI_SECTORS;
    Ok(Layout { data_start, data_sectors: efi_start - data_start, efi_start })
}

// ---- FAT32 formatter + root file writer (contiguous chains) ----
struct Fat32 { spc: u32, reserved: u32, fat_sectors: u32, clusters: u32 }
fn fat32_geometry(sectors: u64) -> Fat32 {
    let spc: u32 = if sectors <= 4_194_304 { 8 } else if sectors <= 33_554_432 { 16 } else { 64 };
    let reserved = 32u32;
    let mut fat_sectors = 1u32;
    loop {
        let data = sectors - reserved as u64 - 2 * fat_sectors as u64;
        let clusters = (data / spc as u64) as u32;
        let need = ((clusters as u64 + 2) * 4).div_ceil(SECTOR) as u32;
        if need <= fat_sectors { return Fat32 { spc, reserved, fat_sectors, clusters }; }
        fat_sectors = need;
    }
}
fn lfn_checksum(alias: &[u8; 11]) -> u8 {
    let mut s = 0u8;
    for &c in alias { s = ((s & 1) << 7) | (s >> 1); s = s.wrapping_add(c); }
    s
}
fn alias83(name: &str, taken: &mut Vec<[u8; 11]>) -> [u8; 11] {
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, e),
        _ => (name, ""),
    };
    let clean = |s: &str, n: usize| -> String {
        s.chars().filter(|c| c.is_ascii_alphanumeric() || "_-".contains(*c))
            .collect::<String>().to_ascii_uppercase().chars().take(n).collect()
    };
    for i in 0..100u32 {
        let mut st = clean(stem, if i == 0 { 8 } else { 6 });
        if i > 0 { st.push_str(&format!("~{i}")); }
        while st.len() < 8 { st.push(' '); }
        let mut ex = clean(ext, 3);
        while ex.len() < 3 { ex.push(' '); }
        let mut a = [b' '; 11];
        a[..8].copy_from_slice(st.as_bytes());
        a[8..].copy_from_slice(ex.as_bytes());
        if !taken.contains(&a) { taken.push(a); return a; }
    }
    unreachable!()
}
fn dir_entries(name: &str, alias: &[u8; 11], cluster: u32, size: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let units: Vec<u16> = name.encode_utf16().collect();
    let chunks = units.len().div_ceil(13).max(1);
    let cks = lfn_checksum(alias);
    for idx in (0..chunks).rev() {
        let mut e = [0xFFu8; 32];
        e[0] = (idx as u8 + 1) | if idx == chunks - 1 { 0x40 } else { 0 };
        e[11] = 0x0F; e[12] = 0; e[13] = cks; put16(&mut e, 26, 0);
        let slots = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (j, &slot) in slots.iter().enumerate() {
            let pos = idx * 13 + j;
            let v: u16 = if pos < units.len() { units[pos] } else if pos == units.len() { 0 } else { 0xFFFF };
            put16(&mut e, slot, v);
        }
        out.extend_from_slice(&e);
    }
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(alias);
    e[11] = 0x20; // archive
    put16(&mut e, 20, (cluster >> 16) as u16);
    put16(&mut e, 26, cluster as u16);
    put32(&mut e, 28, size);
    out.extend_from_slice(&e);
    out
}

fn write_at(f: &mut File, offset: u64, data: &[u8]) -> Result<(), String> {
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    f.write_all(data).map_err(|e| e.to_string())
}
fn copy_at(f: &mut File, offset: u64, src: &Path) -> Result<u64, String> {
    let mut s = File::open(src).map_err(|e| format!("{}: {e}", src.display()))?;
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    std::io::copy(&mut s, f).map_err(|e| e.to_string())
}

pub fn install_image(args: &[String]) -> u8 {
    match install_inner(args) {
        Ok(msg) => { println!("{msg}"); 0 }
        Err(e) => { eprintln!("error: {e}"); 2 }
    }
}
fn install_inner(args: &[String]) -> Result<String, String> {
    let (mut out, mut size_mib, mut gpt, mut force, mut payload_dir) =
        (None::<String>, 0u64, false, false, None::<String>);
    let mut isos: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let mut val = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = &inline { return Ok(v.clone()); }
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--size-mib" => size_mib = val(&mut i)?.parse().map_err(|_| "--size-mib must be an integer")?,
            "--payload-dir" => payload_dir = Some(val(&mut i)?),
            "--gpt" => gpt = true,
            "--mbr" => gpt = false,
            "--force" => force = true,
            "--iso" => isos.push(val(&mut i)?),
            _ if !flag.starts_with("--") && out.is_none() => out = Some(a.clone()),
            other => return Err(format!("unknown option: {other}")),
        }
        i += 1;
    }
    let out = out.ok_or("usage: install-image <out.img> --size-mib N [--gpt|--mbr] [--iso FILE]... [--force]")?;
    if out.starts_with("/dev/") { return Err("refusing to write a device; image files only".into()); }
    if size_mib < 256 { return Err("--size-mib must be at least 256".into()); }
    if !gpt && size_mib > 2 * 1024 * 1024 { return Err("MBR images are limited to 2 TiB; use --gpt".into()); }
    let out_path = Path::new(&out);
    if out_path.exists() && !force { return Err(format!("{out} exists; pass --force to overwrite")); }
    let payload = find_payload(payload_dir.as_deref())?;
    let mut files: Vec<(String, PathBuf, u64)> = Vec::new();
    let mut total_iso = 0u64;
    for iso in &isos {
        let p = Path::new(iso);
        let md = fs::metadata(p).map_err(|e| format!("{iso}: {e}"))?;
        if !md.is_file() { return Err(format!("{iso} is not a regular file")); }
        if md.len() >= 4 * 1024 * 1024 * 1024 {
            return Err(format!("{iso} is >= 4 GiB: FAT32 data partition cannot hold it (upstream exFAT can; documented limit)"));
        }
        let name = p.file_name().and_then(|n| n.to_str()).ok_or("ISO name is not UTF-8")?.to_string();
        if files.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&name)) {
            return Err(format!("duplicate ISO name: {name}"));
        }
        total_iso += md.len();
        files.push((name, p.to_path_buf(), md.len()));
    }
    let total_sectors = size_mib * 2048;
    let lay = layout(total_sectors, gpt)?;
    if total_iso > lay.data_sectors * SECTOR - 16 * 1024 * 1024 {
        return Err("ISOs do not fit in the data partition".into());
    }
    let mut f = OpenOptions::new().write(true).create(true).truncate(true)
        .open(out_path).map_err(|e| format!("{out}: {e}"))?;
    f.set_len(total_sectors * SECTOR).map_err(|e| e.to_string())?;

    // EFI partition: upstream FAT16 image verbatim.
    copy_at(&mut f, lay.efi_start * SECTOR, &payload.join("ventoy.disk.img"))?;

    // Data partition: FAT32.
    let g = fat32_geometry(lay.data_sectors);
    let cluster_bytes = g.spc as u64 * SECTOR;
    let mut boot = [0u8; 512];
    boot[0] = 0xEB; boot[1] = 0x58; boot[2] = 0x90;
    boot[3..11].copy_from_slice(b"VENTOYRS");
    put16(&mut boot, 11, 512);
    boot[13] = g.spc as u8;
    put16(&mut boot, 14, g.reserved as u16);
    boot[16] = 2;
    put16(&mut boot, 17, 0);
    put16(&mut boot, 19, 0);
    boot[21] = 0xF8;
    put16(&mut boot, 22, 0);
    put16(&mut boot, 24, 63);
    put16(&mut boot, 26, 255);
    put32(&mut boot, 28, lay.data_start as u32);
    put32(&mut boot, 32, lay.data_sectors as u32);
    put32(&mut boot, 36, g.fat_sectors);
    put16(&mut boot, 40, 0);
    put16(&mut boot, 42, 0);
    put32(&mut boot, 44, 2);
    put16(&mut boot, 48, 1);
    put16(&mut boot, 50, 6);
    boot[64] = 0x80; boot[66] = 0x29;
    put32(&mut boot, 67, 0x20261229);
    boot[71..82].copy_from_slice(b"Ventoy     ");
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510] = 0x55; boot[511] = 0xAA;
    let data_off = lay.data_start * SECTOR;
    write_at(&mut f, data_off, &boot)?;
    let mut fsinfo = [0u8; 512];
    put32(&mut fsinfo, 0, 0x41615252);
    put32(&mut fsinfo, 484, 0x61417272);
    put32(&mut fsinfo, 488, 0xFFFF_FFFF);
    put32(&mut fsinfo, 492, 0xFFFF_FFFF);
    put32(&mut fsinfo, 508, 0xAA550000);
    write_at(&mut f, data_off + SECTOR, &fsinfo)?;
    write_at(&mut f, data_off + 6 * SECTOR, &boot)?;
    write_at(&mut f, data_off + 7 * SECTOR, &fsinfo)?;

    // Allocate root (cluster 2) + files contiguously; build FAT + root dir.
    let mut fat = vec![0u8; g.fat_sectors as usize * 512];
    put32(&mut fat, 0, 0x0FFF_FFF8);
    put32(&mut fat, 4, 0xFFFF_FFFF);
    let mut next_cluster = 2u32;
    let mut root = Vec::new();
    let mut label = [b' '; 32];
    label[..11].copy_from_slice(b"Ventoy     ");
    label[11] = 0x08;
    root.extend_from_slice(&label);
    let mut taken: Vec<[u8; 11]> = Vec::new();
    let root_cluster = next_cluster; next_cluster += 1;
    put32(&mut fat, root_cluster as usize * 4, 0x0FFF_FFFF);
    let data_region = data_off + (g.reserved as u64 + 2 * g.fat_sectors as u64) * SECTOR;
    let cluster_off = |c: u32| data_region + (c as u64 - 2) * cluster_bytes;
    for (name, path, size) in &files {
        let ncl = (*size).div_ceil(cluster_bytes).max(1) as u32;
        if next_cluster + ncl - 2 > g.clusters { return Err("ISOs exceed FAT32 clusters".into()); }
        let start = next_cluster;
        for k in 0..ncl {
            let v = if k + 1 == ncl { 0x0FFF_FFFF } else { start + k + 1 };
            put32(&mut fat, (start + k) as usize * 4, v);
        }
        next_cluster += ncl;
        copy_at(&mut f, cluster_off(start), path)?;
        let alias = alias83(name, &mut taken);
        root.extend_from_slice(&dir_entries(name, &alias, start, *size as u32));
    }
    if root.len() as u64 > cluster_bytes { return Err("too many ISO names for one root cluster".into()); }
    write_at(&mut f, cluster_off(root_cluster), &root)?;
    write_at(&mut f, data_off + g.reserved as u64 * SECTOR, &fat)?;
    write_at(&mut f, data_off + (g.reserved as u64 + g.fat_sectors as u64) * SECTOR, &fat)?;

    // Partition table + legacy boot code.
    if gpt {
        let boot_img = fs::read(payload.join("boot.img")).map_err(|e| e.to_string())?;
        let mut pmbr = [0u8; 512];
        pmbr[..440].copy_from_slice(&boot_img[..440]); // Ventoy MBR check expects its boot code
        pmbr[446] = 0; pmbr[447] = 0; pmbr[448] = 2; pmbr[449] = 0;
        pmbr[450] = 0xEE; pmbr[451] = 0xFF; pmbr[452] = 0xFF; pmbr[453] = 0xFF;
        put32(&mut pmbr, 454, 1);
        put32(&mut pmbr, 458, (total_sectors - 1).min(0xFFFF_FFFF) as u32);
        pmbr[510] = 0x55; pmbr[511] = 0xAA;
        write_at(&mut f, 0, &pmbr)?;
        let entries = gpt_entries(&lay, total_sectors);
        let ecrc = crc32(&entries);
        for (hdr_lba, entries_lba, alt) in [(1u64, 2u64, total_sectors - 1),
                                            (total_sectors - 1, total_sectors - 33, 1u64)] {
            write_at(&mut f, entries_lba * SECTOR, &entries)?;
            let mut h = [0u8; 512];
            h[0..8].copy_from_slice(b"EFI PART");
            put32(&mut h, 8, 0x0001_0000);
            put32(&mut h, 12, 92);
            put64(&mut h, 24, hdr_lba);
            put64(&mut h, 32, alt);
            put64(&mut h, 40, 34);
            put64(&mut h, 48, total_sectors - 34);
            h[56..72].copy_from_slice(&guid(0x56454E54));
            put64(&mut h, 72, entries_lba);
            put32(&mut h, 80, 128);
            put32(&mut h, 84, 128);
            put32(&mut h, 88, ecrc);
            let hcrc = crc32(&h[..92]);
            put32(&mut h, 16, hcrc);
            write_at(&mut f, hdr_lba * SECTOR, &h)?;
        }
    } else {
        let boot_img = fs::read(payload.join("boot.img")).map_err(|e| e.to_string())?;
        if boot_img.len() != 512 { return Err("payload boot.img is not 512 bytes".into()); }
        let mut mbr = boot_img;
        for slot in 0..4 { mbr[446 + slot * 16..446 + (slot + 1) * 16].fill(0); }
        let part = |mbr: &mut [u8], slot: usize, bootable: bool, ty: u8, start: u64, count: u64| {
            let o = 446 + slot * 16;
            mbr[o] = if bootable { 0x80 } else { 0 };
            mbr[o + 1] = 0xFE; mbr[o + 2] = 0xFF; mbr[o + 3] = 0xFF;
            mbr[o + 4] = ty;
            mbr[o + 5] = 0xFE; mbr[o + 6] = 0xFF; mbr[o + 7] = 0xFF;
            put32(mbr, o + 8, start as u32);
            put32(mbr, o + 12, count as u32);
        };
        part(&mut mbr, 0, true, 0x0C, lay.data_start, lay.data_sectors);
        part(&mut mbr, 1, false, 0xEF, lay.efi_start, EFI_SECTORS);
        mbr[510] = 0x55; mbr[511] = 0xAA;
        write_at(&mut f, 0, &mbr)?;
        copy_at(&mut f, SECTOR, &payload.join("core.img"))?;
    }
    f.sync_all().map_err(|e| e.to_string())?;
    Ok(format!(
        "installed {} ({} MiB, {}, FAT32 data + 32 MiB VTOYEFI, {} ISO(s))\nverify with: ventoy-rust verify-image {}",
        out, size_mib, if gpt { "GPT/UEFI" } else { "MBR/BIOS+UEFI" }, files.len(), out))
}
fn guid(seed: u32) -> [u8; 16] {
    let mut g = [0u8; 16];
    put32(&mut g, 0, seed);
    put16(&mut g, 4, 0x2026);
    put16(&mut g, 6, 0x4129);
    g[8] = 0x80; g[9] = 0x56;
    g[10..16].copy_from_slice(b"VENTOY");
    g
}
fn gpt_entries(lay: &Layout, total: u64) -> Vec<u8> {
    let mut e = vec![0u8; 128 * 128];
    let basic: [u8; 16] = [0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
                           0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7];
    let esp: [u8; 16] = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
                          0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];
    let _ = total;
    for (slot, ty, start, count, name) in [
        (0usize, basic, lay.data_start, lay.data_sectors, "Ventoy"),
        (1usize, esp, lay.efi_start, EFI_SECTORS, "VTOYEFI"),
    ] {
        let o = slot * 128;
        e[o..o + 16].copy_from_slice(&ty);
        e[o + 16..o + 32].copy_from_slice(&guid(0x56454E54 + slot as u32));
        put64(&mut e, o + 32, start);
        put64(&mut e, o + 40, start + count - 1);
        for (j, u) in name.encode_utf16().enumerate() { put16(&mut e, o + 56 + j * 2, u); }
    }
    e
}

pub fn verify_image(args: &[String]) -> u8 {
    match verify_inner(args) {
        Ok(msg) => { println!("{msg}"); 0 }
        Err(e) => { eprintln!("error: {e}"); 1 }
    }
}
fn read_at(f: &mut File, offset: u64, n: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; n];
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    f.read_exact(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}
fn verify_inner(args: &[String]) -> Result<String, String> {
    let path = args.first().ok_or("usage: verify-image <img>")?;
    if path.starts_with("/dev/") { return Err("refusing device paths".into()); }
    let mut f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    if len % SECTOR != 0 || len < 256 * 1024 * 1024 { return Err("not a plausible Ventoy image size".into()); }
    let mbr = read_at(&mut f, 0, 512)?;
    if mbr[510] != 0x55 || mbr[511] != 0xAA { return Err("missing 0x55AA signature".into()); }
    let mut parts: Vec<(u64, u64, String)> = Vec::new();
    let gpt = mbr[450] == 0xEE;
    if gpt {
        let h = read_at(&mut f, SECTOR, 512)?;
        if &h[0..8] != b"EFI PART" { return Err("missing GPT header".into()); }
        let stored = get32(&h, 16);
        let mut h2 = h.clone(); put32(&mut h2, 16, 0);
        if crc32(&h2[..92]) != stored { return Err("GPT header CRC mismatch".into()); }
        let entries = read_at(&mut f, get64(&h, 72) * SECTOR, 128 * 128)?;
        if crc32(&entries) != get32(&h, 88) { return Err("GPT entries CRC mismatch".into()); }
        for slot in 0..128 {
            let o = slot * 128;
            if entries[o..o + 16].iter().all(|&b| b == 0) { continue; }
            let start = get64(&entries, o + 32);
            let end = get64(&entries, o + 40);
            let name: String = (0..36).map(|j| get16(&entries, o + 56 + j * 2))
                .take_while(|&u| u != 0).filter_map(char::from_u32_u16).collect();
            parts.push((start, end - start + 1, name));
        }
    } else {
        for slot in 0..4 {
            let o = 446 + slot * 16;
            if mbr[o + 4] == 0 { continue; }
            parts.push((get32(&mbr, o + 8) as u64, get32(&mbr, o + 12) as u64,
                        format!("type-{:02x}", mbr[o + 4])));
        }
    }
    if parts.len() != 2 { return Err(format!("expected 2 partitions, found {}", parts.len())); }
    let (data, efi) = (&parts[0], &parts[1]);
    if efi.1 != EFI_SECTORS { return Err("EFI partition is not 32 MiB".into()); }
    let efi_boot = read_at(&mut f, efi.0 * SECTOR, 512)?;
    if &efi_boot[54..62] != b"FAT16   " || efi_boot[510] != 0x55 {
        return Err("EFI partition is not the upstream FAT16 VTOYEFI image".into());
    }
    // Hash EFI partition and compare with pinned payload hash.
    let mut hasher = crate::Sha256::new();
    f.seek(SeekFrom::Start(efi.0 * SECTOR)).map_err(|e| e.to_string())?;
    let mut left = EFI_SECTORS * SECTOR;
    let mut buf = [0u8; 65536];
    while left > 0 {
        let n = f.read(&mut buf[..left.min(65536) as usize]).map_err(|e| e.to_string())?;
        if n == 0 { return Err("short read on EFI partition".into()); }
        hasher.update(&buf[..n]);
        left -= n as u64;
    }
    let efi_hash = hasher.finish();
    if efi_hash != PAYLOAD_SHA256[0].1 {
        return Err(format!("EFI partition SHA-256 {efi_hash} != pinned upstream payload"));
    }
    let boot = read_at(&mut f, data.0 * SECTOR, 512)?;
    if &boot[82..90] != b"FAT32   " { return Err("data partition is not FAT32".into()); }
    let spc = boot[13] as u64;
    let reserved = get16(&boot, 14) as u64;
    let fat_secs = get32(&boot, 36) as u64;
    let root_cluster = get32(&boot, 44) as u64;
    let root_off = data.0 * SECTOR + (reserved + 2 * fat_secs) * SECTOR
        + (root_cluster - 2) * spc * SECTOR;
    let root = read_at(&mut f, root_off, (spc * SECTOR) as usize)?;
    let mut names = Vec::new();
    let mut lfn: Vec<u16> = Vec::new();
    for e in root.chunks_exact(32) {
        if e[0] == 0 { break; }
        if e[11] == 0x0F {
            let mut part = Vec::new();
            for slot in [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30] {
                let v = get16(e, slot);
                if v == 0 || v == 0xFFFF { break; }
                part.push(v);
            }
            part.extend_from_slice(&lfn);
            lfn = part;
        } else if e[11] & 0x08 == 0 {
            let name = if lfn.is_empty() {
                String::from_utf8_lossy(&e[..11]).trim().to_string()
            } else { String::from_utf16_lossy(&lfn) };
            names.push(format!("{name} ({} bytes)", get32(e, 28)));
            lfn.clear();
        } else { lfn.clear(); }
    }
    Ok(format!(
        "OK: {} {} MiB, data {} MiB FAT32, VTOYEFI 32 MiB (payload SHA-256 verified), {} file(s): {}",
        if gpt { "GPT" } else { "MBR" }, len / 1048576,
        data.1 * SECTOR / 1048576, names.len(),
        if names.is_empty() { "-".into() } else { names.join(", ") }))
}

trait FromU32U16 { fn from_u32_u16(v: u16) -> Option<char>; }
impl FromU32U16 for char {
    fn from_u32_u16(v: u16) -> Option<char> { char::from_u32(v as u32) }
}
