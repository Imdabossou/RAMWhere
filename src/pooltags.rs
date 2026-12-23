//! Works out which driver owns a kernel pool tag.
//!
//! Drivers pass their 4-byte tag as an immediate operand when allocating, so the tag's
//! bytes appear verbatim in the driver's code. We search every driver image for them and
//! score hits that look like `mov reg, imm32` higher than hits inside random data. Descriptions come from a small built-in table, plus Microsoft's
//! pooltag.txt when it is installed (Debugging Tools for Windows) or placed next to the exe.

use crate::model::{DriverFile, TagOwner};
use aho_corasick::{AhoCorasick, MatchKind};
use std::collections::HashMap;
use std::path::Path;

/// (tag or prefix ending in '*', owner, description)
const KNOWN: &[(&str, &str, &str)] = &[
    ("MmSt", "ntoskrnl.exe", "Mapped file bookkeeping (section prototype PTEs)"),
    ("MmCa", "ntoskrnl.exe", "Mapped file control areas"),
    ("Mm*", "ntoskrnl.exe", "Memory manager"),
    ("File", "ntoskrnl.exe", "File objects (open files)"),
    ("Thre", "ntoskrnl.exe", "Thread objects"),
    ("Proc", "ntoskrnl.exe", "Process objects"),
    ("Toke", "ntoskrnl.exe", "Security tokens"),
    ("Even", "ntoskrnl.exe", "Event objects"),
    ("Irp ", "ntoskrnl.exe", "I/O request packets"),
    ("Mdl ", "ntoskrnl.exe", "Memory descriptor lists"),
    ("Cont", "ntoskrnl.exe", "Contiguous physical memory for device drivers"),
    ("Vad*", "ntoskrnl.exe", "Virtual address descriptors (process address space)"),
    ("Ob*", "ntoskrnl.exe", "Object manager"),
    ("Se*", "ntoskrnl.exe", "Security"),
    ("Etw*", "ntoskrnl.exe", "Event tracing (ETW) buffers"),
    ("CM*", "ntoskrnl.exe", "Registry (configuration manager)"),
    ("Pp*", "ntoskrnl.exe", "Plug and Play"),
    ("sm*", "ntoskrnl.exe", "Store manager (memory compression / ReadyBoost)"),
    ("Vi*", "verifier", "Driver Verifier"),
    ("Ntf*", "ntfs.sys", "NTFS file system"),
    ("NtF*", "ntfs.sys", "NTFS file system"),
    ("FM*", "fltmgr.sys", "Filter Manager (used by antivirus/backup file system filters)"),
    ("Tcp*", "tcpip.sys", "TCP/IP"),
    ("Ale*", "tcpip.sys", "Windows Filtering Platform (firewall) endpoints"),
    ("Wfp*", "netio.sys", "Windows Filtering Platform"),
    ("Nd*", "ndis.sys", "Network driver interface"),
    ("Afd*", "afd.sys", "Winsock (network sockets)"),
    ("Dx*", "dxgkrnl.sys", "DirectX graphics kernel"),
    ("Gh*", "win32k", "GDI graphics objects"),
    ("Gla*", "win32k", "GDI graphics objects"),
    ("Us*", "win32k", "Window manager (USER)"),
];

/// Whether the built-in table names this exact tag, not just its prefix.
fn is_known_exactly(tag: &str) -> bool {
    KNOWN.iter().any(|(t, _, _)| *t == tag)
}

/// Turns pooltag.txt's owner column ("nt!mm", "tcpip.sys", "<unknown>") into a driver file name.
fn owner_file(owner: &str) -> Option<String> {
    let module = owner.split('!').next().unwrap_or("").trim().to_ascii_lowercase();
    if module.is_empty() || !module.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        return None;
    }
    Some(match module.as_str() {
        "nt" | "ntos" | "ntoskrnl" | "ntkrnlmp.exe" => "ntoskrnl.exe".into(),
        m if m.contains('.') => module,
        _ => format!("{module}.sys"),
    })
}

pub fn known_owner(tag: &str) -> Option<(&'static str, &'static str)> {
    KNOWN
        .iter()
        .find(|(t, _, _)| *t == tag)
        .or_else(|| {
            KNOWN.iter().filter(|(t, _, _)| t.ends_with('*')).find(|(t, _, _)| tag.starts_with(&t[..t.len() - 1]))
        })
        .map(|(_, o, d)| (*o, *d))
}

/// Parses Microsoft's pooltag.txt ("Tag  - driver.sys  - description").
pub fn load_pooltag_txt(path: &Path) -> HashMap<String, (String, String)> {
    let mut out = HashMap::new();
    let Ok(bytes) = std::fs::read(path) else { return out };
    for line in String::from_utf8_lossy(&bytes).lines() {
        if line.starts_with("//") || line.trim().is_empty() || line.len() < 6 {
            continue;
        }
        let mut parts = line.splitn(3, " - ");
        let (Some(tag), Some(owner)) = (parts.next(), parts.next()) else { continue };
        let tag = tag.trim_end_matches(['\t']).to_string();
        // By characters: the file isn't UTF-8, so a tag can hold multi-byte replacement characters.
        let tag = format!("{:<4}", tag.chars().take(4).collect::<String>());
        let desc = parts.next().unwrap_or("").trim().to_string();
        out.entry(tag).or_insert((owner.trim().to_string(), desc));
    }
    out
}

// `push imm32` (0x68) is left out on purpose: 64-bit code doesn't pass tags that way, and 0x68 is
// the letter 'h', so strings like "hThread" and "hFile" would count as strong hits.
fn looks_like_immediate(data: &[u8], at: usize) -> bool {
    let b1 = if at >= 1 { data[at - 1] } else { 0 };
    let b2 = if at >= 2 { data[at - 2] } else { 0 };
    let b3 = if at >= 3 { data[at - 3] } else { 0 };
    let b4 = if at >= 4 { data[at - 4] } else { 0 };
    (0xB8..=0xBF).contains(&b1)       // mov r32, imm32
        || (b2 == 0xC7 && (b1 & 0xC0) == 0xC0) // mov r/m32, imm32 (register form)
        || (b3 == 0xC7 && (0x40..0x80).contains(&b2)) // mov [reg+disp8], imm32
        || (b4 == 0xC7 && b3 == 0x44 && b2 == 0x24) // mov [rsp+disp8], imm32
        || (b2 == 0x81 && (b1 & 0xF8) == 0xF8) // cmp reg, imm32
        || (b2 == 0x41 && (0xB8..=0xBF).contains(&b1))
}

pub struct ScanResult {
    pub owners: HashMap<String, TagOwner>,
    pub files_scanned: usize,
    pub files_unreadable: usize,
}

/// Search driver images for the given tags. `tags` are (display string, raw bytes).
pub fn scan(drivers: &[DriverFile], tags: &[(String, [u8; 4])], descriptions: &HashMap<String, (String, String)>) -> ScanResult {
    let mut owners: HashMap<String, TagOwner> = HashMap::new();
    let mut files_scanned = 0;
    let mut files_unreadable = 0;
    let mut weak: HashMap<&str, String> = HashMap::new();
    if !tags.is_empty() {
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(tags.iter().map(|(_, raw)| raw.to_vec()))
            .expect("pattern build");
        // scores[tag][driver] = (strong hits, weak hits)
        let mut scores: Vec<HashMap<usize, (u32, u32)>> = vec![HashMap::new(); tags.len()];
        for (d, driver) in drivers.iter().enumerate() {
            let Ok(data) = std::fs::read(&driver.path) else {
                files_unreadable += 1;
                continue;
            };
            files_scanned += 1;
            for m in ac.find_overlapping_iter(&data) {
                let e = scores[m.pattern().as_usize()].entry(d).or_default();
                if looks_like_immediate(&data, m.start()) {
                    e.0 += 1;
                } else {
                    e.1 += 1;
                }
            }
        }
        let name = |d: usize| drivers[d].path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        for (i, (tag, _)) in tags.iter().enumerate() {
            let mut cands: Vec<(usize, u32)> = scores[i].iter().filter(|(_, s)| s.0 > 0).map(|(&d, s)| (d, s.0)).collect();
            // A driver that isn't loaded can't be holding memory, so it only counts as a fallback.
            cands.sort_by_key(|&(d, hits)| (std::cmp::Reverse(drivers[d].loaded), std::cmp::Reverse(hits), name(d)));
            let found = cands.iter().take(3).map(|&(d, _)| name(d)).collect();
            owners.insert(tag.clone(), TagOwner { drivers: found, description: None });
            // Only data hits: much weaker evidence, but still better than nothing if unique.
            if let (true, Some(&d)) = (scores[i].len() == 1, scores[i].keys().next()) {
                weak.insert(tag.as_str(), format!("{} (weak match)", name(d)));
            }
        }
    }
    for (tag, _) in tags {
        let e = owners.entry(tag.clone()).or_default();
        if let Some((owner, desc)) = descriptions.get(tag) {
            if !desc.is_empty() {
                e.description = Some(desc.clone());
            }
            if e.drivers.is_empty() {
                e.drivers.extend(owner_file(owner));
            }
        }
        if let Some((owner, desc)) = known_owner(tag) {
            if e.description.is_none() {
                e.description = Some(desc.to_string());
            }
            // Windows names object tags after the object type ("Thread" -> "Thre"), so they never
            // appear in ntoskrnl's code and a chance hit elsewhere must not outrank the table.
            if e.drivers.is_empty() || is_known_exactly(tag) {
                e.drivers.retain(|d| !d.eq_ignore_ascii_case(owner));
                e.drivers.insert(0, owner.to_string());
            }
        }
        if e.drivers.is_empty() {
            e.drivers.extend(weak.remove(tag.as_str()));
        }
    }
    ScanResult { owners, files_scanned, files_unreadable }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_immediate_tag() {
        let dir = std::env::temp_dir().join(format!("ramwhere-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("good.sys");
        let b = dir.join("other.sys");
        // 41 B8 'Leak' = mov r8d, 'kaeL' (tag shows as "Leak")
        std::fs::write(&a, [0x90, 0x41, 0xB8, b'L', b'e', b'a', b'k', 0x90]).unwrap();
        std::fs::write(&b, b"nothing Leak here").unwrap();
        // Not loaded, so it ranks below good.sys despite having more hits.
        let c = dir.join("absent.sys");
        std::fs::write(&c, b"\xB8Leak\xB8Leak\xB8Thre").unwrap();
        // A string, not code.
        let d = dir.join("strings.sys");
        std::fs::write(&d, b"hLeak hUniq").unwrap();
        let file = |path: std::path::PathBuf, loaded| DriverFile { path, loaded };
        let drivers = [file(a, true), file(b, true), file(c, false), file(d, true)];
        let tags = [("Leak".into(), *b"Leak"), ("Thre".into(), *b"Thre"), ("Uniq".into(), *b"Uniq")];
        let r = scan(&drivers, &tags, &HashMap::new());
        assert_eq!(r.owners["Leak"].drivers, ["good.sys", "absent.sys"]);
        assert_eq!(r.owners["Thre"].drivers, ["ntoskrnl.exe", "absent.sys"]);
        assert_eq!(r.owners["Uniq"].drivers, ["strings.sys (weak match)"]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn reads_pooltag_txt() {
        let p = std::env::temp_dir().join(format!("ramwhere-pooltag-{}.txt", std::process::id()));
        std::fs::write(&p, b"// comment\r\nIrp  - nt!io     - I/O packets\r\nab\xe9\xe9 - x.sys - Not UTF-8\r\n").unwrap();
        let m = load_pooltag_txt(&p);
        std::fs::remove_file(&p).ok();
        assert_eq!(m["Irp "], ("nt!io".to_string(), "I/O packets".to_string()));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn pooltag_owners_become_file_names() {
        assert_eq!(owner_file("nt!mm").as_deref(), Some("ntoskrnl.exe"));
        assert_eq!(owner_file("tcpip.sys").as_deref(), Some("tcpip.sys"));
        assert_eq!(owner_file("win32k!Foo").as_deref(), Some("win32k.sys"));
        assert_eq!(owner_file("<unknown>"), None);
        assert_eq!(owner_file("Some words"), None);
    }

    #[test]
    fn prefix_lookup() {
        assert_eq!(known_owner("FMfn").unwrap().0, "fltmgr.sys");
        assert_eq!(known_owner("MmSt").unwrap().1, "Mapped file bookkeeping (section prototype PTEs)");
    }
}
