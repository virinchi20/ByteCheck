//! Minimal, bounds-checked parser for Windows shortcut (.lnk) files ([MS-SHLLINK]).
//! Extracts the target path and command-line arguments; never panics on bad input.

#[derive(Debug, Default, Clone)]
pub struct LnkInfo {
    pub target: Option<String>,
    pub arguments: Option<String>,
    pub working_dir: Option<String>,
    pub relative_path: Option<String>,
}

impl LnkInfo {
    /// Target and arguments as one command line.
    pub fn command_line(&self) -> String {
        let target = self.target.clone().or_else(|| self.relative_path.clone()).unwrap_or_default();
        match &self.arguments {
            Some(a) if !a.is_empty() => format!("\"{target}\" {a}"),
            _ => target,
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn u16(&self, at: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.b.get(at..at + 2)?.try_into().ok()?))
    }
    fn u32(&self, at: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.b.get(at..at + 4)?.try_into().ok()?))
    }
    fn cstr(&self, at: usize) -> Option<String> {
        let s = self.b.get(at..)?;
        let end = s.iter().position(|&c| c == 0)?;
        Some(String::from_utf8_lossy(&s[..end]).to_string())
    }
    fn wstr(&self, at: usize) -> Option<String> {
        let s = self.b.get(at..)?;
        let mut units = Vec::new();
        for pair in s.chunks_exact(2) {
            let u = u16::from_le_bytes([pair[0], pair[1]]);
            if u == 0 {
                return Some(String::from_utf16_lossy(&units));
            }
            units.push(u);
        }
        None
    }
}

pub fn parse(data: &[u8]) -> Option<LnkInfo> {
    let r = Reader { b: data };
    if r.u32(0)? != 0x4C {
        return None;
    }
    let flags = r.u32(0x14)?;
    let unicode = flags & 0x80 != 0;
    let mut pos = 0x4Cusize;
    let mut info = LnkInfo::default();

    if flags & 0x01 != 0 {
        pos = pos.checked_add(2 + r.u16(pos)? as usize)?;
    }
    if flags & 0x02 != 0 {
        let size = r.u32(pos)? as usize;
        let header = r.u32(pos + 4)? as usize;
        let li_flags = r.u32(pos + 8)?;
        if li_flags & 0x1 != 0 {
            let base = if header >= 0x24 {
                r.u32(pos + 28).and_then(|o| r.wstr(pos + o as usize))
            } else {
                None
            }
            .or_else(|| r.u32(pos + 16).and_then(|o| r.cstr(pos + o as usize)));
            let suffix = r.u32(pos + 24).and_then(|o| r.cstr(pos + o as usize)).unwrap_or_default();
            if let Some(b) = base {
                info.target = Some(format!("{b}{suffix}"));
            }
        }
        pos = pos.checked_add(size)?;
    }

    // StringData, in fixed order.
    let mut read_string = |present: bool| -> Option<Option<String>> {
        if !present {
            return Some(None);
        }
        let count = r.u16(pos)? as usize;
        pos += 2;
        let s = if unicode {
            let bytes = data.get(pos..pos + count * 2)?;
            let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            pos += count * 2;
            String::from_utf16_lossy(&units)
        } else {
            let bytes = data.get(pos..pos + count)?;
            pos += count;
            String::from_utf8_lossy(bytes).to_string()
        };
        Some(Some(s))
    };
    let _name = read_string(flags & 0x04 != 0);
    info.relative_path = read_string(flags & 0x08 != 0).flatten();
    info.working_dir = read_string(flags & 0x10 != 0).flatten();
    info.arguments = read_string(flags & 0x20 != 0).flatten();
    let _icon = read_string(flags & 0x40 != 0);

    // ExtraData: the EnvironmentVariableDataBlock holds targets like %windir%\...
    if info.target.is_none() {
        let mut p = pos;
        for _ in 0..32 {
            let Some(size) = r.u32(p) else { break };
            if size < 8 {
                break;
            }
            if r.u32(p + 4) == Some(0xA000_0001) {
                let t = r.wstr(p + 8 + 260).filter(|s| !s.is_empty()).or_else(|| r.cstr(p + 8));
                info.target = t.map(|s| crate::util::expand_env(&s));
                break;
            }
            p = match p.checked_add(size as usize) {
                Some(n) => n,
                None => break,
            };
        }
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(parse(b"").is_none());
        assert!(parse(&[0x4c, 0, 0, 0]).is_none());
        let mut junk = vec![0u8; 0x60];
        junk[0] = 0x4c;
        junk[0x14] = 0xff; // every flag set, nothing valid behind them
        let _ = parse(&junk);
    }

    #[test]
    fn reads_unicode_arguments() {
        let mut d = vec![0u8; 0x4C];
        d[0] = 0x4C;
        d[0x14..0x18].copy_from_slice(&(0x20u32 | 0x80).to_le_bytes());
        let args: Vec<u16> = "-w hidden".encode_utf16().collect();
        d.extend_from_slice(&(args.len() as u16).to_le_bytes());
        for u in &args {
            d.extend_from_slice(&u.to_le_bytes());
        }
        let info = parse(&d).unwrap();
        assert_eq!(info.arguments.as_deref(), Some("-w hidden"));
    }
}
