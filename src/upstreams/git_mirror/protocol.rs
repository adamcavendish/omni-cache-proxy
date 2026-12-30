//! Protocol v2 framing. Never use the HTTP path as the identity of a negotiation.
use std::borrow::Cow;
use std::io::Read;

use bytes::Bytes;
use http::{HeaderMap, header};

use crate::OmniCacheProxyError;

pub const RESULT: &str = "application/x-git-upload-pack-result";
const MAX_REQUEST: usize = 16 * 1024 * 1024;

pub fn decode<'a>(
    headers: &HeaderMap,
    raw: &'a [u8],
) -> Result<Option<Cow<'a, [u8]>>, OmniCacheProxyError> {
    match headers.get(header::CONTENT_ENCODING) {
        None => Ok(Some(Cow::Borrowed(raw))),
        Some(enc) if enc == "gzip" => {
            let mut decoded = Vec::new();
            flate2::read::GzDecoder::new(raw)
                .take(MAX_REQUEST as u64 + 1)
                .read_to_end(&mut decoded)
                .map_err(|e| OmniCacheProxyError::decode("Git request", e))?;
            if decoded.len() > MAX_REQUEST {
                return Err(OmniCacheProxyError::RequestTooLarge);
            }
            Ok(Some(decoded.into()))
        }
        _ => Ok(None),
    }
}

#[derive(PartialEq)]
enum Packet<'a> {
    Data(&'a [u8]),
    Delimiter,
    Flush,
}

fn next<'a>(input: &mut &'a [u8]) -> Option<Packet<'a>> {
    let (size, rest) = input.split_at_checked(4)?;
    if !size.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    *input = rest;
    match usize::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()? {
        0 => Some(Packet::Flush),
        1 => Some(Packet::Delimiter),
        n @ 4..=65520 => {
            let (data, tail) = rest.split_at_checked(n - 4)?;
            *input = tail;
            Some(Packet::Data(data))
        }
        _ => None,
    }
}

fn line(data: &[u8]) -> &[u8] {
    data.strip_suffix(b"\n").unwrap_or(data)
}

pub fn is_ls_refs(mut raw: &[u8]) -> bool {
    matches!(next(&mut raw), Some(Packet::Data(d)) if line(d) == b"command=ls-refs")
}

pub fn advertisement(mut raw: &[u8]) -> bool {
    raw = raw
        .strip_prefix(b"001e# service=git-upload-pack\n0000")
        .unwrap_or(raw);
    if !matches!(next(&mut raw), Some(Packet::Data(d)) if line(d) == b"version 2") {
        return false;
    }
    let mut fetch = false;
    while let Some(packet) = next(&mut raw) {
        match packet {
            Packet::Data(data) if data.starts_with(b"fetch=") => fetch = true,
            Packet::Data(data) if !data.starts_with(b"ERR ") => {}
            Packet::Flush => return fetch && raw.is_empty(),
            _ => return false,
        }
    }
    false
}

fn oid(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Only pass a single understood fetch command to the local Git process. The
/// upstream pack must be independently indexable even when the client has bases.
pub fn fetch(mut raw: &[u8]) -> Option<Bytes> {
    let mut request = Vec::with_capacity(raw.len());
    let mut args = false;
    let mut wanted = false;
    let mut command = false;
    while !raw.is_empty() {
        let before = raw;
        match next(&mut raw)? {
            Packet::Flush if args && wanted && raw.is_empty() => {
                request.extend_from_slice(b"0000");
                return Some(request.into());
            }
            Packet::Delimiter if command && !args => args = true,
            Packet::Data(data) => {
                let arg = std::str::from_utf8(line(data)).ok()?;
                if arg.bytes().any(|b| b.is_ascii_control()) {
                    return None;
                }
                if !args {
                    match arg {
                        "command=fetch" if !command => command = true,
                        "object-format=sha1" => {}
                        _ if arg.starts_with("agent=") => {}
                        _ => return None,
                    }
                } else {
                    match arg {
                        "thin-pack" => continue,
                        "include-tag" | "ofs-delta" | "no-progress" | "done" | "wait-for-done"
                        | "filter blob:none" | "deepen-relative" => {}
                        _ => match arg.split_once(' ')? {
                            ("want", id) if oid(id) => wanted = true,
                            ("have" | "shallow", id) if oid(id) => {}
                            ("deepen", n)
                                if n.parse::<u32>()
                                    .is_ok_and(|n| n > 0 && n <= i32::MAX as u32) => {}
                            _ => return None,
                        },
                    }
                }
            }
            _ => return None,
        }
        request.extend_from_slice(&before[..before.len() - raw.len()]);
    }
    None
}

/// Native Git may finish a round with just ACKs and ask for more haves.
pub fn acknowledgments(mut raw: &[u8]) -> bool {
    if !matches!(next(&mut raw),Some(Packet::Data(d)) if line(d)==b"acknowledgments") {
        return false;
    }
    let mut any = false;
    while let Some(packet) = next(&mut raw) {
        match packet {
            Packet::Data(d) if line(d) == b"NAK" || d.starts_with(b"ACK ") => any = true,
            Packet::Flush => return any && raw.is_empty(),
            _ => return false,
        }
    }
    false
}

/// Count only sideband channel 1 after the packfile section. Progress, ACKs
/// and shallow boundaries are negotiation-specific and never persisted.
pub fn pack(mut raw: &[u8], mut consume: impl FnMut(&[u8])) -> bool {
    let mut in_pack = false;
    while let Some(packet) = next(&mut raw) {
        match packet {
            Packet::Flush => return in_pack && raw.is_empty(),
            Packet::Delimiter if !in_pack => {}
            Packet::Data(data) if !in_pack && !data.starts_with(b"ERR ") => {
                in_pack = line(data) == b"packfile";
            }
            Packet::Data([1, bytes @ ..]) if in_pack => consume(bytes),
            Packet::Data([2, ..]) if in_pack => {}
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_only_complete_non_error_sidebands() {
        let mut out = Vec::<u8>::new();
        assert!(pack(
            b"000dpackfile\n0009\x01PACK0006\x02.0006\x01a0000",
            |b| out.extend_from_slice(b)
        ));
        assert_eq!(out, b"PACKa");
        for invalid in [
            &b"000dpackfile\n0009\x01PAC"[..],
            b"000dpackfile\n0009\x01PACK",
            b"000dpackfile\n0006\x03!0000",
            b"000dpackfile\n0000junk",
            b"00090000",
        ] {
            assert!(!pack(invalid, |_| {}));
        }
    }

    #[test]
    fn validates_v2_discovery_and_ack_only_rounds() {
        let advert = b"000eversion 2\n0012fetch=shallow\n0000";
        assert!(advertisement(advert));
        assert!(!advertisement(b"000eversion 2\n0000"));
        assert!(!advertisement(
            b"001e# service=git-upload-pack\n0000login required"
        ));
        assert!(acknowledgments(b"0014acknowledgments\n0008NAK\n0000"));
        assert!(!acknowledgments(b"0014acknowledgments\n0008NAK\n0001"));
    }

    #[test]
    fn recognizes_one_fetch_and_strips_thin_pack() {
        let req = b"0011command=fetch0001000dthin-pack0032want 719735896c86b56fabec6cf3e825fb2ea640597a\n0009done\n0000";
        let clean = fetch(req).unwrap();
        assert_eq!(clean.len(), req.len() - 13);
        assert_eq!(fetch(&clean).unwrap(), clean);
        assert!(fetch(&req[..req.len() - 1]).is_none());
        assert!(fetch(&[req.as_slice(), req].concat()).is_none());
        assert!(fetch(b"0011command=fetch00010009done\n0000").is_none());
        assert!(is_ls_refs(b"0014command=ls-refs\n0001"));
    }
}
