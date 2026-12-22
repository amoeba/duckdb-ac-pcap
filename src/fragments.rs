//! Walks the fragments in a captured packet. See `messages` for reassembly.
//!
//! `asheron_rs::network::FragmentAssembler` isn't used here because it drops the
//! fragment group and keeps state in a process-wide map keyed by sequence, which
//! would mix up files being read in parallel, and messages from different servers.

use std::io::Cursor;

use asheron_rs::enums::PacketHeaderFlags as Flags;
use asheron_rs::network::packet::PacketHeader;
use asheron_rs::readers::ACDataType;

const FRAGMENT_HEADER_SIZE: usize = 16;

/// A fragment, or the part of a packet where one was expected but couldn't be read.
///
/// Nothing is dropped for having unexpected values. `problem` says what's odd.
#[derive(Debug, Clone, PartialEq)]
pub struct FragmentRow {
    pub ts_micros: i64,
    pub src_port: u16,
    pub dst_port: u16,
    pub fragment: Option<Fragment>,
    pub problem: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Fragment {
    pub sequence: u32,
    pub id: u32,
    pub count: u16,
    pub size: u16,
    pub index: u16,
    /// Raw value, since captures contain groups missing from `FragmentGroup`.
    pub group: u16,
    /// First four bytes of the message; only present in its first fragment.
    pub opcode: Option<u32>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Returns (source port, destination port, payload) for an IPv4 UDP frame.
fn udp_payload(frame: &[u8]) -> Option<(u16, u16, &[u8])> {
    let is_ipv4 = |at: usize| frame.get(at).is_some_and(|b| b >> 4 == 4);
    let ip = if frame.get(12..14) == Some(&[0x08, 0x00]) && is_ipv4(14) {
        14 // Ethernet
    } else if is_ipv4(4) {
        4 // Loopback, or a 4-byte prefix
    } else {
        return None;
    };
    if *frame.get(ip + 9)? != 17 {
        return None;
    }
    let udp = ip + (frame[ip] & 0x0f) as usize * 4;
    let src = u16_at(frame, udp)?.swap_bytes();
    let dst = u16_at(frame, udp + 2)?.swap_bytes();
    Some((src, dst, frame.get(udp + 8..)?))
}

/// Size of the optional headers between the packet header and its fragments.
fn optional_headers_size(flags: Flags, body: &[u8]) -> Option<usize> {
    let mut at = 0;
    for (flag, size) in [
        (Flags::SERVER_SWITCH, 8),
        (Flags::LOGON_SERVER_ADDR, 16),
        (Flags::REFERRAL, 32),
    ] {
        if flags.contains(flag) {
            at += size;
        }
    }
    // Lists of sequence numbers, prefixed by their length
    for flag in [Flags::REQUEST_RETRANSMIT, Flags::REJECT_RETRANSMIT] {
        if flags.contains(flag) {
            at += 4 + u32_at(body, at)? as usize * 4;
        }
    }
    for (flag, size) in [
        (Flags::ACK_SEQUENCE, 4),
        (Flags::WORLD_LOGIN_REQUEST, 8),
        (Flags::CONNECT_REQUEST, 32),
        (Flags::CONNECT_RESPONSE, 8),
        (Flags::NET_ERROR, 8),
        (Flags::NET_ERROR_DISCONNECT, 8),
        (Flags::CICMDCOMMAND, 8),
        (Flags::TIME_SYNC, 8),
        (Flags::ECHO_REQUEST, 4),
        (Flags::ECHO_RESPONSE, 8),
        (Flags::FLOW, 6),
    ] {
        if flags.contains(flag) {
            at += size;
        }
    }
    Some(at)
}

/// Calls `out` with each fragment in `frame` and its data, plus once for any part of
/// the packet that should have held fragments but couldn't be read.
pub fn read_fragments(ts_micros: i64, frame: &[u8], mut out: impl FnMut(FragmentRow, &[u8])) {
    let Some((src_port, dst_port, payload)) = udp_payload(frame) else {
        return;
    };
    let Ok(header) = PacketHeader::read(&mut Cursor::new(payload)) else {
        return;
    };
    if !header.flags.contains(Flags::BLOB_FRAGMENTS) {
        return;
    }
    let mut push = |fragment, problem, data: &[u8]| {
        let row = FragmentRow {
            ts_micros,
            src_port,
            dst_port,
            fragment,
            problem,
        };
        out(row, data)
    };

    if header.flags.contains(Flags::LOGIN_REQUEST) {
        // Has variable-length strings, so the start of the fragments is unknown
        return push(None, Some("login request with fragments"), &[]);
    }
    let start = PacketHeader::BASE_SIZE;
    let Some(body) = payload.get(start..start + header.size as usize) else {
        return push(None, Some("packet size exceeds captured data"), &[]);
    };
    let Some(mut rest) =
        optional_headers_size(header.flags, body).and_then(|size| body.get(size..))
    else {
        return push(None, Some("optional headers exceed packet"), &[]);
    };

    while !rest.is_empty() {
        if rest.len() < FRAGMENT_HEADER_SIZE {
            return push(None, Some("fragment header exceeds packet"), &[]);
        }
        let field16 = |at| u16_at(rest, at).unwrap();
        let field32 = |at| u32_at(rest, at).unwrap();
        let (count, size, index) = (field16(8), field16(10), field16(12));
        let end = size as usize;
        let problem = if end < FRAGMENT_HEADER_SIZE {
            Some("fragment size smaller than its header")
        } else if end > rest.len() {
            Some("fragment size exceeds packet")
        } else if index >= count {
            Some("fragment index not below count")
        } else {
            None
        };
        // Empty if the size is wrong
        let data = rest.get(FRAGMENT_HEADER_SIZE..end).unwrap_or_default();
        push(
            Some(Fragment {
                sequence: field32(0),
                id: field32(4),
                count,
                size,
                index,
                group: field16(14),
                opcode: (index == 0).then(|| u32_at(data, 0)).flatten(),
            }),
            problem,
            data,
        );
        if end < FRAGMENT_HEADER_SIZE || end > rest.len() {
            return; // The next fragment can't be located
        }
        rest = &rest[end..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ethernet/IP/UDP frame, 12345 -> 9000, around an AC packet.
    fn frame(flags: Flags, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0; 12];
        f.extend([0x08, 0x00, 0x45]);
        f.extend([0; 8]);
        f.push(17);
        f.extend([0; 10]);
        f.extend(12345u16.to_be_bytes());
        f.extend(9000u16.to_be_bytes());
        f.extend([0; 4]);
        f.extend([0; 4]); // sequence
        f.extend(flags.bits().to_le_bytes());
        f.extend([0; 8]); // checksum, id, time
        f.extend((body.len() as u16).to_le_bytes());
        f.extend([0; 2]); // iteration
        f.extend(body);
        f
    }

    fn fragment(index: u16, group: u16, data: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend(7u32.to_le_bytes());
        f.extend(0x8000_0000u32.to_le_bytes());
        f.extend(2u16.to_le_bytes());
        f.extend((16 + data.len() as u16).to_le_bytes());
        f.extend(index.to_le_bytes());
        f.extend(group.to_le_bytes());
        f.extend(data);
        f
    }

    #[test]
    fn reads_fragments_after_optional_headers() {
        let mut body = Vec::new();
        body.extend(1u32.to_le_bytes()); // one rejected sequence
        body.extend([0; 4]);
        body.extend([0; 4]); // ack
        body.extend(fragment(0, 3, &0xF7B1u32.to_le_bytes()));
        body.extend(fragment(1, 9, &[1, 2, 3, 4]));
        let flags = Flags::BLOB_FRAGMENTS | Flags::REJECT_RETRANSMIT | Flags::ACK_SEQUENCE;

        let mut rows = Vec::new();
        read_fragments(0, &frame(flags, &body), |row, _| rows.push(row));
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.problem.is_none()));
        assert_eq!((rows[0].src_port, rows[0].dst_port), (12345, 9000));
        let fragments: Vec<_> = rows.iter().flat_map(|r| &r.fragment).collect();
        assert_eq!((fragments[0].group, fragments[0].opcode), (3, Some(0xF7B1)));
        assert_eq!((fragments[1].group, fragments[1].opcode), (9, None));
    }

    fn only_row(body: &[u8]) -> FragmentRow {
        let mut rows = Vec::new();
        read_fragments(0, &frame(Flags::BLOB_FRAGMENTS, body), |row, _| {
            rows.push(row)
        });
        assert_eq!(rows.len(), 1);
        rows.remove(0)
    }

    #[test]
    fn keeps_unknown_groups() {
        let row = only_row(&fragment(0, 0xBEEF, &[0; 8]));
        assert_eq!(row.problem, None);
        assert_eq!(row.fragment.unwrap().group, 0xBEEF);
    }

    #[test]
    fn keeps_odd_fragments_with_their_problem() {
        let row = only_row(&fragment(2, 0xBEEF, &[0; 8])); // count is 2
        assert_eq!(row.problem, Some("fragment index not below count"));
        assert_eq!(row.fragment.unwrap().group, 0xBEEF);

        let mut truncated = fragment(0, 0xBEEF, &[0; 8]);
        truncated.pop();
        let row = only_row(&truncated);
        assert_eq!(row.problem, Some("fragment size exceeds packet"));
        assert_eq!(row.fragment.unwrap().group, 0xBEEF);
    }

    #[test]
    fn reports_unreadable_packets() {
        let row = only_row(&[0; 10]);
        assert_eq!(row.problem, Some("fragment header exceeds packet"));
        assert_eq!(row.fragment, None);
    }
}
