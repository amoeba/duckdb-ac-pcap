//! Reads packets from a pcap file.
//!
//! Unlike `asheron_rs::network::pcap`, this reports files that end partway through a
//! packet header. Both handle a second file header partway through, as in some
//! captures that look like two files joined together.

use std::io::{self, ErrorKind, Read};

const MAGIC: u32 = 0xa1b2c3d4;

pub struct Packet<'a> {
    pub ts_micros: i64,
    pub data: &'a [u8],
}

pub struct PcapReader<R> {
    reader: R,
    big_endian: bool,
    data: Vec<u8>,
    /// Whether the file ended partway through a packet
    pub truncated: bool,
}

impl<R: Read> PcapReader<R> {
    /// Fails with `InvalidData` or `UnexpectedEof` if this isn't a pcap file.
    pub fn new(mut reader: R) -> io::Result<Self> {
        let mut header = [0; 24];
        reader.read_exact(&mut header)?;
        let big_endian = match u32_at(&header, 0, false) {
            MAGIC => false,
            magic if magic.swap_bytes() == MAGIC => true,
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "Invalid pcap magic number",
                ));
            }
        };
        Ok(Self {
            reader,
            big_endian,
            data: Vec::new(),
            truncated: false,
        })
    }

    pub fn next(&mut self) -> io::Result<Option<Packet<'_>>> {
        let header = loop {
            let mut header = [0; 16];
            match self.fill(&mut header)? {
                0 => return Ok(None),
                16 => {}
                _ => {
                    self.truncated = true;
                    return Ok(None);
                }
            }
            if u32_at(&header, 0, self.big_endian) != MAGIC {
                break header;
            }
            // Another file header, which is 8 bytes longer than a packet header
            if self.fill(&mut [0; 8])? < 8 {
                self.truncated = true;
                return Ok(None);
            }
        };
        let field = |at| u32_at(&header, at, self.big_endian);
        let len = field(8) as u64;
        self.data.clear();
        let read = match (&mut self.reader).take(len).read_to_end(&mut self.data) {
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => 0,
            read => read? as u64,
        };
        if read < len {
            self.truncated = true;
            return Ok(None);
        }
        Ok(Some(Packet {
            ts_micros: field(0) as i64 * 1_000_000 + field(4) as i64,
            data: &self.data,
        }))
    }

    /// Reads until `buf` is full or the file ends, returning the number of bytes read.
    ///
    /// Decompressing a file that was cut off fails with `UnexpectedEof`, even if that's
    /// between packets, so it sets `truncated` here.
    fn fill(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            match self.reader.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(read) => n += read,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    self.truncated = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }
}

fn u32_at(bytes: &[u8], at: usize, big_endian: bool) -> u32 {
    let bytes = bytes[at..at + 4].try_into().unwrap();
    if big_endian {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(packets: &[(u32, &[u8])]) -> Vec<u8> {
        let mut file = Vec::new();
        for field in [MAGIC, 0x0004_0002, 0, 0, 8234, 1] {
            file.extend(field.to_le_bytes());
        }
        for (ts, data) in packets {
            for field in [*ts, 5, data.len() as u32, data.len() as u32] {
                file.extend(field.to_le_bytes());
            }
            file.extend(*data);
        }
        file
    }

    /// Returns the packets, and whether the file was cut off.
    fn read(file: &[u8]) -> (Vec<(i64, Vec<u8>)>, bool) {
        let mut reader = PcapReader::new(file).unwrap();
        let mut packets = Vec::new();
        while let Some(packet) = reader.next().unwrap() {
            packets.push((packet.ts_micros, packet.data.to_vec()));
        }
        (packets, reader.truncated)
    }

    #[test]
    fn reads_joined_files() {
        let joined = [file(&[(1, b"a")]), file(&[]), file(&[(2, b"bc")])].concat();
        let packets = vec![(1_000_005, b"a".to_vec()), (2_000_005, b"bc".to_vec())];
        assert_eq!(read(&joined), (packets, false));
    }

    #[test]
    fn reports_cut_off_files() {
        let mut cut = file(&[(1, b"a"), (2, b"bc")]);
        cut.pop();
        assert_eq!(read(&cut), (vec![(1_000_005, b"a".to_vec())], true));
        cut.truncate(24 + 17 + 3); // partway through the packet header
        assert_eq!(read(&cut), (vec![(1_000_005, b"a".to_vec())], true));
    }

    #[test]
    fn rejects_other_files() {
        assert!(PcapReader::new(&[0; 24][..]).is_err());
        assert!(PcapReader::new(&[][..]).is_err());
    }
}
