//! Opens captures that may be compressed.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use flate2::bufread::MultiGzDecoder;

const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b];
const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];

pub type Input = BufReader<Box<dyn Read + Send>>;

/// Opens a file, decompressing it if it starts like gzip or zstd, whatever its name is.
pub fn open(path: &Path) -> io::Result<Input> {
    decompress(BufReader::new(File::open(path)?))
}

fn decompress(mut file: impl BufRead + Send + 'static) -> io::Result<Input> {
    let start = file.fill_buf()?;
    let reader: Box<dyn Read + Send> = if start.starts_with(GZIP_MAGIC) {
        Box::new(MultiGzDecoder::new(file))
    } else if start.starts_with(ZSTD_MAGIC) {
        Box::new(zstd::Decoder::with_buffer(file)?)
    } else {
        Box::new(file)
    };
    Ok(BufReader::with_capacity(64 * 1024, reader))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::PcapReader;
    use std::io::{Cursor, Write};

    const PCAP: &[u8] = include_bytes!("../test/data/example.pcap");

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        zstd::encode_all(data, 3).unwrap()
    }

    fn read(data: Vec<u8>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut input = decompress(Cursor::new(data)).unwrap();
        input.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn reads_compressed_and_uncompressed_files() {
        assert!(read(PCAP.to_vec()) == PCAP);
        let (a, b) = PCAP.split_at(PCAP.len() / 2);
        for compress in [gzip, zstd] {
            assert!(read(compress(PCAP)) == PCAP);
            // Files can be made of several compressed parts
            assert!(read([compress(a), compress(b)].concat()) == PCAP);
        }
    }

    #[test]
    fn reports_cut_off_files() {
        for compress in [gzip, zstd] {
            let mut data = compress(PCAP);
            data.truncate(data.len() - 10);
            let mut reader = PcapReader::new(decompress(Cursor::new(data)).unwrap()).unwrap();
            while reader.next().unwrap().is_some() {}
            assert!(reader.truncated);
        }
    }
}
