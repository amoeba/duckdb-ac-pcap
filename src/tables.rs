//! The columns of each table function, and how to read them from a capture.

use std::fs::File;
use std::io::{BufReader, ErrorKind};
use std::path::Path;

use duckdb_neo::{
    DuckDBType, Result,
    connection::Context,
    data_chunk::DataChunk,
    error::Error,
    table_function::BindFunctionHandle,
    types::{BlobValue, TimestampValue},
};

use crate::fragments::{Fragment, FragmentRow, read_fragments};
use crate::messages::{Assembler, MessageRow};
use crate::pcap::{Packet, PcapReader};
use crate::scan::{FileReader, write_refs, write_values};

/// The packets of a file, with its name in any errors
struct Packets {
    name: String,
    reader: PcapReader<BufReader<File>>,
}

impl Packets {
    fn open(path: &Path) -> Result<Self> {
        let name = path.to_string_lossy().into_owned();
        let reader = File::open(path)
            .and_then(|file| PcapReader::new(BufReader::new(file)))
            .map_err(|e| Error::api_error(format!("{name}: {e}")))?;
        Ok(Self { name, reader })
    }

    fn next(&mut self) -> Result<Option<Packet<'_>>> {
        self.reader
            .next()
            .map_err(|e| Error::api_error(format!("{}: {e}", self.name)))
    }
}

fn unknown_column(column: usize) -> Error {
    Error::internal(format!("Unknown column {column}"))
}

/// Gets a field of a row's fragment, which is null if it couldn't be read.
fn field<T>(row: &FragmentRow, value: impl Fn(&Fragment) -> T) -> Option<T> {
    row.fragment.as_ref().map(value)
}

/// `read_ac_fragments`: one row per fragment
pub struct Fragments(Packets);

impl FileReader for Fragments {
    type Row = FragmentRow;

    fn add_columns(context: &Context, bind: &BindFunctionHandle<'_>) -> Result<()> {
        bind.add_result_column("filename", &String::logical_type(context)?)?;
        bind.add_result_column("ts", &TimestampValue::logical_type(context)?)?;
        bind.add_result_column("src_port", &u16::logical_type(context)?)?;
        bind.add_result_column("dst_port", &u16::logical_type(context)?)?;
        bind.add_result_column("sequence", &u32::logical_type(context)?)?;
        bind.add_result_column("id", &u32::logical_type(context)?)?;
        bind.add_result_column("fragment_count", &u16::logical_type(context)?)?;
        bind.add_result_column("fragment_index", &u16::logical_type(context)?)?;
        bind.add_result_column("fragment_size", &u16::logical_type(context)?)?;
        bind.add_result_column("fragment_group", &u16::logical_type(context)?)?;
        bind.add_result_column("opcode", &u32::logical_type(context)?)?;
        bind.add_result_column("problem", &String::logical_type(context)?)
    }

    fn open(path: &Path, _columns: &[usize]) -> Result<Self> {
        Ok(Self(Packets::open(path)?))
    }

    fn read(&mut self, n: usize, rows: &mut Vec<FragmentRow>) -> Result<()> {
        while rows.len() < n
            && let Some(packet) = self.0.next()?
        {
            read_fragments(packet.ts_micros, packet.data, |row, _| rows.push(row));
        }
        Ok(())
    }

    fn write_column(
        out: &mut DataChunk,
        at: usize,
        column: usize,
        filename: &str,
        rows: &[FragmentRow],
    ) -> Result<()> {
        match column {
            0 => write_refs!(out, at, rows, String, |_| Some(filename)),
            1 => write_values!(out, at, rows, TimestampValue, |r| Some(TimestampValue(
                r.ts_micros
            ))),
            2 => write_values!(out, at, rows, u16, |r| Some(r.src_port)),
            3 => write_values!(out, at, rows, u16, |r| Some(r.dst_port)),
            4 => write_values!(out, at, rows, u32, |r| field(r, |f| f.sequence)),
            5 => write_values!(out, at, rows, u32, |r| field(r, |f| f.id)),
            6 => write_values!(out, at, rows, u16, |r| field(r, |f| f.count)),
            7 => write_values!(out, at, rows, u16, |r| field(r, |f| f.index)),
            8 => write_values!(out, at, rows, u16, |r| field(r, |f| f.size)),
            9 => write_values!(out, at, rows, u16, |r| field(r, |f| f.group)),
            10 => write_values!(out, at, rows, u32, |r| field(r, |f| f.opcode).flatten()),
            11 => write_refs!(out, at, rows, String, |r| r.problem),
            _ => return Err(unknown_column(column)),
        }
        Ok(())
    }
}

/// `read_ac_messages`: one row per message
pub struct Messages {
    packets: Packets,
    assembler: Assembler,
}

impl FileReader for Messages {
    type Row = MessageRow;

    fn add_columns(context: &Context, bind: &BindFunctionHandle<'_>) -> Result<()> {
        bind.add_result_column("filename", &String::logical_type(context)?)?;
        bind.add_result_column("ts", &TimestampValue::logical_type(context)?)?;
        bind.add_result_column("src_port", &u16::logical_type(context)?)?;
        bind.add_result_column("dst_port", &u16::logical_type(context)?)?;
        bind.add_result_column("sequence", &u32::logical_type(context)?)?;
        bind.add_result_column("id", &u32::logical_type(context)?)?;
        bind.add_result_column("fragment_count", &u16::logical_type(context)?)?;
        bind.add_result_column("fragment_group", &u16::logical_type(context)?)?;
        bind.add_result_column("opcode", &u32::logical_type(context)?)?;
        bind.add_result_column("size", &u32::logical_type(context)?)?;
        bind.add_result_column("data", &BlobValue::logical_type(context)?)?;
        bind.add_result_column("repeated", &bool::logical_type(context)?)?;
        bind.add_result_column("problem", &String::logical_type(context)?)
    }

    fn open(path: &Path, _columns: &[usize]) -> Result<Self> {
        Ok(Self {
            packets: Packets::open(path)?,
            assembler: Assembler::default(),
        })
    }

    fn read(&mut self, n: usize, rows: &mut Vec<MessageRow>) -> Result<()> {
        while rows.len() < n {
            let Some(packet) = self.packets.next()? else {
                rows.extend(self.assembler.finish());
                break;
            };
            read_fragments(packet.ts_micros, packet.data, |row, data| {
                rows.extend(self.assembler.add(row, data));
            });
        }
        Ok(())
    }

    fn write_column(
        out: &mut DataChunk,
        at: usize,
        column: usize,
        filename: &str,
        rows: &[MessageRow],
    ) -> Result<()> {
        match column {
            0 => write_refs!(out, at, rows, String, |_| Some(filename)),
            1 => write_values!(out, at, rows, TimestampValue, |r| Some(TimestampValue(
                r.fragment.ts_micros
            ))),
            2 => write_values!(out, at, rows, u16, |r| Some(r.fragment.src_port)),
            3 => write_values!(out, at, rows, u16, |r| Some(r.fragment.dst_port)),
            4 => write_values!(out, at, rows, u32, |r| field(&r.fragment, |f| f.sequence)),
            5 => write_values!(out, at, rows, u32, |r| field(&r.fragment, |f| f.id)),
            6 => write_values!(out, at, rows, u16, |r| field(&r.fragment, |f| f.count)),
            7 => write_values!(out, at, rows, u16, |r| field(&r.fragment, |f| f.group)),
            8 => write_values!(out, at, rows, u32, |r| field(&r.fragment, |f| f.opcode)
                .flatten()),
            9 => write_values!(out, at, rows, u32, |r| r
                .data
                .as_ref()
                .map(|d| d.len() as u32)),
            10 => write_refs!(out, at, rows, BlobValue, |r| r.data.as_deref()),
            11 => write_values!(out, at, rows, bool, |r| Some(r.repeated)),
            12 => write_refs!(out, at, rows, String, |r| r.fragment.problem),
            _ => return Err(unknown_column(column)),
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct PcapRow {
    size: u64,
    /// Null if the packets couldn't be read
    contents: Option<Contents>,
    problem: Option<&'static str>,
}

#[derive(Default)]
struct Contents {
    first_ts: Option<i64>,
    last_ts: Option<i64>,
    packets: u64,
    fragments: u64,
    messages: u64,
}

/// `read_ac_pcaps`: one row per file
pub struct Pcaps(Option<PcapRow>);

impl FileReader for Pcaps {
    type Row = PcapRow;

    fn add_columns(context: &Context, bind: &BindFunctionHandle<'_>) -> Result<()> {
        bind.add_result_column("filename", &String::logical_type(context)?)?;
        bind.add_result_column("size", &u64::logical_type(context)?)?;
        bind.add_result_column("first_ts", &TimestampValue::logical_type(context)?)?;
        bind.add_result_column("last_ts", &TimestampValue::logical_type(context)?)?;
        bind.add_result_column("packet_count", &u64::logical_type(context)?)?;
        bind.add_result_column("fragment_count", &u64::logical_type(context)?)?;
        bind.add_result_column("message_count", &u64::logical_type(context)?)?;
        bind.add_result_column("problem", &String::logical_type(context)?)
    }

    fn open(path: &Path, columns: &[usize]) -> Result<Self> {
        let error = |e: std::io::Error| Error::api_error(format!("{}: {e}", path.display()));
        let mut row = PcapRow {
            size: std::fs::metadata(path).map_err(error)?.len(),
            ..Default::default()
        };
        // The name and size don't need the file to be read
        if columns.iter().all(|&column| column < 2) {
            return Ok(Self(Some(row)));
        }
        let mut reader = match File::open(path).and_then(|f| PcapReader::new(BufReader::new(f))) {
            Ok(reader) => reader,
            Err(e) if matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof) => {
                row.problem = Some("not a pcap file");
                return Ok(Self(Some(row)));
            }
            Err(e) => return Err(error(e)),
        };

        let mut assembler = Assembler::default();
        let mut contents = Contents::default();
        while let Some(packet) = reader.next().map_err(error)? {
            let ts = packet.ts_micros;
            contents.first_ts = Some(contents.first_ts.map_or(ts, |first| first.min(ts)));
            contents.last_ts = contents.last_ts.max(Some(ts));
            contents.packets += 1;
            read_fragments(packet.ts_micros, packet.data, |row, data| {
                contents.fragments += row.problem.is_none() as u64;
                let message = assembler.add(row, data);
                contents.messages += message.is_some_and(|m| m.data.is_some()) as u64;
            });
        }
        row.contents = Some(contents);
        row.problem = reader.truncated.then_some("last packet is cut off");
        Ok(Self(Some(row)))
    }

    fn read(&mut self, _n: usize, rows: &mut Vec<PcapRow>) -> Result<()> {
        rows.extend(self.0.take());
        Ok(())
    }

    fn write_column(
        out: &mut DataChunk,
        at: usize,
        column: usize,
        filename: &str,
        rows: &[PcapRow],
    ) -> Result<()> {
        fn get<T>(row: &PcapRow, value: impl Fn(&Contents) -> T) -> Option<T> {
            row.contents.as_ref().map(value)
        }
        match column {
            0 => write_refs!(out, at, rows, String, |_| Some(filename)),
            1 => write_values!(out, at, rows, u64, |r| Some(r.size)),
            2 => write_values!(out, at, rows, TimestampValue, |r| get(r, |c| c.first_ts)
                .flatten()
                .map(TimestampValue)),
            3 => write_values!(out, at, rows, TimestampValue, |r| get(r, |c| c.last_ts)
                .flatten()
                .map(TimestampValue)),
            4 => write_values!(out, at, rows, u64, |r| get(r, |c| c.packets)),
            5 => write_values!(out, at, rows, u64, |r| get(r, |c| c.fragments)),
            6 => write_values!(out, at, rows, u64, |r| get(r, |c| c.messages)),
            7 => write_refs!(out, at, rows, String, |r| r.problem),
            _ => return Err(unknown_column(column)),
        }
        Ok(())
    }
}
