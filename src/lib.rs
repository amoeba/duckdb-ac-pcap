//! DuckDB extension for querying Asheron's Call packet captures.
//!
//! `read_ac_fragments(glob)` returns one row per network fragment.

mod fragments;

use std::fs::File;
use std::io::{BufReader, ErrorKind};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use asheron_rs::network::pcap::{self, PcapIterator};
use duckdb_neo::{
    DuckDBType, Result,
    bind_arguments::BindArguments,
    connection::Context,
    data_chunk::DataChunk,
    duckdb_entrypoint_c_api_v2,
    error::Error,
    extension::Extension,
    signature::{FunctionDocumentationBuilder, FunctionParameter, SignatureBuilder},
    table_function::{
        BindFunctionHandle, ExecColumnInfo, InitColumnData, TableFunctionBuilder,
        TableFunctionCallbacks,
    },
    types::TimestampValue,
};

use fragments::{Fragment, FragmentRow, read_fragments};

struct OpenFile {
    name: String,
    packets: PcapIterator<BufReader<File>>,
    /// Rows read from the file but not yet returned to DuckDB
    rows: Vec<FragmentRow>,
}

impl OpenFile {
    fn open(path: &Path) -> Result<Self> {
        let name = path.to_string_lossy().into_owned();
        let packets = pcap::open(path).map_err(|e| Error::api_error(format!("{name}: {e}")))?;
        Ok(Self {
            name,
            packets,
            rows: Vec::new(),
        })
    }

    /// Reads packets until there are `n` rows or the file ends.
    fn fill(&mut self, n: usize) -> Result<()> {
        while self.rows.len() < n {
            match self.packets.next() {
                Some(Ok(packet)) => {
                    let ts = packet.ts_sec as i64 * 1_000_000 + packet.ts_usec as i64;
                    read_fragments(ts, &packet.data, &mut self.rows);
                }
                // The capture was cut off partway through its last packet
                Some(Err(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                Some(Err(e)) => return Err(Error::api_error(format!("{}: {e}", self.name))),
                None => break,
            }
        }
        Ok(())
    }
}

fn find_files(pattern: &str) -> Result<Vec<PathBuf>> {
    let mut pattern = pattern.to_owned();
    if let Some(rest) = pattern.strip_prefix("~/")
        && let Some(home) = std::env::home_dir()
    {
        pattern = format!("{}/{rest}", home.display());
    }
    let paths = glob::glob(&pattern)
        .map_err(|e| Error::invalid_input(format!("Invalid pattern \"{pattern}\": {e}")))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::api_error(e.to_string()))?;
    if paths.is_empty() {
        return Err(Error::invalid_input(format!(
            "No files found that match the pattern \"{pattern}\""
        )));
    }
    Ok(paths)
}

struct ReadAcFragments;

impl TableFunctionCallbacks for ReadAcFragments {
    type BindData = Vec<PathBuf>;
    /// Index of the next file to read
    type GlobalState = AtomicUsize;
    /// The file this worker is reading
    type LocalState = Option<OpenFile>;

    fn bind(
        &self,
        context: &Context,
        arguments: BindArguments,
        bind: BindFunctionHandle<'_>,
    ) -> Result<Self::BindData> {
        // Same order as in write_column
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
        bind.add_result_column("problem", &String::logical_type(context)?)?;

        let pattern = arguments
            .arg(0)?
            .resolved_value::<String>()?
            .flatten()
            .ok_or_else(|| Error::invalid_input("read_ac_fragments: the path must not be NULL"))?;
        find_files(&pattern)
    }

    fn init_global_state(
        &self,
        _context: &Context,
        _paths: &Self::BindData,
        _columns: InitColumnData<'_>,
    ) -> Result<Option<Self::GlobalState>> {
        Ok(Some(AtomicUsize::new(0)))
    }

    fn max_threads(
        &self,
        _context: &Context,
        paths: &Self::BindData,
        _next_path: Option<&Self::GlobalState>,
        _columns: InitColumnData<'_>,
    ) -> Result<Option<NonZeroUsize>> {
        // Each file is read by one worker. DuckDB caps this at its own thread count.
        Ok(NonZeroUsize::new(paths.len()))
    }

    fn init_local_state(
        &self,
        _context: &Context,
        _paths: &Self::BindData,
        _next_path: Option<&Self::GlobalState>,
        _columns: InitColumnData<'_>,
    ) -> Result<Option<Self::LocalState>> {
        Ok(Some(None))
    }

    fn exec(
        &self,
        _context: &Context,
        paths: &Self::BindData,
        current: Option<&mut Self::LocalState>,
        next_path: Option<&Self::GlobalState>,
        output: &mut DataChunk,
        columns: ExecColumnInfo<'_>,
    ) -> Result<()> {
        let (Some(current), Some(next_path)) = (current, next_path) else {
            return Err(Error::internal("read_ac_fragments: missing state"));
        };
        let capacity = output.capacity()?;

        // Returning no rows ends this worker's scan, so skip files without any.
        let file = loop {
            let file = match current {
                Some(file) => file,
                None => match paths.get(next_path.fetch_add(1, Ordering::Relaxed)) {
                    Some(path) => current.insert(OpenFile::open(path)?),
                    None => return Ok(()),
                },
            };
            file.fill(capacity)?;
            if !file.rows.is_empty() {
                break current.as_mut().unwrap();
            }
            *current = None;
        };

        let n = file.rows.len().min(capacity);
        let rows: Vec<_> = file.rows.drain(..n).collect();
        for position in 0..columns.count()? {
            let column = columns.get_column_index(position)?;
            write_column(output, position, column, &file.name, &rows)?;
        }
        Ok(())
    }
}

/// Fills the output vector at `position` with the column declared as number `column`.
fn write_column(
    output: &mut DataChunk,
    position: usize,
    column: usize,
    filename: &str,
    rows: &[FragmentRow],
) -> Result<()> {
    macro_rules! write {
        ($ty:ty, $value:expr) => {{
            let value: fn(&FragmentRow) -> Option<$ty> = $value;
            let mut vector = output.get_vector_at_mut::<$ty>(position)?;
            vector.set_size(rows.len())?;
            let mut writer = vector.writer()?;
            for (i, row) in rows.iter().enumerate() {
                writer.set_option(i, value(row).as_ref())?;
            }
        }};
    }
    // Null when the fragment couldn't be read
    macro_rules! write_fragment {
        ($ty:ty, $value:expr) => {
            write!($ty, |r| {
                let value: fn(&Fragment) -> Option<$ty> = $value;
                r.fragment.as_ref().and_then(value)
            })
        };
    }
    match column {
        0 | 11 => {
            let mut vector = output.get_vector_at_mut::<String>(position)?;
            vector.set_size(rows.len())?;
            let mut writer = vector.writer()?;
            for (i, row) in rows.iter().enumerate() {
                let value = if column == 0 {
                    Some(filename)
                } else {
                    row.problem
                };
                writer.set_option(i, value)?;
            }
        }
        1 => write!(TimestampValue, |r| Some(TimestampValue(r.ts_micros))),
        2 => write!(u16, |r| Some(r.src_port)),
        3 => write!(u16, |r| Some(r.dst_port)),
        4 => write_fragment!(u32, |f| Some(f.sequence)),
        5 => write_fragment!(u32, |f| Some(f.id)),
        6 => write_fragment!(u16, |f| Some(f.count)),
        7 => write_fragment!(u16, |f| Some(f.index)),
        8 => write_fragment!(u16, |f| Some(f.size)),
        9 => write_fragment!(u16, |f| Some(f.group)),
        10 => write_fragment!(u32, |f| f.opcode),
        _ => {
            return Err(Error::internal(format!(
                "read_ac_fragments: unknown column {column}"
            )));
        }
    }
    Ok(())
}

#[duckdb_entrypoint_c_api_v2(extension_name = "ac_pcap", api_version = "2.0.1")]
pub fn entrypoint(extension: &Extension) -> Result<()> {
    TableFunctionBuilder::new(
        "read_ac_fragments",
        SignatureBuilder::new()
            .param(FunctionParameter::new::<String>("path"))
            .documentation(
                FunctionDocumentationBuilder::new()
                    .description("One row per network fragment in the Asheron's Call .pcap files matching a path or glob.")
                    .add_example(
                        "Fragment groups in use",
                        "SELECT DISTINCT fragment_group FROM read_ac_fragments('*.pcap') WHERE problem IS NULL",
                    )
                    .add_category("ac_pcap"),
            ),
        ReadAcFragments,
    )
    .with_projection_pushdown(true)
    .register(extension)
}
