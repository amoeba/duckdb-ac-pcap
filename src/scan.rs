//! Table function that reads rows from the files matching a glob, in parallel.

use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use duckdb_neo::{
    Result,
    bind_arguments::BindArguments,
    connection::Context,
    data_chunk::DataChunk,
    error::Error,
    table_function::{BindFunctionHandle, ExecColumnInfo, InitColumnData, TableFunctionCallbacks},
};

/// Produces the rows for one file. Columns are numbered in the order they're added.
pub trait FileReader: Sized + Send + 'static {
    type Row: Send;

    fn add_columns(context: &Context, bind: &BindFunctionHandle<'_>) -> Result<()>;

    /// Opens a file for a query that uses the given columns.
    fn open(path: &Path, columns: &[usize]) -> Result<Self>;

    /// Adds rows until there are at least `n`. Leaves fewer only at the end of the file.
    fn read(&mut self, n: usize, rows: &mut Vec<Self::Row>) -> Result<()>;

    /// Fills the output vector at `position` with the given column.
    fn write_column(
        output: &mut DataChunk,
        position: usize,
        column: usize,
        filename: &str,
        rows: &[Self::Row],
    ) -> Result<()>;
}

/// Writes a column from an expression that gives an `Option` of a reference for each row.
macro_rules! write_refs {
    ($output:expr, $position:expr, $rows:expr, $ty:ty, |$row:pat_param| $value:expr) => {{
        let mut vector = $output.get_vector_at_mut::<$ty>($position)?;
        vector.set_size($rows.len())?;
        let mut writer = vector.writer()?;
        for (i, $row) in $rows.iter().enumerate() {
            writer.set_option(i, $value)?;
        }
    }};
}

/// Writes a column from an expression that gives an `Option` of a value for each row.
macro_rules! write_values {
    ($output:expr, $position:expr, $rows:expr, $ty:ty, |$row:pat_param| $value:expr) => {
        write_refs!($output, $position, $rows, $ty, |$row| $value.as_ref())
    };
}

pub(crate) use {write_refs, write_values};

pub struct Scan<R>(PhantomData<fn() -> R>);

impl<R> Scan<R> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

pub struct OpenFile<R: FileReader> {
    name: String,
    reader: R,
    /// Rows read from the file but not yet returned to DuckDB
    rows: Vec<R::Row>,
}

impl<R: FileReader> TableFunctionCallbacks for Scan<R> {
    type BindData = Vec<PathBuf>;
    /// Index of the next file to read
    type GlobalState = AtomicUsize;
    /// The file this worker is reading
    type LocalState = Option<OpenFile<R>>;

    fn bind(
        &self,
        context: &Context,
        arguments: BindArguments,
        bind: BindFunctionHandle<'_>,
    ) -> Result<Self::BindData> {
        R::add_columns(context, &bind)?;
        let pattern = arguments
            .arg(0)?
            .resolved_value::<String>()?
            .flatten()
            .ok_or_else(|| Error::invalid_input("The path must not be NULL"))?;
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
        column_info: ExecColumnInfo<'_>,
    ) -> Result<()> {
        let (Some(current), Some(next_path)) = (current, next_path) else {
            return Err(Error::internal("Missing scan state"));
        };
        let capacity = output.capacity()?;
        let columns = (0..column_info.count()?)
            .map(|position| column_info.get_column_index(position))
            .collect::<Result<Vec<_>>>()?;

        // Returning no rows ends this worker's scan, so skip files without any.
        let file = loop {
            let file = match current {
                Some(file) => file,
                None => match paths.get(next_path.fetch_add(1, Ordering::Relaxed)) {
                    Some(path) => current.insert(OpenFile {
                        name: path.to_string_lossy().into_owned(),
                        reader: R::open(path, &columns)?,
                        rows: Vec::new(),
                    }),
                    None => return Ok(()),
                },
            };
            if file.rows.len() < capacity {
                file.reader.read(capacity, &mut file.rows)?;
            }
            if !file.rows.is_empty() {
                break current.as_mut().unwrap();
            }
            *current = None;
        };

        let n = file.rows.len().min(capacity);
        let rows: Vec<_> = file.rows.drain(..n).collect();
        for (position, &column) in columns.iter().enumerate() {
            R::write_column(output, position, column, &file.name, &rows)?;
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
