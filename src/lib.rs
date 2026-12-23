//! DuckDB extension for querying Asheron's Call packet captures.

mod compression;
mod fragments;
mod messages;
mod pcap;
mod scan;
mod tables;

use duckdb_neo::{
    Result, duckdb_entrypoint_c_api_v2,
    extension::Extension,
    signature::{FunctionDocumentationBuilder, FunctionParameter, SignatureBuilder},
    table_function::TableFunctionBuilder,
};

use scan::{FileReader, Scan};
use tables::{Fragments, Messages, Pcaps};

fn register<R: FileReader>(
    extension: &Extension,
    name: &str,
    description: &str,
    example: &str,
) -> Result<()> {
    TableFunctionBuilder::new(
        name,
        SignatureBuilder::new()
            .param(FunctionParameter::new::<String>("path"))
            .documentation(
                FunctionDocumentationBuilder::new()
                    .description(description)
                    .add_example("Example", example)
                    .add_category("ac_pcap"),
            ),
        Scan::<R>::new(),
    )
    .with_projection_pushdown(true)
    .register(extension)
}

#[duckdb_entrypoint_c_api_v2(extension_name = "ac_pcap", api_version = "2.0.1")]
pub fn entrypoint(extension: &Extension) -> Result<()> {
    register::<Pcaps>(
        extension,
        "read_ac_pcaps",
        "One row per Asheron's Call .pcap file matching a path or glob.",
        "SELECT filename, last_ts - first_ts AS duration FROM read_ac_pcaps('*.pcap')",
    )?;
    register::<Messages>(
        extension,
        "read_ac_messages",
        "One row per message, reassembled from its fragments, in the Asheron's Call .pcap files matching a path or glob.",
        "SELECT opcode, count(*) FROM read_ac_messages('*.pcap') WHERE problem IS NULL GROUP BY opcode",
    )?;
    register::<Fragments>(
        extension,
        "read_ac_fragments",
        "One row per network fragment in the Asheron's Call .pcap files matching a path or glob.",
        "SELECT DISTINCT fragment_group FROM read_ac_fragments('*.pcap') WHERE problem IS NULL",
    )
}
