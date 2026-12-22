# duckdb-ac-pcap

A [DuckDB](https://duckdb.org) extension for querying Asheron's Call packet captures with SQL.

```sql
SELECT DISTINCT fragment_group
FROM read_ac_fragments('~/Downloads/AC1 Pcaps/**/*.pcap')
WHERE problem IS NULL;
```

## Install

The extension needs **DuckDB 2.0.1** exactly. It isn't signed, so start DuckDB with `-unsigned`:

```sh
duckdb -unsigned
```

Then install the build for your platform, once:

```sql
INSTALL 'https://github.com/amoeba/duckdb-ac-pcap/releases/latest/download/ac_pcap.v2.0.1.osx_arm64.duckdb_extension';
```

Replace `osx_arm64` with `linux_amd64`, `linux_arm64` or `windows_amd64` as needed (`PRAGMA platform` shows yours). To upgrade later, use `FORCE INSTALL`.

Load it in each session:

```sql
LOAD ac_pcap;
```

## `read_ac_fragments(path)`

Returns one row per network fragment in the `.pcap` files matching a path or glob. Messages split across fragments aren't reassembled, and `.pcapng` files aren't supported.

| Column | Type | |
|---|---|---|
| `filename` | `VARCHAR` | |
| `ts` | `TIMESTAMP` | When the packet was captured, in UTC |
| `src_port`, `dst_port` | `USMALLINT` | |
| `sequence`, `id` | `UINTEGER` | |
| `fragment_count` | `USMALLINT` | Number of fragments in the message |
| `fragment_index` | `USMALLINT` | This fragment's position in the message, from 0 |
| `fragment_size` | `USMALLINT` | In bytes, including the 16-byte fragment header |
| `fragment_group` | `USMALLINT` | |
| `opcode` | `UINTEGER` | First four bytes of the message. Null except in its first fragment |
| `problem` | `VARCHAR` | What's wrong with the fragment, or null if it's well-formed |

Values are reported as they appear in the packet and are never filtered out for being unknown. If a packet should contain fragments but they can't be read, there's a row with its `problem` and null fragment columns. Captures can include other programs' traffic, which usually shows up this way.

For example, to see which messages each group is used for:

```sql
SELECT fragment_group, printf('0x%04X', opcode) AS opcode, count(*) AS n
FROM read_ac_fragments('*.pcap')
WHERE problem IS NULL AND opcode IS NOT NULL
GROUP BY ALL
ORDER BY fragment_group, n DESC;
```

## Development

Needs Rust, Python 3 and Make.

```sh
git clone --recurse-submodules https://github.com/amoeba/duckdb-ac-pcap
cd duckdb-ac-pcap
make configure
make release
make test_release
duckdb -unsigned -cmd "LOAD '$PWD/build/release/ac_pcap.duckdb_extension'"
```

To publish a release, set the version in `Cargo.toml`, then push a matching tag such as `v0.1.0`.

To support a new DuckDB version, update it in `Makefile`, `Cargo.toml` (`duckdb-neo`), `src/lib.rs` (`api_version`) and `.github/workflows/build.yml`, along with the `extension-ci-tools` submodule.

Packet parsing uses [asheron-rs](https://github.com/amoeba/asheron-rs). The build setup comes from DuckDB's [Rust extension template](https://github.com/duckdb/extension-template-rs).
