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

## Functions

| Function | One row per |
|---|---|
| [`read_ac_pcaps(path)`](#read_ac_pcaps) | Capture file |
| [`read_ac_messages(path)`](#read_ac_messages) | Message, reassembled from its fragments |
| [`read_ac_fragments(path)`](#read_ac_fragments) | Network fragment |

`path` is a file or a glob, such as `'~/pcaps/**/*.pcap'`. Files can be compressed with gzip or zstd, as in `'~/pcaps/**/*.pcap.zst'`. `.pcapng` files aren't supported.

Nothing is filtered out for being unknown or malformed. Instead, `problem` says what's wrong with a row, or is null if it's well-formed. Captures can include other programs' traffic, which usually shows up this way, so most queries should have `WHERE problem IS NULL`.

### `read_ac_pcaps`

| Column | Type | |
|---|---|---|
| `filename` | `VARCHAR` | |
| `size` | `UBIGINT` | On disk, in bytes. For a compressed file, this is its compressed size |
| `first_ts`, `last_ts` | `TIMESTAMP` | Earliest and latest packet times, in UTC |
| `packet_count` | `UBIGINT` | Including packets that aren't from Asheron's Call |
| `fragment_count` | `UBIGINT` | Well-formed fragments |
| `message_count` | `UBIGINT` | Complete messages, including repeated ones |
| `problem` | `VARCHAR` | `not a pcap file` or `last packet is cut off` |

```sql
-- Longest captures
SELECT filename, last_ts - first_ts AS duration, message_count
FROM read_ac_pcaps('*.pcap')
ORDER BY duration DESC;
```

### `read_ac_messages`

| Column | Type | |
|---|---|---|
| `filename` | `VARCHAR` | |
| `ts` | `TIMESTAMP` | When the last of its fragments was captured, in UTC |
| `src_port`, `dst_port` | `USMALLINT` | |
| `sequence`, `id` | `UINTEGER` | |
| `fragment_count` | `USMALLINT` | Number of fragments it was split into |
| `fragment_group` | `USMALLINT` | |
| `opcode` | `UINTEGER` | First four bytes of the message |
| `size` | `UINTEGER` | Of `data`, in bytes |
| `data` | `BLOB` | The whole message, including the opcode. Null if it's incomplete |
| `repeated` | `BOOLEAN` | Whether the same message was already completed earlier in the file |
| `problem` | `VARCHAR` | `missing fragments`, or the problem with a malformed fragment |

Messages are matched by ports, sequence and id. Repeats are either retransmissions or messages the server sent again later, so use `NOT repeated` to count each one once.

```sql
-- Which messages each group is used for
SELECT fragment_group, printf('0x%04X', opcode) AS opcode, count(*) AS n, avg(size) AS avg_size
FROM read_ac_messages('*.pcap')
WHERE problem IS NULL AND NOT repeated
GROUP BY ALL
ORDER BY fragment_group, n DESC;

-- Bytes of one kind of message
SELECT ts, hex(data) FROM read_ac_messages('*.pcap') WHERE opcode = '0xF7C2'::UINTEGER;
```

### `read_ac_fragments`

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
| `problem` | `VARCHAR` | What's wrong with the fragment. If it couldn't be read at all, its other columns are null |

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
