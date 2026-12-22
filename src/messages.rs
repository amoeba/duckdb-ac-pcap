//! Reassembles messages from their fragments.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::fragments::FragmentRow;

/// A message, or a fragment that couldn't be made part of one.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageRow {
    /// The last fragment's header, with the time and opcode of the whole message
    pub fragment: FragmentRow,
    /// Null unless the message is complete
    pub data: Option<Vec<u8>>,
    /// Whether the same message was already completed earlier in the capture.
    ///
    /// Besides retransmitting lost packets, servers send some messages again in new
    /// packets, reusing the sequence and id.
    pub repeated: bool,
}

/// The ports, sequence, id and fragment count, which identify a message.
///
/// The sequence isn't enough, since each server has its own and different messages
/// from one server can share it.
type Key = (u16, u16, u32, u32, u16);

struct Pending {
    latest: FragmentRow,
    opcode: Option<u32>,
    parts: BTreeMap<u16, Vec<u8>>,
}

/// Reassembles the messages of one capture.
#[derive(Default)]
pub struct Assembler {
    pending: HashMap<Key, Pending>,
    completed: HashSet<Key>,
}

impl Assembler {
    /// Adds a fragment, returning the message if it's now complete.
    ///
    /// Malformed fragments are returned as they are.
    pub fn add(&mut self, row: FragmentRow, data: &[u8]) -> Option<MessageRow> {
        let fragment = match &row.fragment {
            Some(fragment) if row.problem.is_none() => fragment,
            _ => {
                return Some(MessageRow {
                    fragment: row,
                    data: None,
                    repeated: false,
                });
            }
        };
        let (index, count, opcode) = (fragment.index, fragment.count, fragment.opcode);
        let key = (
            row.src_port,
            row.dst_port,
            fragment.sequence,
            fragment.id,
            count,
        );
        if count == 1 {
            return Some(MessageRow {
                fragment: row,
                data: Some(data.to_vec()),
                repeated: !self.completed.insert(key),
            });
        }

        let pending = self.pending.entry(key).or_insert_with(|| Pending {
            latest: row.clone(),
            opcode: None,
            parts: BTreeMap::new(),
        });
        pending.latest = row;
        pending.opcode = pending.opcode.or(opcode);
        pending.parts.entry(index).or_insert_with(|| data.to_vec());
        if pending.parts.len() < count as usize {
            return None;
        }
        let pending = self.pending.remove(&key)?;
        let data = pending.parts.values().flatten().copied().collect();
        Some(MessageRow {
            fragment: with_opcode(pending.latest, pending.opcode),
            data: Some(data),
            repeated: !self.completed.insert(key),
        })
    }

    /// Returns the messages that are still incomplete at the end of the capture.
    pub fn finish(&mut self) -> Vec<MessageRow> {
        let mut rows: Vec<_> = self
            .pending
            .drain()
            // Otherwise it's only an extra copy of part of a message
            .filter(|(key, _)| !self.completed.contains(key))
            .map(|(_, pending)| MessageRow {
                fragment: FragmentRow {
                    problem: Some("missing fragments"),
                    ..with_opcode(pending.latest, pending.opcode)
                },
                data: None,
                repeated: false,
            })
            .collect();
        rows.sort_by_key(|row| row.fragment.ts_micros);
        rows
    }
}

fn with_opcode(mut row: FragmentRow, opcode: Option<u32>) -> FragmentRow {
    if let Some(fragment) = &mut row.fragment {
        fragment.opcode = opcode;
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fragments::Fragment;

    fn row(ts_micros: i64, src_port: u16, id: u32, index: u16, count: u16) -> FragmentRow {
        FragmentRow {
            ts_micros,
            src_port,
            dst_port: 12345,
            fragment: Some(Fragment {
                sequence: 7,
                id,
                count,
                size: 20,
                index,
                group: 10,
                opcode: (index == 0).then_some(0xF745),
            }),
            problem: None,
        }
    }

    #[test]
    fn joins_fragments_in_index_order() {
        let mut assembler = Assembler::default();
        assert_eq!(assembler.add(row(1, 9001, 1, 2, 3), b"c"), None);
        assert_eq!(assembler.add(row(2, 9001, 1, 0, 3), b"aa"), None);
        assert_eq!(assembler.add(row(3, 9001, 1, 0, 3), b"aa"), None); // extra copy
        let message = assembler.add(row(4, 9001, 1, 1, 3), b"bb").unwrap();
        assert_eq!(message.data.as_deref(), Some(&b"aabbc"[..]));
        assert_eq!(message.fragment.ts_micros, 4);
        assert_eq!(message.fragment.fragment.unwrap().opcode, Some(0xF745));
        assert!(!message.repeated);
        assert_eq!(assembler.finish(), []);
    }

    #[test]
    fn keeps_messages_with_the_same_sequence_apart() {
        let mut assembler = Assembler::default();
        assert_eq!(assembler.add(row(1, 9001, 1, 0, 2), b"a"), None);
        assert_eq!(assembler.add(row(2, 9001, 2, 1, 2), b"b"), None);
        assert_eq!(assembler.add(row(3, 9003, 1, 1, 2), b"c"), None);
        let rows = assembler.finish();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|r| r.data.is_none()));
        assert_eq!(rows[0].fragment.problem, Some("missing fragments"));
    }

    #[test]
    fn flags_repeated_messages() {
        let mut assembler = Assembler::default();
        for (ts, repeated) in [(1, false), (2, true)] {
            let message = assembler.add(row(ts, 9001, 1, 0, 1), b"a").unwrap();
            assert_eq!(message.repeated, repeated);
            assert_eq!(assembler.add(row(ts, 9001, 2, 0, 2), b"a"), None);
            let message = assembler.add(row(ts, 9001, 2, 1, 2), b"b").unwrap();
            assert_eq!(message.repeated, repeated);
        }
        // Part of a message that was already completed
        assert_eq!(assembler.add(row(3, 9001, 2, 1, 2), b"b"), None);
        assert_eq!(assembler.finish(), []);
    }

    #[test]
    fn passes_on_malformed_fragments() {
        let mut malformed = row(1, 9001, 1, 5, 2);
        malformed.problem = Some("fragment index not below count");
        let message = Assembler::default().add(malformed.clone(), b"a").unwrap();
        assert_eq!(message.fragment, malformed);
        assert_eq!(message.data, None);
    }
}
