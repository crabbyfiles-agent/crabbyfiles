//! Structured-clone data model (Leap-19): the owned,
//! `Send` tree a `postMessage` / `MessagePort` /
//! `BroadcastChannel` / `structuredClone` payload travels
//! as between realms.
//!
//! Why a separate tree: the JS interpreter's values are
//! `Rc`-based (single-threaded, labeled in
//! `SERVICE_WORKER.md`), so a value cannot move to another
//! realm -- let alone a future worker thread -- as-is. This
//! graph is the honest prerequisite slice of a `Send` value
//! model: plain owned data only (no `Rc`, no closures, no
//! host objects), encoded by `crate::js` on the sending
//! side and materialized into fresh interpreter values on
//! the receiving side. It is deliberately *not* a claim
//! that dispatch runs on a worker thread today; dispatch
//! stays synchronous on the calling thread until the whole
//! interpreter value model is `Send`.
//!
//! Shape: containers (array/object/Map/Set) live in a node
//! table and are referenced by index, so cycles and shared
//! references survive the clone with identity intact
//! (`const o = {}; o.self = o; structuredClone(o).self`
//! is the clone itself), matching the structured-clone
//! algorithm. Scalars are inline, including the values
//! JSON cannot represent: `undefined`, `NaN`, `Infinity`
//! and `-0` all round-trip. `Date` and `RegExp` clone as
//! their spec types (RegExp `lastIndex` resets to 0, per
//! spec). A transferred `MessagePort` appears as
//! [`CloneData::Port`] carrying the endpoint id the JS
//! layer assigned; the endpoint itself never moves through
//! this tree, only its identity does.

/// One scalar (or container reference) in a clone graph.
#[derive(Clone, Debug, PartialEq)]
pub enum CloneData {
    Undefined,
    Null,
    Bool(bool),
    /// Preserves `NaN`, infinities and the sign of zero.
    Num(f64),
    Str(String),
    /// Epoch milliseconds (may be `NaN` for an invalid date).
    Date(f64),
    RegExp {
        source: String,
        flags: String,
    },
    /// Reference into [`CloneGraph::nodes`].
    Ref(u32),
    /// A transferred `MessagePort` endpoint id (JS layer).
    /// Only produced when the port was in the transfer list;
    /// a port nested in data without transfer is a
    /// `DataCloneError` at encode time.
    Port(u64),
    /// Byte payloads clone by value (spec: ArrayBuffer,
    /// typed arrays, DataView, Blob/File are serializable).
    /// A view's bytes are its viewed range only; the clone
    /// gets a fresh buffer (shared-buffer identity between
    /// two views is not preserved -- labeled subset).
    ArrayBuffer(Vec<u8>),
    TypedArray {
        kind: String,
        bytes: Vec<u8>,
    },
    DataView(Vec<u8>),
    Blob {
        bytes: Vec<u8>,
        mime: String,
        /// `Some((name, last_modified_ms))` for File.
        file: Option<(String, f64)>,
    },
    DomException {
        name: String,
        message: String,
    },
    /// FormData entries (name, value); File values ride as
    /// their string form in this model (labeled subset).
    FormData(Vec<(String, String)>),
}

/// One container in a clone graph. Entries may reference
/// other containers (including this one) by node index.
#[derive(Clone, Debug, PartialEq)]
pub enum CloneNode {
    Array(Vec<CloneData>),
    /// Own enumerable string-keyed properties, in order.
    Object(Vec<(String, CloneData)>),
    /// Entries in insertion order; keys are full clone data
    /// (object keys keep identity through [`CloneData::Ref`]).
    Map(Vec<(CloneData, CloneData)>),
    Set(Vec<CloneData>),
}

/// A complete structured-clone payload: a root value plus
/// the container table it references. Owned and `Send` by
/// construction (asserted in tests), so it can sit in the
/// process-wide service-worker mailbox today and cross a
/// thread boundary when a worker thread exists.
#[derive(Clone, Debug, PartialEq)]
pub struct CloneGraph {
    pub root: CloneData,
    pub nodes: Vec<CloneNode>,
}

impl CloneGraph {
    pub fn undefined() -> CloneGraph {
        CloneGraph {
            root: CloneData::Undefined,
            nodes: Vec::new(),
        }
    }

    pub fn null() -> CloneGraph {
        CloneGraph {
            root: CloneData::Null,
            nodes: Vec::new(),
        }
    }

    /// Estimated encoded size in bytes, for the message
    /// bounds (`service_worker::MAX_MESSAGE_BYTES` and the
    /// structured-clone cap). Counts string bytes plus a
    /// fixed per-value overhead; it is a bound check, not a
    /// wire format, so it only needs to be conservative.
    pub fn byte_size(&self) -> usize {
        // Conservative: every value counts its full enum
        // slot (`size_of::<CloneData>()`, sized by the
        // largest variant) plus heap bytes, and sums
        // saturate. Counting scalars as 16 undercounted
        // resident size several-fold, so a cap enforced
        // through this admitted graphs far past the cap.
        const SLOT: usize = std::mem::size_of::<CloneData>();
        fn data_size(data: &CloneData) -> usize {
            let heap = match data {
                CloneData::Str(text) => text.len(),
                CloneData::RegExp { source, flags } => source.len().saturating_add(flags.len()),
                CloneData::ArrayBuffer(bytes) | CloneData::DataView(bytes) => bytes.len(),
                CloneData::TypedArray { kind, bytes } => kind.len().saturating_add(bytes.len()),
                CloneData::Blob { bytes, mime, file } => bytes
                    .len()
                    .saturating_add(mime.len())
                    .saturating_add(file.as_ref().map_or(0, |(n, _)| n.len())),
                CloneData::DomException { name, message } => {
                    name.len().saturating_add(message.len())
                }
                CloneData::FormData(entries) => entries.iter().fold(0usize, |acc, (k, v)| {
                    acc.saturating_add(k.len())
                        .saturating_add(v.len())
                        .saturating_add(2 * std::mem::size_of::<String>())
                }),
                _ => 0,
            };
            SLOT.saturating_add(heap)
        }
        let mut total = data_size(&self.root);
        for node in &self.nodes {
            total = total.saturating_add(std::mem::size_of::<CloneNode>());
            let node_bytes = match node {
                CloneNode::Array(items) | CloneNode::Set(items) => items
                    .iter()
                    .fold(0usize, |acc, item| acc.saturating_add(data_size(item))),
                CloneNode::Object(pairs) => pairs.iter().fold(0usize, |acc, (key, value)| {
                    acc.saturating_add(key.len())
                        .saturating_add(std::mem::size_of::<String>())
                        .saturating_add(data_size(value))
                }),
                CloneNode::Map(entries) => entries.iter().fold(0usize, |acc, (key, value)| {
                    acc.saturating_add(data_size(key))
                        .saturating_add(data_size(value))
                }),
            };
            total = total.saturating_add(node_bytes);
        }
        total
    }

    /// Every [`CloneData::Ref`] points inside the node
    /// table. Graphs are built by the JS encoder, so this
    /// is a defensive check before materializing a graph
    /// that sat in a mailbox.
    pub fn is_well_formed(&self) -> bool {
        fn ok(data: &CloneData, nodes: usize) -> bool {
            match data {
                CloneData::Ref(index) => (*index as usize) < nodes,
                _ => true,
            }
        }
        if !ok(&self.root, self.nodes.len()) {
            return false;
        }
        self.nodes.iter().all(|node| match node {
            CloneNode::Array(items) | CloneNode::Set(items) => {
                items.iter().all(|item| ok(item, self.nodes.len()))
            }
            CloneNode::Object(pairs) => pairs.iter().all(|(_, v)| ok(v, self.nodes.len())),
            CloneNode::Map(entries) => entries
                .iter()
                .all(|(k, v)| ok(k, self.nodes.len()) && ok(v, self.nodes.len())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_graph_is_send() {
        // The prerequisite claim, checked by the compiler:
        // a payload can cross a thread boundary even though
        // interpreter values cannot yet.
        fn assert_send<T: Send>() {}
        assert_send::<CloneGraph>();
        assert_send::<CloneData>();
        assert_send::<CloneNode>();
    }

    #[test]
    fn byte_size_counts_strings_and_nodes() {
        let graph = CloneGraph {
            root: CloneData::Ref(0),
            nodes: vec![CloneNode::Object(vec![(
                "msg".into(),
                CloneData::Str("hello".into()),
            )])],
        };
        assert!(graph.byte_size() > "hello".len());
        assert!(graph.is_well_formed());
        let bad = CloneGraph {
            root: CloneData::Ref(3),
            nodes: Vec::new(),
        };
        assert!(!bad.is_well_formed());
        // A self-referencing node is well-formed (cycles).
        let cyclic = CloneGraph {
            root: CloneData::Ref(0),
            nodes: vec![CloneNode::Object(vec![("self".into(), CloneData::Ref(0))])],
        };
        assert!(cyclic.is_well_formed());
    }

    #[test]
    fn chief0641b_byte_size_counts_full_slots() {
        let graph = CloneGraph {
            root: CloneData::Ref(0),
            nodes: vec![CloneNode::Array(vec![CloneData::Undefined; 1000])],
        };
        assert!(
            graph.byte_size() >= 1000 * std::mem::size_of::<CloneData>(),
            "{}",
            graph.byte_size()
        );
        let form = CloneGraph {
            root: CloneData::FormData(vec![(String::new(), String::new()); 100]),
            nodes: Vec::new(),
        };
        assert!(form.byte_size() >= 100 * 2 * std::mem::size_of::<String>());
    }
}
