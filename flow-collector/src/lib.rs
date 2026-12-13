//! flow-collector: receives NetFlow v9 / IPFIX over UDP and fans the decoded
//! records out to isolated outputs (Parquet archive now; detector and raw
//! forwarders next). Replaces goflow2 + FIFO + pq-consumer.

pub mod alert;
pub mod archive;
pub mod control;
pub mod decode;
pub mod detect;
pub mod forward;
pub mod metrics;
pub mod pcap;
pub mod record;
pub mod state;
