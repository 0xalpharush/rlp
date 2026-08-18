#![no_main]

use alloy_rlp::{Decodable, Header, RlpList};
use libfuzzer_sys::fuzz_target;

/// A zero-sized eager list item. Decoding a `Vec<RawItem>` exercises Alloy's normal list decoder:
/// it pushes one entry for every valid item, while this fuzzer's borrowed reference cursor only
/// validates and advances over the same items.
#[derive(Debug)]
struct RawItem;

impl Decodable for RawItem {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let raw = *buf;
        let mut remainder = raw;
        let header = Header::decode(&mut remainder)?;
        let header_length = raw.len() - remainder.len();
        *buf = &raw[header_length + header.payload_length..];
        Ok(Self)
    }
}

fn eager(input: &[u8]) -> alloy_rlp::Result<(usize, usize)> {
    let mut buf = input;
    let items = Vec::<RawItem>::decode(&mut buf)?;
    Ok((items.len(), input.len() - buf.len()))
}

/// Traverses the list with the public borrowed cursor and also checks its bounded count API.
fn borrowed(input: &[u8], limit: usize) -> alloy_rlp::Result<(usize, usize, usize)> {
    let mut buf = input;
    let mut list = RlpList::decode(&mut buf)?;
    let mut count = 0;

    while list.next_raw()?.is_some() {
        count += 1;
    }

    let mut buf = input;
    let mut list = RlpList::decode(&mut buf)?;
    let bounded_count = list.count_at_most(limit)?;

    Ok((count, bounded_count, input.len() - buf.len()))
}

fuzz_target!(|input: &[u8]| {
    let limit = input.first().copied().unwrap_or_default() as usize;
    match (eager(input), borrowed(input, limit)) {
        (Ok((eager_count, eager_consumed)), Ok((raw_count, bounded_count, raw_consumed))) => {
            assert_eq!(eager_count, raw_count);
            assert_eq!(eager_consumed, raw_consumed);
            assert_eq!(bounded_count, eager_count.min(limit.saturating_add(1)));
        }
        (Err(_), Err(_)) => {}
        (eager, borrowed) => panic!("eager={eager:?}, borrowed={borrowed:?}"),
    }
});
