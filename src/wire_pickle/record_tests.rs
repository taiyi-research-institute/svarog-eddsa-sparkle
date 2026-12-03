use super::{Limits, decode};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::io::{BufReader, Cursor};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Record {
    index: u32,
    data: ByteBuf,
}

#[test]
fn record_scratch_is_reusable_but_message_limits_are_cumulative() {
    let rows: Vec<_> = (0..2003)
        .map(|index| Record {
            index,
            data: ByteBuf::from(vec![index as u8; 137]),
        })
        .collect();
    let encoded = serde_pickle::to_vec(&rows, Default::default()).unwrap();
    let limits = Limits {
        bytes: encoded.len(),
        records: 32_000,
        depth: 16,
        scratch: 4096,
    };
    let read = |limits| {
        let mut input = BufReader::with_capacity(7, Cursor::new(&encoded));
        decode::<Vec<Record>>(&mut input, limits)
    };
    assert_eq!(read(limits).unwrap(), rows);
    assert!(
        read(Limits {
            bytes: encoded.len() - 1,
            ..limits
        })
        .is_err()
    );
    assert!(
        read(Limits {
            records: 1999,
            ..limits
        })
        .is_err()
    );
}
