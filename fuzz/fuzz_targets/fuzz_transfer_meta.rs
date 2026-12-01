#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = luciola_transfer::checkpoint::TransferMeta::decode(data, "fuzz-transfer-id");
});
