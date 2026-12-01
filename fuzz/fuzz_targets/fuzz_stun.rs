#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&data[..12]);
    let pkt = &data[12..];
    let _ = luciola::stun::parse_binding_response(pkt, &tx_id);
    let _ = luciola::stun::parse_detailed_binding_response(pkt, &tx_id);
});
