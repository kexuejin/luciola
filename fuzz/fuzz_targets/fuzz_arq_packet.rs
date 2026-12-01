#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = luciola::wan::fuzz_parse_udp_packet(data);
});
