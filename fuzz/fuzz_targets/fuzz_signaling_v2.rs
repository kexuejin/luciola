#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    luciola::wan::fuzz_open_signaling_frame(data);
});
