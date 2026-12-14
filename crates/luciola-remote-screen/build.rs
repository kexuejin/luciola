fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let virtual_display_enabled = std::env::var("CARGO_FEATURE_MACOS_VIRTUAL_DISPLAY").is_ok();

    if target_os == "macos" && virtual_display_enabled {
        println!("cargo:rerun-if-changed=objc/virtual_display.m");
        cc::Build::new()
            .file("objc/virtual_display.m")
            .flag("-fobjc-arc")
            .flag("-Wall")
            .flag("-Wextra")
            .compile("luciola_macos_virtual_display");

        println!("cargo:rustc-link-lib=framework=CoreGraphics");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}
