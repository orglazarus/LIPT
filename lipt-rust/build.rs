// SPDX-License-Identifier: MPL-2.0
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/mac_egress.c");
        println!("cargo:rerun-if-changed=src/mac_relay_key.c");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rerun-if-changed=src/mac_enrollment.c");
        println!("cargo:rerun-if-changed=src/mac_split.c");
        cc::Build::new().file("src/mac_split.c").file("src/mac_enrollment.c").file("src/mac_relay_key.c").file("src/mac_egress.c").compile("lipt_egress");
        println!("cargo:rustc-link-lib=framework=SystemConfiguration");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
    }
}
