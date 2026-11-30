fn main() {
    assert_eq!(
        env!("CARGO_PKG_VERSION"),
        include_str!("../../VERSION").trim(),
        "VERSION and the firmware package version must match"
    );
    println!("cargo:rerun-if-changed=../../VERSION");
    println!("cargo:rustc-check-cfg=cfg(esp_idf_version_major, values(any()))");
    println!("cargo:rustc-check-cfg=cfg(esp_idf_version_minor, values(any()))");
    println!("cargo:rustc-check-cfg=cfg(esp_idf_version_patch, values(any()))");
    for name in [
        "esp_idf_app_build_type_pure_ram_app",
        "esp_idf_app_compile_time_date",
        "esp_idf_app_reproducible_build",
        "esp_idf_idf_target_linux",
        "esp_idf_version_at_least_5_3_2",
        "esp_idf_version_at_least_5_4_0",
        "esp_idf_version_at_least_6_1_0",
        "esp_idf_version_patch_at_least_5_1_7",
        "esp_idf_version_patch_at_least_5_2_3",
        "esp_idf_version_patch_at_least_5_3_2",
    ] {
        println!("cargo:rustc-check-cfg=cfg({name})");
    }
    embuild::espidf::sysenv::output();
}
