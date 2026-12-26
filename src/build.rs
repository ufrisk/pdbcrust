fn main() {
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        use winresource::{VersionInfo, WindowsResource};

        // FileVersion, ProductVersion and ProductName come from Cargo.toml.
        let mut resource = WindowsResource::new();
        resource
            .set_language(0x0400)
            .set_version_info(VersionInfo::FILETYPE, 2) // VFT_DLL
            .set("FileDescription", "pdbcrust - Rust PDB wrapper")
            .set("InternalName", "libpdbcrust.dll")
            .set("OriginalFilename", "libpdbcrust.dll")
            .set("LegalCopyright", "Copyright (c) Ulf Frisk 2023-2026");
        if std::env::var("PROFILE").as_deref() == Ok("debug") {
            resource.set_version_info(VersionInfo::FILEFLAGS, 1); // VS_FF_DEBUG
        }
        resource
            .compile()
            .expect("Failed to compile the Windows version resource");
    }
}
