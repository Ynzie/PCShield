fn main() {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    if env("CARGO_CFG_TARGET_OS") != "windows" {
        return; // PC Shield is Windows-only; other systems just run the engine's tests
    }
    if env("CARGO_CFG_TARGET_ENV") == "msvc" {
        // Load DLLs from System32 only: the exe often sits in Downloads, next to who knows what, and runs as admin.
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    println!("cargo:rerun-if-changed=../web");
    println!("cargo:rerun-if-changed=app.manifest");
    let windows = tauri_build::WindowsAttributes::new()
        .window_icon_path("../icon.ico")
        .app_manifest(include_str!("app.manifest"));
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows)).expect("tauri build step");
}
