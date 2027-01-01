fn main() {
    #[cfg(feature = "tray")]
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "get_status",
            "get_foreground_app",
            "get_connection_status",
            "get_category_dashboard",
            "register_device",
            "sync_server_status",
        ]),
    ))
    .expect("failed to build desktop assets and command permissions");
}
