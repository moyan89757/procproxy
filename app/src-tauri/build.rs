fn main() {
    // 显式声明图标依赖：替换 icons 后触发 build-script 重跑，重新生成 Windows 图标资源
    // （exe 图标与窗口/任务栏图标均来自该资源，否则 Cargo 不会感知图标文件变化）。
    for p in [
        "icons/icon.ico",
        "icons/icon.png",
        "icons/128x128.png",
        "icons/32x32.png",
        "icons/tray_stopped.png",
        "icons/tray_running.png",
        "icons/tray_stopped@2x.png",
        "icons/tray_running@2x.png",
    ] {
        println!("cargo:rerun-if-changed={}", p);
    }
    std::panic::set_hook(Box::new(|info| {
        println!("TAURI_BUILD_PANIC: {}", info);
    }));
    let attrs = tauri_build::Attributes::new().windows_attributes(
        tauri_build::WindowsAttributes::new().app_manifest(include_str!("app.manifest")),
    );
    match std::panic::catch_unwind(|| tauri_build::try_build(attrs)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            println!("TAURI_BUILD_ERROR: {:#}", e);
            std::process::exit(1);
        }
        Err(_) => {
            println!("TAURI_BUILD_PANICKED");
            std::process::exit(1);
        }
    }
}
