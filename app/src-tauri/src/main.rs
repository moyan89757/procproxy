#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // 首次启动创建 data/、data/ovpn/ 并把根目录旧版配置/日志迁移到 data/
    procproxy_lib::pathutil::ensure_data_layout();
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 1 || (args.len() == 2 && args[1] == "--tray") {
        let tray_only = args.len() == 2;
        if let Err(e) = procproxy_lib::app::run_gui(tray_only) {
            // GUI 模式尽量不弹黑框；失败时写日志并退出
            let _ = procproxy_lib::logger::Logger::new(
                Some(procproxy_lib::pathutil::default_log_path()),
                false,
            );
            eprintln!("启动失败：{}", e);
            std::process::exit(1);
        }
        return;
    }
    // 已知子命令/帮助/版本 → CLI 控制台模式
    let first = args.get(1).map(|s| s.as_str()).unwrap_or("");
    if matches!(
        first,
        "-h" | "--help" | "-V" | "--version" | "help" | "proxy" | "rule" | "ps" | "attach" | "detach" | "attach-list" | "run" | "status" | "reload" | "version"
    ) {
        std::process::exit(procproxy_lib::cli::main_entry());
    }
    // 其他参数（例如 --config）：若包含子命令也走 CLI
    if args.iter().skip(1).any(|a| {
        matches!(
            a.as_str(),
            "proxy" | "rule" | "ps" | "attach" | "detach" | "attach-list" | "run" | "status" | "reload" | "version"
        )
    }) {
        std::process::exit(procproxy_lib::cli::main_entry());
    }
    if let Err(e) = procproxy_lib::app::run_gui(false) {
        eprintln!("启动失败：{}", e);
        std::process::exit(1);
    }
}
