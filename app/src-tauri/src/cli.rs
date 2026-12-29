//! 单 exe 中的控制台 CLI 子命令实现。

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::Value;

use crate::config::{Config, ProxyConfig};
use crate::engine::{EngineService, EngineStatus, APP_NAME, APP_VERSION};
use crate::ipc::{self, IpcError, Request};
use crate::pathutil;
use crate::proc_info::ProcessRow;
use crate::upstream;

#[derive(Parser, Debug)]
#[command(name = "procproxy", version = APP_VERSION, about = "六度进程代理人 - Windows 进程级强制代理", disable_help_subcommand = true)]
pub struct Cli {
    /// 配置文件路径（默认 exe 同目录 config.json）
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// 管理命名代理
    Proxy {
        #[command(subcommand)]
        sub: ProxyCmd,
    },
    /// 管理代理规则
    Rule {
        #[command(subcommand)]
        sub: RuleCmd,
    },
    /// 列出进程及当前匹配结果（需要宿主运行）
    Ps {
        #[arg(long)]
        filter: Option<String>,
    },
    /// 临时绑定运行中的进程到指定代理（不落盘）
    Attach { pid: u32, proxy: String },
    /// 解除临时绑定
    Detach { pid: u32 },
    /// 列出当前临时绑定
    #[command(name = "attach-list")]
    AttachList,
    /// 以无界面前台模式运行引擎（用于调试/自动化测试；与 GUI 宿主互斥）
    Run {
        #[arg(long)]
        verbose: bool,
    },
    /// 查看宿主/引擎状态
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 让运行中的宿主重新加载 config.json
    Reload,
    /// 显示版本
    Version,
}

#[derive(Subcommand, Debug)]
pub enum ProxyCmd {
    /// 添加或更新命名代理
    Add {
        name: String,
        /// 代理协议：socks5 / http / https
        #[arg(long, default_value = "socks5")]
        protocol: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        pass: Option<String>,
        /// 从文本文件导入（一行一条，可取单条；兼容旧版 4 行主机/端口/用户名/密码）
        #[arg(long = "from-file")]
        from_file: Option<PathBuf>,
        /// OVPN 代理使用的本地 .ovpn 文件（仅 --protocol ovpn）
        #[arg(long = "ovpn-file")]
        ovpn_file: Option<PathBuf>,
    },
    /// 列出命名代理
    List,
    /// 测试代理连通性并显示出口 IP 与延迟
    Test { name: String },
    /// 删除命名代理
    Remove { name: String },
}

#[derive(Subcommand, Debug)]
pub enum RuleCmd {
    /// 添加规则（--exe / --name / --dir 三选一）
    Add {
        #[arg(long)]
        exe: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        proxy: String,
    },
    /// 列出规则
    List,
    /// 删除规则（id 或序号）
    Remove { id: String },
    /// 启用规则
    Enable { id: String },
    /// 禁用规则
    Disable { id: String },
}

fn resolve_config_path(arg: &Option<PathBuf>) -> PathBuf {
    arg.clone().unwrap_or_else(pathutil::default_config_path)
}

fn notify_reload() {
    let _ = ipc::call(&Request::Reload);
}

fn map_ipc_err(e: IpcError) -> (i32, String) {
    match e {
        IpcError::NotRunning => (4, e.to_string()),
        IpcError::Other(s) => (1, s),
    }
}

fn proxy_url(p: &ProxyConfig) -> String {
    if p.protocol == "ovpn" {
        return format!("ovpn://{}", p.ovpn_file.as_deref().unwrap_or("-"));
    }
    format!("{}://{}:{}", p.protocol, p.host, p.port)
}

pub fn main_entry() -> i32 {
    if !crate::sys::stdout_handle_valid() {
        crate::sys::attach_parent_console();
    }
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            print!("{}", e);
            return code;
        }
    };
    match dispatch(cli) {
        Ok(code) => code,
        Err((code, msg)) => {
            if !msg.is_empty() {
                eprintln!("错误：{}", msg);
            }
            code
        }
    }
}

fn dispatch(cli: Cli) -> Result<i32, (i32, String)> {
    let cfg_path = resolve_config_path(&cli.config);
    match cli.cmd {
        Cmd::Version => {
            println!("{} (procproxy) {}", APP_NAME, APP_VERSION);
            Ok(0)
        }
        Cmd::Proxy { sub } => match sub {
            ProxyCmd::Add {
                name,
                protocol,
                host,
                port,
                user,
                pass,
                from_file,
                ovpn_file,
            } => {
                let mut cfg = Config::load(&cfg_path).map_err(|e| (2, e))?;
                let proto = crate::config::normalize_protocol(&protocol)
                    .ok_or((2, format!("不支持的代理协议：{}（仅支持 http/https/socks5/ovpn）", protocol)))?;
                if proto == "ovpn" {
                    if from_file.is_some() {
                        return Err((2, "--protocol ovpn 请使用 --ovpn-file".into()));
                    }
                    let src = ovpn_file.ok_or((2, "缺少 --ovpn-file（.ovpn 文件路径）".to_string()))?;
                    let ovpn_dir = cfg_path.parent().map(|p| p.join("ovpn")).unwrap_or_else(|| std::path::PathBuf::from("ovpn"));
                    let existing = cfg.proxy(name.trim()).cloned();
                    let file_name = match existing
                        .as_ref()
                        .filter(|p| p.protocol == "ovpn")
                        .and_then(|p| p.ovpn_file.clone())
                    {
                        Some(f) => f,
                        None => crate::config::next_ovpn_file_name(&cfg, &ovpn_dir),
                    };
                    crate::config::copy_ovpn_source(&src, &ovpn_dir, &file_name).map_err(|e| (2, e))?;
                    let proxy = ProxyConfig {
                        name: name.trim().to_string(),
                        protocol: "ovpn".into(),
                        host: String::new(),
                        port: 0,
                        username: user.unwrap_or_default(),
                        password: pass.unwrap_or_default(),
                        ovpn_file: Some(file_name.clone()),
                    };
                    let result = (|| -> Result<(), (i32, String)> {
                        cfg.upsert_proxy(proxy.clone()).map_err(|e| (2, e))?;
                        cfg.save(&cfg_path).map_err(|e| (1, e))?;
                        Ok(())
                    })();
                    if let Err(e) = result {
                        if existing.is_none() {
                            let _ = crate::config::delete_managed_ovpn(&ovpn_dir, &file_name);
                        }
                        return Err(e);
                    }
                    notify_reload();
                    println!("已保存 OVPN 代理 '{}'：{}", proxy.name, proxy_url(&proxy));
                    return Ok(0);
                }
                let existing = cfg.proxy(name.trim()).cloned();
                let proxy = if let Some(file) = from_file {
                    if host.is_some() || port.is_some() || user.is_some() || pass.is_some() {
                        return Err((2, "--from-file 不能与 --host/--port/--user/--pass 同时使用".into()));
                    }
                    crate::config::make_proxy_from_file(&name, &file, &proto).map_err(|e| (2, e))?
                } else {
                    let host = host.ok_or((2, "缺少 --host（或使用 --from-file）".to_string()))?;
                    let port = port.ok_or((2, "缺少 --port（或使用 --from-file）".to_string()))?;
                    ProxyConfig {
                        name: name.trim().to_string(),
                        protocol: proto,
                        host: host.trim().to_string(),
                        port,
                        username: user.unwrap_or_default(),
                        password: pass.unwrap_or_default(),
                        ovpn_file: None,
                    }
                };
                cfg.upsert_proxy(proxy.clone()).map_err(|e| (2, e))?;
                cfg.save(&cfg_path).map_err(|e| (1, e))?;
                if let Some(op) = existing {
                    if op.protocol == "ovpn" {
                        if let Some(f) = op.ovpn_file.as_deref() {
                            let ovpn_dir = cfg_path.parent().map(|p| p.join("ovpn")).unwrap_or_else(|| std::path::PathBuf::from("ovpn"));
                            let _ = crate::config::delete_managed_ovpn(&ovpn_dir, f);
                        }
                    }
                }
                notify_reload();
                println!(
                    "已保存代理 '{}'：{}（认证：{}）",
                    proxy.name,
                    proxy_url(&proxy),
                    if proxy.username.is_empty() { "无" } else { "用户名密码" }
                );
                Ok(0)
            }
            ProxyCmd::List => {
                let cfg = Config::load(&cfg_path).map_err(|e| (2, e))?;
                if cfg.proxies.is_empty() {
                    println!("（暂无命名代理）");
                    return Ok(0);
                }
                println!("{:<16} {:<28} {:<8} 主机", "名称", "地址", "认证");
                for p in &cfg.proxies {
                    println!(
                        "{:<16} {:<28} {:<8} {}",
                        p.name,
                        proxy_url(p),
                        if p.username.is_empty() { "无" } else { "有" },
                        p.host
                    );
                }
                Ok(0)
            }
            ProxyCmd::Remove { name } => {
                let mut cfg = Config::load(&cfg_path).map_err(|e| (2, e))?;
                let old_proxy = cfg.proxy(&name).cloned();
                cfg.remove_proxy(&name).map_err(|e| (2, e))?;
                cfg.save(&cfg_path).map_err(|e| (1, e))?;
                if let Some(p) = old_proxy {
                    if p.protocol == "ovpn" {
                        if let Some(f) = p.ovpn_file.as_deref() {
                            let ovpn_dir = cfg_path.parent().map(|p| p.join("ovpn")).unwrap_or_else(|| std::path::PathBuf::from("ovpn"));
                            let _ = crate::config::delete_managed_ovpn(&ovpn_dir, f);
                        }
                    }
                }
                notify_reload();
                println!("已删除代理 '{}'", name);
                Ok(0)
            }
            ProxyCmd::Test { name } => {
                let cfg = Config::load(&cfg_path).map_err(|e| (2, e))?;
                let proxy = cfg.proxy(&name).cloned().ok_or((2, format!("代理不存在：{}", name)))?;
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| (1, format!("创建运行时失败：{}", e)))?;
                let test_res = if proxy.protocol == "ovpn" {
                    let parent = cfg_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| std::path::PathBuf::from("."));
                    rt.block_on(upstream::test_ovpn_standalone(
                        &proxy,
                        &parent.join("ovpn"),
                        &parent.join("runtime"),
                        &pathutil::default_ui_config_path(),
                    ))
                } else {
                    rt.block_on(upstream::test_proxy(&proxy))
                };
                match test_res {
                    Ok((ip, ms)) => {
                        println!("代理 '{}' 测试成功：出口 IP {}，耗时 {} ms", name, ip, ms);
                        Ok(0)
                    }
                    Err(e) => Err((1, format!("代理 '{}' 测试失败：{}", name, e))),
                }
            }
        },
        Cmd::Rule { sub } => {
            let mut cfg = Config::load(&cfg_path).map_err(|e| (2, e))?;
            match sub {
                RuleCmd::Add { exe, name, dir, proxy } => {
                    let given: Vec<(&str, String)> = exe
                        .map(|v| ("exe", v))
                        .into_iter()
                        .chain(name.map(|v| ("name", v)))
                        .chain(dir.map(|v| ("dir", v)))
                        .collect();
                    if given.len() != 1 {
                        return Err((2, "必须且只能指定 --exe / --name / --dir 其中之一".into()));
                    }
                    let (kind, value) = &given[0];
                    let rule = cfg.add_rule(kind, value, &proxy).map_err(|e| (2, e))?;
                    cfg.save(&cfg_path).map_err(|e| (1, e))?;
                    notify_reload();
                    println!(
                        "已添加规则 {}：{} '{}' -> 代理 '{}'",
                        rule.id, rule.kind, rule.value, rule.proxy
                    );
                    Ok(0)
                }
                RuleCmd::List => {
                    if cfg.rules.is_empty() {
                        println!("（暂无规则）");
                        return Ok(0);
                    }
                    println!("{:<4} {:<12} {:<6} {:<6} {:<12} {}", "序号", "ID", "类型", "启用", "代理", "值");
                    for (i, r) in cfg.rules.iter().enumerate() {
                        println!(
                            "{:<4} {:<12} {:<6} {:<6} {:<12} {}",
                            i + 1,
                            r.id,
                            r.kind,
                            if r.enabled { "是" } else { "否" },
                            r.proxy,
                            r.value
                        );
                    }
                    Ok(0)
                }
                RuleCmd::Remove { id } => {
                    let removed = cfg.remove_rule(&id).map_err(|e| (2, e))?;
                    cfg.save(&cfg_path).map_err(|e| (1, e))?;
                    notify_reload();
                    println!("已删除规则 {}（{} -> {}）", removed.id, removed.value, removed.proxy);
                    Ok(0)
                }
                RuleCmd::Enable { id } => {
                    cfg.set_rule_enabled(&id, true).map_err(|e| (2, e))?;
                    cfg.save(&cfg_path).map_err(|e| (1, e))?;
                    notify_reload();
                    println!("已启用规则 {}", id);
                    Ok(0)
                }
                RuleCmd::Disable { id } => {
                    cfg.set_rule_enabled(&id, false).map_err(|e| (2, e))?;
                    cfg.save(&cfg_path).map_err(|e| (1, e))?;
                    notify_reload();
                    println!("已禁用规则 {}", id);
                    Ok(0)
                }
            }
        }
        Cmd::Ps { filter } => {
            let resp = ipc::call(&Request::Ps { filter, icons: Some(false) }).map_err(map_ipc_err)?;
            if !resp.ok {
                return Err((1, resp.error.unwrap_or_else(|| "查询失败".into())));
            }
            let rows: Vec<ProcessRow> = serde_json::from_value(resp.data.unwrap_or(Value::Null)).map_err(|e| (1, e.to_string()))?;
            println!("{:<8} {:<24} {:<10} {}", "PID", "名称", "匹配", "exe / 来源");
            for r in rows {
                let m = match &r.matched_proxy {
                    Some(p) => format!("{} [{}]", p, r.matched_by),
                    None => "直连".to_string(),
                };
                println!("{:<8} {:<24} {:<10} {}", r.pid, r.name, m, r.exe);
            }
            Ok(0)
        }
        Cmd::Attach { pid, proxy } => {
            let resp = ipc::call(&Request::Attach { pid, proxy: proxy.clone() }).map_err(map_ipc_err)?;
            if resp.ok {
                println!("已临时绑定 PID {} -> 代理 '{}'（仅本次进程运行期有效）", pid, proxy);
                Ok(0)
            } else {
                Err((1, resp.error.unwrap_or_else(|| "绑定失败".into())))
            }
        }
        Cmd::Detach { pid } => {
            let resp = ipc::call(&Request::Detach { pid }).map_err(map_ipc_err)?;
            if !resp.ok {
                return Err((1, resp.error.unwrap_or_else(|| "解绑失败".into())));
            }
            let detached = resp.data.as_ref().and_then(|v| v.get("detached")).and_then(|v| v.as_bool()).unwrap_or(false);
            println!("{}", if detached { "已解除临时绑定" } else { "该 PID 没有临时绑定" });
            Ok(0)
        }
        Cmd::AttachList => {
            let resp = ipc::call(&Request::AttachList).map_err(map_ipc_err)?;
            if !resp.ok {
                return Err((1, resp.error.unwrap_or_else(|| "查询失败".into())));
            }
            let rows: Vec<crate::rules::AttachRow> = serde_json::from_value(resp.data.unwrap_or(Value::Null)).map_err(|e| (1, e.to_string()))?;
            if rows.is_empty() {
                println!("（暂无临时绑定）");
            } else {
                println!("{:<8} {:<14} {}", "PID", "代理", "程序");
                for r in rows {
                    println!("{:<8} {:<14} {}", r.pid, r.proxy, r.exe);
                }
            }
            Ok(0)
        }
        Cmd::Status { json } => {
            let resp = ipc::call(&Request::Status).map_err(map_ipc_err)?;
            if !resp.ok {
                return Err((1, resp.error.unwrap_or_else(|| "获取状态失败".into())));
            }
            let data = resp.data.unwrap_or(Value::Null);
            if json {
                println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
                return Ok(0);
            }
            let st: EngineStatus = serde_json::from_value(data).map_err(|e| (1, e.to_string()))?;
            print_status(&st);
            Ok(0)
        }
        Cmd::Reload => {
            let resp = ipc::call(&Request::Reload).map_err(map_ipc_err)?;
            if resp.ok {
                println!("配置已重新加载");
                Ok(0)
            } else {
                Err((1, resp.error.unwrap_or_else(|| "重载失败".into())))
            }
        }
        Cmd::Run { verbose } => cmd_run(cfg_path, verbose),
    }
}

fn cmd_run(cfg_path: PathBuf, verbose: bool) -> Result<i32, (i32, String)> {
    let svc = EngineService::new(cfg_path, pathutil::default_ui_config_path(), true).map_err(|e| (1, e))?;
    if let Err(e) = svc.start_engine() {
        return Err((1, e));
    }
    let (ipc_tx, ipc_handle) = ipc::start_server(svc.clone());
    println!(
        "{} 引擎已以 headless 模式启动{}；按 Ctrl+C 停止并恢复直连",
        APP_NAME,
        if verbose { "（verbose）" } else { "" }
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| (1, format!("创建运行时失败：{}", e)))?;
    let _ = rt.block_on(tokio::signal::ctrl_c());
    println!("\n正在停止引擎...");
    let _ = ipc_tx.send(true);
    let _ = ipc_handle.join();
    let _ = svc.stop_engine();
    drop(svc);
    Ok(0)
}

fn print_status(st: &EngineStatus) {
    println!("{} v{}", st.app_name, st.version);
    if st.engine_running {
        println!(
            "引擎状态：运行中（启动于 {}）",
            st.started_at.clone().unwrap_or_else(|| "-".into())
        );
    } else {
        println!("引擎状态：已停止");
    }
    println!("配置文件：{}", st.config_path);
    println!("日志文件：{}", st.log_path);
    println!("豁免本机/局域网：{}", if st.exempt_lan { "是" } else { "否" });

    println!("命名代理（{}）：", st.proxies.len());
    for p in &st.proxies {
        let udp = match p.udp_state.as_str() {
            "supported" => format!("支持（{}）", p.udp_detail),
            "unsupported" => format!("不支持（{}）", p.udp_detail),
            "failed" => format!("探测失败（{}）", p.udp_detail),
            _ => "未探测".into(),
        };
        if p.protocol == "ovpn" {
            let phase = match p.tunnel_state.as_str() {
                "starting" => "连接中",
                "ready" => "已连接",
                "failed" => "失败",
                _ => "未启动",
            };
            println!(
                "  - {}  ovpn://{}  认证={}  隧道={}{}",
                p.name,
                p.ovpn_file,
                if p.password_set || !p.username.is_empty() { "有" } else { "无" },
                phase,
                if p.tunnel_detail.is_empty() { String::new() } else { format!("（{}）", p.tunnel_detail) }
            );
        } else {
            println!(
                "  - {}  {}://{}:{}  认证={}  UDP={}",
                p.name,
                p.protocol,
                p.host,
                p.port,
                if p.password_set || !p.username.is_empty() { "有" } else { "无" },
                udp
            );
        }
    }

    println!("规则（{}）：", st.rules.len());
    for (i, r) in st.rules.iter().enumerate() {
        println!(
            "  {}. [{}] {} {} -> {}",
            i + 1,
            if r.enabled { "启用" } else { "禁用" },
            r.kind,
            r.value,
            r.proxy
        );
    }

    println!("临时绑定（{}）：", st.attachments.len());
    for a in &st.attachments {
        println!("  PID {} -> {}  ({})", a.pid, a.proxy, a.exe);
    }

    println!("活跃连接（{}）：", st.connections.len());
    for c in st.connections.iter().take(30) {
        println!(
            "  #{} {} PID={} {} -> {} 代理={} 状态={} 上行={} 下行={}",
            c.id, c.proto, c.pid, c.exe, c.target, c.proxy, c.status, c.bytes_up, c.bytes_down
        );
    }
}
