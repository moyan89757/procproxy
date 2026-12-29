//! 命名管道 IPC：`\\.\pipe\procproxy-ctrl`（JSON Lines）。宿主（GUI 或 headless run）提供服务端，CLI 作为客户端。

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::sync::Arc;
use std::thread::JoinHandle;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::watch;

use crate::engine::EngineService;

pub const PIPE_NAME: &str = r"\\.\pipe\procproxy-ctrl";

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Status,
    Reload,
    Attach { pid: u32, proxy: String },
    Detach { pid: u32 },
    AttachList,
    Ps { filter: Option<String>, icons: Option<bool> },
    ShowWindow,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl Response {
    fn ok(data: Value) -> Self {
        Response {
            ok: true,
            error: None,
            data: Some(data),
        }
    }
    fn err(msg: impl Into<String>) -> Self {
        Response {
            ok: false,
            error: Some(msg.into()),
            data: None,
        }
    }
}

pub enum IpcError {
    NotRunning,
    Other(String),
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpcError::NotRunning => write!(f, "宿主未运行（请先打开「六度进程代理人」界面，或在管理员终端运行 procproxy run）"),
            IpcError::Other(e) => write!(f, "IPC 错误：{}", e),
        }
    }
}

/// 同步客户端调用（CLI 使用）。
pub fn call(req: &Request) -> Result<Response, IpcError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE_NAME)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound || matches!(e.raw_os_error(), Some(2) | Some(3) | Some(231)) {
                IpcError::NotRunning
            } else {
                IpcError::Other(e.to_string())
            }
        })?;
    let mut writer = file.try_clone().map_err(|e| IpcError::Other(e.to_string()))?;
    let mut line = serde_json::to_string(req).map_err(|e| IpcError::Other(e.to_string()))?;
    line.push('\n');
    writer.write_all(line.as_bytes()).map_err(|e| IpcError::Other(e.to_string()))?;
    let _ = writer.flush();
    let mut reader = BufReader::new(file);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).map_err(|e| IpcError::Other(e.to_string()))?;
    if resp_line.trim().is_empty() {
        return Err(IpcError::Other("宿主未返回响应".into()));
    }
    serde_json::from_str(resp_line.trim()).map_err(|e| IpcError::Other(format!("响应解析失败：{}", e)))
}

pub fn dispatch(service: &Arc<EngineService>, req: Request) -> Response {
    match req {
        Request::Ping => Response::ok(json!({"pong": true, "app": crate::engine::APP_NAME})),
        Request::Status => match serde_json::to_value(service.status()) {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(format!("序列化状态失败：{}", e)),
        },
        Request::Reload => match service.reload_from_disk() {
            Ok(()) => match serde_json::to_value(service.status()) {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(format!("序列化状态失败：{}", e)),
            },
            Err(e) => Response::err(e),
        },
        Request::Attach { pid, proxy } => match service.attach_pid(pid, &proxy) {
            Ok(()) => Response::ok(json!({"attached": pid, "proxy": proxy})),
            Err(e) => Response::err(e),
        },
        Request::Detach { pid } => {
            let detached = service.detach_pid(pid);
            Response::ok(json!({"detached": detached}))
        }
        Request::AttachList => match serde_json::to_value(service.list_attachments()) {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        Request::Ps { filter, icons } => match serde_json::to_value(service.list_processes(filter.as_deref(), icons.unwrap_or(false))) {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        Request::ShowWindow => {
            crate::app::show_main_window_global();
            Response::ok(json!({"shown": true}))
        }
    }
}

async fn serve_async(service: Arc<EngineService>, mut shutdown: watch::Receiver<bool>) -> Result<(), String> {
    let mut first = true;
    loop {
        let opts = if first {
            let mut o = ServerOptions::new();
            o.first_pipe_instance(true);
            o
        } else {
            ServerOptions::new()
        };
        let server = loop {
            match opts.create(PIPE_NAME) {
                Ok(s) => break s,
                Err(e) => {
                    // 可能是上一个实例尚未释放或名字被占用，短暂重试
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                    crate::sys::parent_map(); // no-op
                    let _ = e;
                    // 最多重试一段时间后返回错误由外层处理
                    return Err(format!("创建命名管道失败：{}", e));
                }
            }
        };
        first = false;
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
            res = server.connect() => {
                if res.is_err() { continue; }
            }
        }
        let svc = service.clone();
        tokio::spawn(async move {
            let (read_half, mut write_half) = tokio::io::split(server);
            let mut reader = TokioBufReader::new(read_half);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<Request>(trimmed) {
                    Ok(req) => dispatch(&svc, req),
                    Err(e) => Response::err(format!("请求格式错误：{}", e)),
                };
                let mut out = match serde_json::to_string(&resp) {
                    Ok(s) => s,
                    Err(e) => format!("{{\"ok\":false,\"error\":\"{}\"}}", e),
                };
                out.push('\n');
                if write_half.write_all(out.as_bytes()).await.is_err() {
                    break;
                }
                let _ = write_half.flush().await;
            }
        });
    }
    Ok(())
}

/// 在独立后台线程启动 IPC 服务端；返回关闭信号与线程句柄。
pub fn start_server(service: Arc<EngineService>) -> (watch::Sender<bool>, JoinHandle<()>) {
    let (tx, rx) = watch::channel(false);
    let handle = std::thread::Builder::new()
        .name("procproxy-ipc".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("IPC 运行时创建失败：{}", e);
                    return;
                }
            };
            if let Err(e) = rt.block_on(serve_async(service, rx)) {
                eprintln!("IPC 服务退出：{}", e);
            }
        })
        .unwrap_or_else(|_| std::thread::spawn(|| {}));
    (tx, handle)
}
