//! 轻量 Win32 FFI 封装（控制台、进程信息、TCP/UDP 表、注册表、图标、文件替换等）。
#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::collections::HashMap;
use std::ffi::{c_void, OsStr};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::Once;

pub type HANDLE = *mut c_void;
pub type HKEY = *mut c_void;
pub type BOOL = i32;
pub type DWORD = u32;
pub type LONG = i32;
pub type NTSTATUS = i32;
pub type WCHAR = u16;
pub type HWND = *mut c_void;
pub type HICON = *mut c_void;
pub type HBITMAP = *mut c_void;
pub type HGDIOBJ = *mut c_void;
pub type HDC = *mut c_void;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

pub const STD_INPUT_HANDLE: DWORD = -10i32 as DWORD;
pub const STD_OUTPUT_HANDLE: DWORD = -11i32 as DWORD;
pub const STD_ERROR_HANDLE: DWORD = -12i32 as DWORD;

pub const ATTACH_PARENT_PROCESS: DWORD = -1i32 as DWORD;
pub const SW_HIDE: i32 = 0;

pub const PROCESS_QUERY_INFORMATION: DWORD = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
pub const PROCESS_VM_READ: DWORD = 0x0010;

pub const TH32CS_SNAPPROCESS: DWORD = 0x0000_0002;
pub const ERROR_ALREADY_EXISTS: DWORD = 183;
pub const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
pub const NO_ERROR: DWORD = 0;

pub const AF_INET: DWORD = 2;
pub const AF_INET6: DWORD = 23;
pub const TCP_TABLE_OWNER_PID_ALL: DWORD = 5;
pub const UDP_TABLE_OWNER_PID: DWORD = 1;

pub const MOVEFILE_REPLACE_EXISTING: DWORD = 0x1;
pub const MOVEFILE_WRITE_THROUGH: DWORD = 0x8;

pub const SHGFI_ICON: u32 = 0x0000_0100;
pub const SHGFI_LARGEICON: u32 = 0x0000_0000;

pub const REG_SZ: DWORD = 1;
pub const KEY_SET_VALUE: DWORD = 0x0002;
pub const KEY_QUERY_VALUE: DWORD = 0x0001;
pub const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;

pub const COINIT_APARTMENTTHREADED: DWORD = 0x2;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SYSTEMTIME {
    pub wYear: u16,
    pub wMonth: u16,
    pub wDayOfWeek: u16,
    pub wDay: u16,
    pub wHour: u16,
    pub wMinute: u16,
    pub wSecond: u16,
    pub wMilliseconds: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILETIME {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PROCESSENTRY32W {
    dwSize: u32,
    cntUsage: u32,
    th32ProcessID: u32,
    th32DefaultHeapID: usize,
    th32ModuleID: u32,
    cntThreads: u32,
    th32ParentProcessID: u32,
    pcPriClassBase: i32,
    dwFlags: u32,
    szExeFile: [u16; 260],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MIB_TCPROW_OWNER_PID {
    dwState: u32,
    dwLocalAddr: u32,
    dwLocalPort: u32,
    dwRemoteAddr: u32,
    dwRemotePort: u32,
    dwOwningPid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MIB_UDPROW_OWNER_PID {
    dwLocalAddr: u32,
    dwLocalPort: u32,
    dwOwningPid: u32,
}

#[repr(C)]
struct SHFILEINFOW {
    hIcon: HICON,
    iIcon: i32,
    dwAttributes: u32,
    szDisplayName: [u16; 260],
    szTypeName: [u16; 80],
}

#[repr(C)]
struct ICONINFO {
    fIcon: BOOL,
    xHotspot: u32,
    yHotspot: u32,
    hbmMask: HBITMAP,
    hbmColor: HBITMAP,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BITMAP {
    bmType: i32,
    bmWidth: i32,
    bmHeight: i32,
    bmWidthBytes: i32,
    bmPlanes: u16,
    bmBitsPixel: u16,
    bmBits: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BITMAPINFOHEADER {
    biSize: u32,
    biWidth: i32,
    biHeight: i32,
    biPlanes: u16,
    biBitCount: u16,
    biCompression: u32,
    biSizeImage: u32,
    biXPelsPerMeter: i32,
    biYPelsPerMeter: i32,
    biClrUsed: u32,
    biClrImportant: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BITMAPINFO {
    bmiHeader: BITMAPINFOHEADER,
    bmiColors: [u8; 16],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetStdHandle(nStdHandle: DWORD) -> HANDLE;
    fn SetStdHandle(nStdHandle: DWORD, hHandle: HANDLE) -> BOOL;
    fn AttachConsole(dwProcessId: DWORD) -> BOOL;
    fn GetConsoleWindow() -> HWND;
    fn ShowWindow(hWnd: HWND, nCmdShow: i32) -> BOOL;
    fn SetConsoleOutputCP(wCodePageID: u32) -> BOOL;
    fn SetConsoleCP(wCodePageID: u32) -> BOOL;
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: *mut c_void,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
    fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: DWORD,
        lpExeName: *mut u16,
        lpdwSize: *mut DWORD,
    ) -> BOOL;
    fn ReadProcessMemory(
        hProcess: HANDLE,
        lpBaseAddress: *const c_void,
        lpBuffer: *mut c_void,
        nSize: usize,
        lpNumberOfBytesRead: *mut usize,
    ) -> BOOL;
    fn GetProcessTimes(
        hProcess: HANDLE,
        lpCreationTime: *mut FILETIME,
        lpExitTime: *mut FILETIME,
        lpKernelTime: *mut FILETIME,
        lpUserTime: *mut FILETIME,
    ) -> BOOL;
    fn GetCurrentProcess() -> HANDLE;
    fn GetCurrentProcessId() -> DWORD;
    fn CreateToolhelp32Snapshot(dwFlags: DWORD, th32ProcessID: DWORD) -> HANDLE;
    fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
    fn MoveFileExW(
        lpExistingFileName: *const u16,
        lpNewFileName: *const u16,
        dwFlags: DWORD,
    ) -> BOOL;
    fn CreateMutexW(
        lpMutexAttributes: *mut c_void,
        bInitialOwner: BOOL,
        lpName: *const u16,
    ) -> HANDLE;
    fn GetLastError() -> DWORD;
    fn GetLocalTime(lpSystemTime: *mut SYSTEMTIME);
    fn ProcessIdToSessionId(dwProcessId: DWORD, pSessionId: *mut DWORD) -> BOOL;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: u32,
        ProcessInformation: *mut c_void,
        ProcessInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> NTSTATUS;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        pTcpTable: *mut c_void,
        pdwSize: *mut DWORD,
        bOrder: BOOL,
        ulAf: DWORD,
        TableClass: DWORD,
        Reserved: DWORD,
    ) -> DWORD;
    fn GetExtendedUdpTable(
        pUdpTable: *mut c_void,
        pdwSize: *mut DWORD,
        bOrder: BOOL,
        ulAf: DWORD,
        TableClass: DWORD,
        Reserved: DWORD,
    ) -> DWORD;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hKey: HKEY,
        lpSubKey: *const u16,
        ulOptions: DWORD,
        samDesired: DWORD,
        phkResult: *mut HKEY,
    ) -> LONG;
    fn RegSetValueExW(
        hKey: HKEY,
        lpValueName: *const u16,
        Reserved: DWORD,
        dwType: DWORD,
        lpData: *const u8,
        cbData: DWORD,
    ) -> LONG;
    fn RegDeleteValueW(hKey: HKEY, lpValueName: *const u16) -> LONG;
    fn RegQueryValueExW(
        hKey: HKEY,
        lpValueName: *const u16,
        lpReserved: *mut DWORD,
        lpType: *mut DWORD,
        lpData: *mut u8,
        lpcbData: *mut DWORD,
    ) -> LONG;
    fn RegCloseKey(hKey: HKEY) -> LONG;
}

#[link(name = "shell32")]
extern "system" {
    fn SHGetFileInfoW(
        pszPath: *const u16,
        dwFileAttributes: DWORD,
        psfi: *mut SHFILEINFOW,
        cbFileInfo: u32,
        uFlags: u32,
    ) -> usize;
}

#[link(name = "user32")]
extern "system" {
    fn DestroyIcon(hIcon: HICON) -> BOOL;
}

#[link(name = "gdi32")]
extern "system" {
    fn GetIconInfo(hIcon: HICON, piconinfo: *mut ICONINFO) -> BOOL;
    fn GetObjectW(h: HGDIOBJ, c: i32, pv: *mut c_void) -> i32;
    fn GetDIBits(
        hdc: HDC,
        hbm: HBITMAP,
        start: u32,
        cLines: u32,
        lpvBits: *mut c_void,
        lpbmi: *mut BITMAPINFO,
        usage: u32,
    ) -> i32;
    fn DeleteObject(ho: HGDIOBJ) -> BOOL;
    fn CreateCompatibleDC(hdc: HDC) -> HDC;
    fn DeleteDC(hdc: HDC) -> BOOL;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: DWORD) -> i32;
}

pub fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn local_time_string() -> String {
    unsafe {
        let mut st = SYSTEMTIME::default();
        GetLocalTime(&mut st);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        )
    }
}

/// 查询进程所在 Windows 会话 ID（0 为系统服务会话）。
pub fn process_session_id(pid: u32) -> Option<u32> {
    unsafe {
        let mut sid: u32 = 0;
        if ProcessIdToSessionId(pid, &mut sid) != 0 {
            Some(sid)
        } else {
            None
        }
    }
}

pub fn current_pid() -> u32 {
    unsafe { GetCurrentProcessId() }
}

/// 附着父进程控制台（GUI 子系统 exe 用于 CLI 模式输出）。返回是否成功附着。
pub fn attach_parent_console() -> bool {
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return false;
        }
        // 重新绑定标准句柄到父控制台
        let conout = wide("CONOUT$");
        let h_out = CreateFileW(
            conout.as_ptr(),
            0xC000_0000, // GENERIC_READ | GENERIC_WRITE
            3,           // FILE_SHARE_READ | FILE_SHARE_WRITE
            std::ptr::null_mut(),
            3, // OPEN_EXISTING
            0,
            std::ptr::null_mut(),
        );
        if h_out != INVALID_HANDLE_VALUE {
            SetStdHandle(STD_OUTPUT_HANDLE, h_out);
            SetStdHandle(STD_ERROR_HANDLE, h_out);
        }
        let conin = wide("CONIN$");
        let h_in = CreateFileW(
            conin.as_ptr(),
            0x8000_0000 | 0x4000_0000, // GENERIC_READ | GENERIC_WRITE
            3,
            std::ptr::null_mut(),
            3,
            0,
            std::ptr::null_mut(),
        );
        if h_in != INVALID_HANDLE_VALUE {
            SetStdHandle(STD_INPUT_HANDLE, h_in);
        }
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
        true
    }
}

/// 判断当前标准输出句柄是否有效（用于决定是否还需要 AttachConsole）。
pub fn stdout_handle_valid() -> bool {
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        !h.is_null() && h != INVALID_HANDLE_VALUE
    }
}

pub fn hide_own_console() {
    unsafe {
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

pub fn last_error() -> u32 {
    unsafe { GetLastError() }
}

fn open_process(pid: u32, access: DWORD) -> Option<HANDLE> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(access, 0, pid);
        if h.is_null() {
            None
        } else {
            Some(h)
        }
    }
}

/// 查询进程 exe 完整路径。
pub fn process_exe_path(pid: u32) -> Option<String> {
    let h = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let res = unsafe {
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as DWORD;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size) != 0;
        let s = if ok {
            let end = (size as usize).min(buf.len());
            from_wide(&buf[..end])
        } else {
            String::new()
        };
        CloseHandle(h);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    res
}

/// 查询进程创建时间（100ns 单位，作为进程唯一性校验）。
pub fn process_create_time(pid: u32) -> Option<u64> {
    let h = open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    unsafe {
        let mut c = FILETIME::default();
        let mut e = FILETIME::default();
        let mut k = FILETIME::default();
        let mut u = FILETIME::default();
        let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0;
        CloseHandle(h);
        if !ok {
            return None;
        }
        Some(((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64)
    }
}

fn read_mem(h: HANDLE, addr: u64, buf: &mut [u8]) -> bool {
    unsafe {
        let mut read = 0usize;
        ReadProcessMemory(
            h,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            buf.len(),
            &mut read,
        ) != 0
            && read == buf.len()
    }
}

/// 读取其他进程的当前工作目录（PEB → ProcessParameters → CurrentDirectory）。
pub fn process_cwd(pid: u32) -> Option<String> {
    let h = open_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    let result = unsafe {
        // PROCESS_BASIC_INFORMATION (x64)
        let mut pbi = [0u8; 48];
        let mut ret_len: u32 = 0;
        let status = NtQueryInformationProcess(
            h,
            0,
            pbi.as_mut_ptr() as *mut c_void,
            pbi.len() as u32,
            &mut ret_len,
        );
        if status != 0 {
            CloseHandle(h);
            return None;
        }
        let peb_addr = u64::from_ne_bytes(pbi[8..16].try_into().unwrap());

        // 先尝试 64 位目标
        let mut cwd: Option<String> = None;
        let mut params_addr_bytes = [0u8; 8];
        if peb_addr != 0 && read_mem(h, peb_addr + 0x20, &mut params_addr_bytes) {
            let params = u64::from_ne_bytes(params_addr_bytes);
            let mut curdir = [0u8; 16];
            if params != 0 && read_mem(h, params + 0x38, &mut curdir) {
                let length = u16::from_ne_bytes(curdir[0..2].try_into().unwrap()) as usize;
                let buffer = u64::from_ne_bytes(curdir[8..16].try_into().unwrap());
                if length > 0 && length <= 32768 && (length % 2 == 0) && buffer != 0 {
                    let mut wbuf = vec![0u8; length];
                    if read_mem(h, buffer, &mut wbuf) {
                        let units: Vec<u16> = wbuf
                            .chunks_exact(2)
                            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                            .collect();
                        let s = String::from_utf16_lossy(&units);
                        if !s.is_empty() {
                            cwd = Some(s);
                        }
                    }
                }
            }
        }

        // 失败则尝试 WOW64（32 位目标）
        if cwd.is_none() {
            let mut peb32_buf = [0u8; 8];
            let mut rl: u32 = 0;
            let st32 = NtQueryInformationProcess(
                h,
                26, // ProcessWow64Information
                peb32_buf.as_mut_ptr() as *mut c_void,
                peb32_buf.len() as u32,
                &mut rl,
            );
            if st32 == 0 {
                let peb32 = u64::from_ne_bytes(peb32_buf) as u32;
                if peb32 != 0 {
                    let mut params32_b = [0u8; 4];
                    if read_mem(h, peb32 as u64 + 0x10, &mut params32_b) {
                        let params32 = u32::from_ne_bytes(params32_b) as u64;
                        let mut cur32 = [0u8; 12];
                        if params32 != 0 && read_mem(h, params32 + 0x24, &mut cur32) {
                            let length = u16::from_ne_bytes(cur32[0..2].try_into().unwrap()) as usize;
                            let buffer = u32::from_ne_bytes(cur32[4..8].try_into().unwrap()) as u64;
                            if length > 0 && length <= 32768 && (length % 2 == 0) && buffer != 0 {
                                let mut wbuf = vec![0u8; length];
                                if read_mem(h, buffer, &mut wbuf) {
                                    let units: Vec<u16> = wbuf
                                        .chunks_exact(2)
                                        .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                                        .collect();
                                    let s = String::from_utf16_lossy(&units);
                                    if !s.is_empty() {
                                        cwd = Some(s);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        CloseHandle(h);
        cwd
    };
    result
}

/// 返回 (pid, parent_pid, exe 文件名) 列表。
pub fn process_snapshot() -> Vec<(u32, u32, String)> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return Vec::new();
        }
        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            cntUsage: 0,
            th32ProcessID: 0,
            th32DefaultHeapID: 0,
            th32ModuleID: 0,
            cntThreads: 0,
            th32ParentProcessID: 0,
            pcPriClassBase: 0,
            dwFlags: 0,
            szExeFile: [0u16; 260],
        };
        let mut out = Vec::new();
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                out.push((
                    pe.th32ProcessID,
                    pe.th32ParentProcessID,
                    from_wide(&pe.szExeFile),
                ));
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        out
    }
}

fn ipv4_from_ne(v: u32) -> Ipv4Addr {
    Ipv4Addr::from(v.to_ne_bytes())
}

fn port_from_net(v: u32) -> u16 {
    u16::from_be(v as u16)
}

/// 通过系统 TCP 表按本地/远端地址端口反查 owning PID。
pub fn tcp_owner_pid(local_ip: Ipv4Addr, local_port: u16, remote_ip: Ipv4Addr, remote_port: u16) -> Option<u32> {
    unsafe {
        let mut size: DWORD = 0;
        let ret = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != NO_ERROR {
            return None;
        }
        if size < 4 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != NO_ERROR {
            return None;
        }
        let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        let base = buf.as_ptr().add(4);
        let mut fallback = None;
        for i in 0..count {
            let p = base.add(i * std::mem::size_of::<MIB_TCPROW_OWNER_PID>()) as *const MIB_TCPROW_OWNER_PID;
            let row = std::ptr::read_unaligned(p);
            if port_from_net(row.dwLocalPort) != local_port {
                continue;
            }
            if ipv4_from_ne(row.dwLocalAddr) != local_ip {
                continue;
            }
            if port_from_net(row.dwRemotePort) == remote_port && ipv4_from_ne(row.dwRemoteAddr) == remote_ip {
                return Some(row.dwOwningPid);
            }
            if fallback.is_none() {
                fallback = Some(row.dwOwningPid);
            }
        }
        fallback
    }
}

/// 通过系统 UDP 表按本地地址端口反查 owning PID。
pub fn udp_owner_pid(local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
    unsafe {
        let mut size: DWORD = 0;
        let ret = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != NO_ERROR {
            return None;
        }
        if size < 4 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != NO_ERROR {
            return None;
        }
        let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        let base = buf.as_ptr().add(4);
        let mut fallback_any = None;
        for i in 0..count {
            let p = base.add(i * std::mem::size_of::<MIB_UDPROW_OWNER_PID>()) as *const MIB_UDPROW_OWNER_PID;
            let row = std::ptr::read_unaligned(p);
            if port_from_net(row.dwLocalPort) != local_port {
                continue;
            }
            if ipv4_from_ne(row.dwLocalAddr) == local_ip {
                return Some(row.dwOwningPid);
            }
            if fallback_any.is_none() {
                fallback_any = Some(row.dwOwningPid);
            }
        }
        fallback_any
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_TCP6ROW_OWNER_PID {
    ucLocalAddr: [u8; 16],
    dwLocalScopeId: u32,
    dwLocalPort: u32,
    ucRemoteAddr: [u8; 16],
    dwRemoteScopeId: u32,
    dwRemotePort: u32,
    dwState: u32,
    dwOwningPid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MIB_UDP6ROW_OWNER_PID {
    ucLocalAddr: [u8; 16],
    dwLocalScopeId: u32,
    dwLocalPort: u32,
    dwOwningPid: u32,
}

/// IPv6 TCP 表按本地/远端地址端口反查 owning PID。
pub fn tcp_owner_pid_v6(local_ip: Ipv6Addr, local_port: u16, remote_ip: Ipv6Addr, remote_port: u16) -> Option<u32> {
    unsafe {
        let mut size: DWORD = 0;
        let ret = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != NO_ERROR {
            return None;
        }
        if size < 4 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET6,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if ret != NO_ERROR {
            return None;
        }
        let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        let base = buf.as_ptr().add(4);
        let mut fallback = None;
        let mut local_b = [0u8; 16];
        local_b.copy_from_slice(&local_ip.octets());
        let mut remote_b = [0u8; 16];
        remote_b.copy_from_slice(&remote_ip.octets());
        for i in 0..count {
            let p = base.add(i * std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>()) as *const MIB_TCP6ROW_OWNER_PID;
            let row = std::ptr::read_unaligned(p);
            if port_from_net(row.dwLocalPort) != local_port {
                continue;
            }
            if row.ucLocalAddr != local_b {
                continue;
            }
            if port_from_net(row.dwRemotePort) == remote_port && row.ucRemoteAddr == remote_b {
                return Some(row.dwOwningPid);
            }
            if fallback.is_none() {
                fallback = Some(row.dwOwningPid);
            }
        }
        fallback
    }
}

/// IPv6 UDP 表按本地地址端口反查 owning PID。
pub fn udp_owner_pid_v6(local_ip: Ipv6Addr, local_port: u16) -> Option<u32> {
    unsafe {
        let mut size: DWORD = 0;
        let ret = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET6,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != NO_ERROR {
            return None;
        }
        if size < 4 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            0,
            AF_INET6,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if ret != NO_ERROR {
            return None;
        }
        let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        let base = buf.as_ptr().add(4);
        let mut local_b = [0u8; 16];
        local_b.copy_from_slice(&local_ip.octets());
        let mut fallback_any = None;
        for i in 0..count {
            let p = base.add(i * std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>()) as *const MIB_UDP6ROW_OWNER_PID;
            let row = std::ptr::read_unaligned(p);
            if port_from_net(row.dwLocalPort) != local_port {
                continue;
            }
            if row.ucLocalAddr == local_b {
                return Some(row.dwOwningPid);
            }
            if fallback_any.is_none() {
                fallback_any = Some(row.dwOwningPid);
            }
        }
        fallback_any
    }
}

/// 原子替换文件（MoveFileExW）。
pub fn move_file_replace(src: &Path, dst: &Path) -> io::Result<()> {
    let s = wide(&src.to_string_lossy());
    let d = wide(&dst.to_string_lossy());
    unsafe {
        if MoveFileExW(
            s.as_ptr(),
            d.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        ) != 0
        {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(last_error() as i32))
        }
    }
}

/// 创建命名互斥量（单实例宿主）。若已存在则返回 None。
pub struct NamedMutex {
    handle: HANDLE,
}

unsafe impl Send for NamedMutex {}
unsafe impl Sync for NamedMutex {}

impl NamedMutex {
    pub fn acquire(name: &str) -> Option<NamedMutex> {
        let w = wide(name);
        unsafe {
            let h = CreateMutexW(std::ptr::null_mut(), 0, w.as_ptr());
            if h.is_null() {
                return None;
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                None
            } else {
                Some(NamedMutex { handle: h })
            }
        }
    }
}

impl Drop for NamedMutex {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                CloseHandle(self.handle);
            }
        }
    }
}

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "procproxy";

pub fn autostart_get() -> bool {
    unsafe {
        let sub = wide(RUN_KEY);
        let mut key: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) != 0 {
            return false;
        }
        let name = wide(RUN_VALUE);
        let mut ty: DWORD = 0;
        let mut size: DWORD = 0;
        let mut ok = false;
        let r = RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut size,
        );
        if r == 0 && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let r2 = RegQueryValueExW(
                key,
                name.as_ptr(),
                std::ptr::null_mut(),
                &mut ty,
                buf.as_mut_ptr(),
                &mut size,
            );
            if r2 == 0 && size > 2 {
                ok = true;
            }
        }
        RegCloseKey(key);
        ok
    }
}

pub fn autostart_set(enabled: bool, exe_path: &str) -> io::Result<()> {
    unsafe {
        let sub = wide(RUN_KEY);
        let mut key: HKEY = std::ptr::null_mut();
        let r = RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_SET_VALUE, &mut key);
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r));
        }
        let name = wide(RUN_VALUE);
        let res = if enabled {
            let cmd = format!("\"{}\" --tray", exe_path);
            let w = wide(&cmd);
            let bytes = std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 2);
            let r = RegSetValueExW(
                key,
                name.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr(),
                bytes.len() as DWORD,
            );
            if r == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(r))
            }
        } else {
            let r = RegDeleteValueW(key, name.as_ptr());
            if r == 0 || r == 2 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(r))
            }
        };
        RegCloseKey(key);
        res
    }
}

/// 从 exe 提取 32×32 图标并编码为 PNG 字节。
pub fn exe_icon_png(exe_path: &str) -> Option<Vec<u8>> {
    static CO_INIT: Once = Once::new();
    CO_INIT.call_once(|| unsafe {
        let _ = CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED);
    });
    unsafe {
        let path = wide(exe_path);
        let mut shfi: SHFILEINFOW = std::mem::zeroed();
        let r = SHGetFileInfoW(
            path.as_ptr(),
            0,
            &mut shfi as *mut SHFILEINFOW,
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if r == 0 || shfi.hIcon.is_null() {
            return None;
        }
        let hicon = shfi.hIcon;
        let mut result: Option<Vec<u8>> = None;
        let mut info: ICONINFO = std::mem::zeroed();
        if GetIconInfo(hicon, &mut info) != 0 {
            if !info.hbmColor.is_null() {
                let mut bm: BITMAP = std::mem::zeroed();
                if GetObjectW(
                    info.hbmColor as HGDIOBJ,
                    std::mem::size_of::<BITMAP>() as i32,
                    &mut bm as *mut BITMAP as *mut c_void,
                ) != 0
                    && bm.bmWidth > 0
                    && bm.bmHeight > 0
                    && bm.bmWidth <= 256
                    && bm.bmHeight <= 256
                {
                    let w = bm.bmWidth;
                    let h = bm.bmHeight;
                    let mut bmi = BITMAPINFO {
                        bmiHeader: BITMAPINFOHEADER {
                            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                            biWidth: w,
                            biHeight: -h,
                            biPlanes: 1,
                            biBitCount: 32,
                            biCompression: 0,
                            biSizeImage: 0,
                            biXPelsPerMeter: 0,
                            biYPelsPerMeter: 0,
                            biClrUsed: 0,
                            biClrImportant: 0,
                        },
                        bmiColors: [0u8; 16],
                    };
                    let mut pixels = vec![0u8; (w * h * 4) as usize];
                    let hdc = CreateCompatibleDC(std::ptr::null_mut());
                    if !hdc.is_null() {
                        let lines = GetDIBits(
                            hdc,
                            info.hbmColor,
                            0,
                            h as u32,
                            pixels.as_mut_ptr() as *mut c_void,
                            &mut bmi,
                            0,
                        );
                        DeleteDC(hdc);
                        if lines > 0 {
                            let any_alpha = pixels.chunks_exact(4).any(|c| c[3] != 0);
                            let mut rgba = Vec::with_capacity(pixels.len());
                            for c in pixels.chunks_exact(4) {
                                let a = if any_alpha { c[3] } else { 255 };
                                rgba.extend_from_slice(&[c[2], c[1], c[0], a]);
                            }
                            if let Some(img) = image::RgbaImage::from_raw(w as u32, h as u32, rgba) {
                                let mut out = Vec::new();
                                let mut cur = std::io::Cursor::new(&mut out);
                                if image::DynamicImage::ImageRgba8(img)
                                    .write_to(&mut cur, image::ImageFormat::Png)
                                    .is_ok()
                                {
                                    result = Some(out);
                                }
                            }
                        }
                    }
                }
                DeleteObject(info.hbmColor as HGDIOBJ);
            }
            if !info.hbmMask.is_null() {
                DeleteObject(info.hbmMask as HGDIOBJ);
            }
        }
        DestroyIcon(hicon);
        result
    }
}

/// 把 SocketAddr 转成字符串 ip:port（IPv6 带方括号）。
pub fn format_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    }
}

pub fn ipv6_from_bytes(b: &[u8]) -> Option<Ipv6Addr> {
    if b.len() != 16 {
        return None;
    }
    let mut a = [0u8; 16];
    a.copy_from_slice(b);
    Some(Ipv6Addr::from(a))
}

/// 进程是否仍在运行。
pub fn process_alive(pid: u32) -> bool {
    process_create_time(pid).is_some()
}

/// 当前进程是否为管理员（仅用于 CLI 提示；清单已 requireAdministrator）。
pub fn is_elevated() -> bool {
    // 简单方式：尝试以 PROCESS_QUERY_INFORMATION 打开系统关键进程不具代表性，略过；
    // 实际权限由清单保证。
    true
}

/// 进程父链映射表辅助：返回 HashMap<pid, parent_pid>。
pub fn parent_map() -> HashMap<u32, u32> {
    let mut m = HashMap::new();
    for (pid, ppid, _) in process_snapshot() {
        m.insert(pid, ppid);
    }
    m
}
