#![cfg(target_os = "macos")]

use std::ffi::{c_char, c_void, CStr, CString};
use std::net::{IpAddr, SocketAddr};

use rfor::ne_macos::{
    self, AppIdentity, CloseMode, PushResult, TcpCloseCallback, TcpFlowHandle, TcpReadCallback,
    TcpWriteCallback, UdpCloseCallback, UdpFlowHandle, UdpRecvCallback,
};

unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok()
}

unsafe fn write_err(err_buf: *mut c_char, err_buf_len: usize, msg: &str) {
    if err_buf.is_null() || err_buf_len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let n = bytes.len().min(err_buf_len - 1);
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf as *mut u8, n);
    *err_buf.add(n) = 0;
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_set_geo_dirs(dirs_newline_sep_utf8: *const c_char) {
    let dirs = cstr_to_str(dirs_newline_sep_utf8)
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(std::path::PathBuf::from)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    ne_macos::set_geo_search_dirs(dirs);
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_start(
    yaml_utf8: *const c_char,
    log_path_utf8: *const c_char,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    let Some(yaml) = cstr_to_str(yaml_utf8) else {
        write_err(err_buf, err_buf_len, "yaml_utf8 is null or invalid UTF-8");
        return -1;
    };
    let log_path = cstr_to_str(log_path_utf8).filter(|s| !s.is_empty());
    match ne_macos::start(yaml, log_path) {
        Ok(()) => 0,
        Err(err) => {
            write_err(err_buf, err_buf_len, &format!("{err:#}"));
            -1
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_reload_yaml(
    yaml_utf8: *const c_char,
    err_buf: *mut c_char,
    err_buf_len: usize,
) -> i32 {
    let Some(yaml) = cstr_to_str(yaml_utf8) else {
        write_err(err_buf, err_buf_len, "yaml_utf8 is null or invalid UTF-8");
        return -1;
    };
    match ne_macos::reload_yaml(yaml) {
        Ok(()) => 0,
        Err(err) => {
            write_err(err_buf, err_buf_len, &format!("{err:#}"));
            -1
        }
    }
}

#[no_mangle]
pub extern "C" fn rfor_ne_clear_traffic() {
    ne_macos::clear_traffic();
}

#[no_mangle]
pub extern "C" fn rfor_ne_traffic_json() -> *mut c_char {
    let json = ne_macos::traffic_snapshot_json();
    match CString::new(json) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn rfor_ne_logs_tail() -> *mut c_char {
    let text = ne_macos::logs_tail();
    match CString::new(text) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn rfor_ne_clear_logs() {
    ne_macos::clear_logs();
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_clear_logs_at(log_path_utf8: *const c_char) {
    let log_path = cstr_to_str(log_path_utf8).filter(|s| !s.is_empty());
    ne_macos::clear_logs_at(log_path);
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_log_error(
    log_path_utf8: *const c_char,
    msg_utf8: *const c_char,
) {
    let log_path = cstr_to_str(log_path_utf8).filter(|s| !s.is_empty());
    if let Some(msg) = cstr_to_str(msg_utf8) {
        ne_macos::log_provider_error(log_path, msg);
    }
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[no_mangle]
pub extern "C" fn rfor_ne_stop() {
    ne_macos::stop();
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_should_intercept_tcp(
    dst_ip: *const c_char,
    dst_port: u16,
    signing_id: *const c_char,
    exe_path: *const c_char,
) -> bool {
    let Some(ip_str) = cstr_to_str(dst_ip) else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    let sig = cstr_to_str(signing_id).filter(|s| !s.is_empty());
    let exe = cstr_to_str(exe_path).filter(|s| !s.is_empty());
    let identity = AppIdentity::from_raw(sig, exe);
    ne_macos::should_intercept_tcp(ip, dst_port, &identity)
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_should_intercept_udp_flow(
    signing_id: *const c_char,
    exe_path: *const c_char,
) -> bool {
    let sig = cstr_to_str(signing_id).filter(|s| !s.is_empty());
    let exe = cstr_to_str(exe_path).filter(|s| !s.is_empty());
    let identity = AppIdentity::from_raw(sig, exe);
    ne_macos::should_intercept_udp_flow(&identity)
}

#[no_mangle]
pub extern "C" fn rfor_ne_udp_enabled() -> bool {
    ne_macos::udp_enabled()
}

#[no_mangle]
pub extern "C" fn rfor_ne_excluded_cidrs_alloc() -> *mut c_char {
    let joined = ne_macos::excluded_cidrs().join("\n");
    match CString::new(joined) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_tcp_open(
    src_ip: *const c_char,
    src_port: u16,
    dst_ip: *const c_char,
    dst_port: u16,
    remote_hostname: *const c_char,
    signing_id: *const c_char,
    exe_path: *const c_char,
    ctx: *mut c_void,
    write_cb: TcpWriteCallback,
    read_cb: TcpReadCallback,
    close_cb: TcpCloseCallback,
) -> u64 {
    let Some(src) = cstr_to_str(src_ip).and_then(|s| s.parse::<IpAddr>().ok()) else {
        return 0;
    };
    let Some(dst) = cstr_to_str(dst_ip).and_then(|s| s.parse::<IpAddr>().ok()) else {
        return 0;
    };
    let hostname = cstr_to_str(remote_hostname)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let sig = cstr_to_str(signing_id).filter(|s| !s.is_empty());
    let exe = cstr_to_str(exe_path).filter(|s| !s.is_empty());
    let identity = AppIdentity::from_raw(sig, exe);
    ne_macos::tcp_open(
        SocketAddr::new(src, src_port),
        SocketAddr::new(dst, dst_port),
        hostname,
        identity,
        ctx,
        write_cb,
        read_cb,
        close_cb,
    )
    .map(|h| h.0)
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_tcp_push(handle: u64, data: *const u8, len: usize) -> i32 {
    if data.is_null() || len == 0 {
        return PushResult::Ok as i32;
    }
    let slice = std::slice::from_raw_parts(data, len);
    ne_macos::tcp_push(TcpFlowHandle(handle), slice) as i32
}

#[no_mangle]
pub extern "C" fn rfor_ne_tcp_write_done(handle: u64) {
    ne_macos::tcp_write_done(TcpFlowHandle(handle));
}

#[no_mangle]
pub extern "C" fn rfor_ne_tcp_close(handle: u64, abort: bool) {
    let mode = if abort {
        CloseMode::Abort
    } else {
        CloseMode::HalfClose
    };
    ne_macos::tcp_close(TcpFlowHandle(handle), mode);
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_udp_open(
    src_ip: *const c_char,
    src_port: u16,
    signing_id: *const c_char,
    exe_path: *const c_char,
    ctx: *mut c_void,
    recv_cb: UdpRecvCallback,
    close_cb: UdpCloseCallback,
) -> u64 {
    let Some(src) = cstr_to_str(src_ip).and_then(|s| s.parse::<IpAddr>().ok()) else {
        return 0;
    };
    let sig = cstr_to_str(signing_id).filter(|s| !s.is_empty());
    let exe = cstr_to_str(exe_path).filter(|s| !s.is_empty());
    let identity = AppIdentity::from_raw(sig, exe);
    ne_macos::udp_open(
        SocketAddr::new(src, src_port),
        identity,
        ctx,
        recv_cb,
        close_cb,
    )
    .map(|h| h.0)
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn rfor_ne_udp_send(
    handle: u64,
    dst_ip: *const c_char,
    dst_port: u16,
    data: *const u8,
    len: usize,
) -> i32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let Some(dst) = cstr_to_str(dst_ip).and_then(|s| s.parse::<IpAddr>().ok()) else {
        return -1;
    };
    let slice = std::slice::from_raw_parts(data, len);
    match ne_macos::udp_send(UdpFlowHandle(handle), SocketAddr::new(dst, dst_port), slice) {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn rfor_ne_udp_write_done(handle: u64) {
    ne_macos::udp_write_done(UdpFlowHandle(handle));
}

#[no_mangle]
pub extern "C" fn rfor_ne_udp_close(handle: u64) {
    ne_macos::udp_close(UdpFlowHandle(handle));
}
