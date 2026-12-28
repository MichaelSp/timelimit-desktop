#[cfg(not(windows))]
fn main() {
    eprintln!("Windows service only");
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::c_void,
        ptr,
        sync::atomic::{AtomicBool, Ordering},
        thread,
        time::Duration,
    };
    use timelimit_windows_service::{handle_frame, MAX_FRAME};
    type Handle = *mut c_void;
    type Dword = u32;
    const INVALID: Handle = -1isize as Handle;
    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x10;
    const STOPPED: u32 = 1;
    const START_PENDING: u32 = 2;
    const STOP_PENDING: u32 = 3;
    const RUNNING: u32 = 4;
    static STOP: AtomicBool = AtomicBool::new(false);
    #[repr(C)]
    struct Status {
        kind: u32,
        state: u32,
        accepted: u32,
        exit: u32,
        specific: u32,
        checkpoint: u32,
        hint: u32,
    }
    #[repr(C)]
    struct ServiceEntry {
        name: *mut u16,
        main: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: Handle,
        inherit: i32,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn StartServiceCtrlDispatcherW(table: *const ServiceEntry) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            name: *const u16,
            handler: Option<unsafe extern "system" fn(u32, u32, Handle, Handle) -> u32>,
            context: Handle,
        ) -> Handle;
        fn SetServiceStatus(handle: Handle, status: *const Status) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text: *const u16,
            revision: u32,
            descriptor: *mut Handle,
            size: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open: u32,
            mode: u32,
            instances: u32,
            out_size: u32,
            in_size: u32,
            timeout: u32,
            security: *const SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(pipe: Handle, overlapped: Handle) -> i32;
        fn DisconnectNamedPipe(pipe: Handle) -> i32;
        fn ReadFile(
            file: Handle,
            buffer: *mut c_void,
            count: u32,
            read: *mut u32,
            overlapped: Handle,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buffer: *const c_void,
            count: u32,
            written: *mut u32,
            overlapped: Handle,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(handle: Handle) -> Handle;
        fn GetLastError() -> u32;
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }
    unsafe fn status(h: Handle, state: u32, exit: u32) {
        let s = Status {
            kind: SERVICE_WIN32_OWN_PROCESS,
            state,
            accepted: if state == RUNNING { 1 | 4 } else { 0 },
            exit,
            specific: 0,
            checkpoint: 0,
            hint: if state == START_PENDING || state == STOP_PENDING {
                5000
            } else {
                0
            },
        };
        SetServiceStatus(h, &s);
    }
    unsafe extern "system" fn control(code: u32, _: u32, _: Handle, _: Handle) -> u32 {
        match code {
            1 | 5 => {
                STOP.store(true, Ordering::SeqCst);
                0
            }
            4 => 0,
            _ => 120,
        }
    }
    unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
        let h = RegisterServiceCtrlHandlerExW(
            wide("TimeLimitDesktop").as_ptr(),
            Some(control),
            ptr::null_mut(),
        );
        if h.is_null() {
            return;
        }
        status(h, START_PENDING, 0);
        // Protected DACL: LocalSystem alone. This is intentionally not a user observer endpoint.
        let mut sd = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide("D:P(A;;GA;;;SY)").as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        ) == 0
        {
            status(h, STOPPED, 1);
            return;
        }
        let sa = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: sd,
            inherit: 0,
        };
        // FIRST_PIPE_INSTANCE prevents silently attaching to a pre-created endpoint. Reject remote clients.
        let pipe = CreateNamedPipeW(
            wide(r"\\.\pipe\TimeLimitDesktop.Observer.v1").as_ptr(),
            0x00000003 | 0x00080000,
            0x00000004 | 0x00000002 | 0x00000001 | 0x00000008,
            1,
            (MAX_FRAME + 4) as u32,
            (MAX_FRAME + 4) as u32,
            0,
            &sa,
        );
        LocalFree(sd);
        if pipe == INVALID {
            status(h, STOPPED, 1);
            return;
        }
        status(h, RUNNING, 0);
        while !STOP.load(Ordering::SeqCst) {
            let connected = ConnectNamedPipe(pipe, ptr::null_mut()) != 0 || GetLastError() == 535;
            if connected {
                // Nonblocking message pipe. One message is one complete frame; incomplete messages are discarded.
                let mut buf = [0u8; MAX_FRAME + 4];
                let mut n = 0;
                if ReadFile(
                    pipe,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut n,
                    ptr::null_mut(),
                ) != 0
                {
                    if let Ok(reply) = handle_frame(&buf[..n as usize]) {
                        let mut out = (reply.len() as u32).to_le_bytes().to_vec();
                        out.extend_from_slice(reply);
                        let mut written = 0;
                        WriteFile(
                            pipe,
                            out.as_ptr().cast(),
                            out.len() as u32,
                            &mut written,
                            ptr::null_mut(),
                        );
                    }
                }
                DisconnectNamedPipe(pipe);
            }
            thread::sleep(Duration::from_millis(50));
        }
        status(h, STOP_PENDING, 0);
        CloseHandle(pipe);
        status(h, STOPPED, 0);
    }
    pub fn run() -> Result<(), ()> {
        unsafe {
            let mut name = wide("TimeLimitDesktop");
            let table = [
                ServiceEntry {
                    name: name.as_mut_ptr(),
                    main: Some(service_main),
                },
                ServiceEntry {
                    name: ptr::null_mut(),
                    main: None,
                },
            ];
            if StartServiceCtrlDispatcherW(table.as_ptr()) == 0 {
                Err(())
            } else {
                Ok(())
            }
        }
    }
}
#[cfg(windows)]
fn main() {
    if windows::run().is_err() {
        std::process::exit(1);
    }
}
