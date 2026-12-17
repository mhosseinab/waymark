use std::{io, os::windows::ffi::OsStrExt, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_CANCELLED, GetLastError},
    System::Com::{
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
    },
    UI::{
        Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::SW_SHOWNORMAL,
    },
};

pub(crate) fn request(window: isize) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let exe: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
    let verb: Vec<_> = "runas".encode_utf16().chain([0]).collect();
    let args: Vec<_> = "--find-owner".encode_utf16().chain([0]).collect();

    // The launcher runs on its own thread so the current window stays responsive.
    unsafe {
        let result = CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        if result < 0 {
            return Err(format!(
                "Could not initialize Windows administrator launch ({result:#x})."
            ));
        }
        let mut launch = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            hwnd: window as _,
            lpVerb: verb.as_ptr(),
            lpFile: exe.as_ptr(),
            lpParameters: args.as_ptr(),
            nShow: SW_SHOWNORMAL,
            ..Default::default()
        };
        let result = ShellExecuteExW(&mut launch);
        let error = if result == 0 { GetLastError() } else { 0 };
        CoUninitialize();
        match error {
            0 if result != 0 => Ok(()),
            ERROR_CANCELLED => Err("Administrator authorization was canceled.".into()),
            0 => Err("Windows did not start an administrator window.".into()),
            code => Err(format!(
                "Could not open an administrator window: {}",
                io::Error::from_raw_os_error(code as i32)
            )),
        }
    }
}
