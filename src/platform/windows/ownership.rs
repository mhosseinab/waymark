use crate::ownership::{Owner, Report};
use std::{fs::Metadata, os::windows::ffi::OsStrExt, path::Path, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS},
    System::RestartManager::*,
};

struct Session(u32);

impl Drop for Session {
    fn drop(&mut self) {
        // Only release the query session. Do not stop or restart its owners.
        unsafe { RmEndSession(self.0) };
    }
}

fn check(code: u32) -> Result<(), String> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "Windows Restart Manager: {}",
            std::io::Error::from_raw_os_error(code as i32)
        ))
    }
}

pub(crate) fn file_owners(path: &Path, _file: &Metadata) -> Result<Report, String> {
    let file: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut handle = 0;
    let mut key = [0; CCH_RM_SESSION_KEY as usize + 1];
    // Arguments are borrowed only for the duration of each synchronous call.
    check(unsafe { RmStartSession(&mut handle, 0, key.as_mut_ptr()) })?;
    let session = Session(handle);
    check(unsafe {
        RmRegisterResources(session.0, 1, &file.as_ptr(), 0, ptr::null(), 0, ptr::null())
    })?;
    let mut records: Vec<RM_PROCESS_INFO> = Vec::new();
    for _ in 0..4 {
        let mut needed = 0;
        let mut count = records.len() as u32;
        let mut reasons = 0;
        let buffer = if records.is_empty() {
            ptr::null_mut()
        } else {
            records.as_mut_ptr()
        };
        let code = unsafe { RmGetList(session.0, &mut needed, &mut count, buffer, &mut reasons) };
        if code == ERROR_MORE_DATA && needed <= 65_536 {
            records.resize(needed as usize, RM_PROCESS_INFO::default());
            continue;
        }
        check(code)?;
        records.truncate(count as usize);
        let owners = records
            .into_iter()
            .map(|record| {
                let name = record
                    .strAppName
                    .split(|&unit| unit == 0)
                    .next()
                    .unwrap_or_default();
                Owner {
                    pid: record.Process.dwProcessId,
                    name: if name.is_empty() {
                        "Unknown process".into()
                    } else {
                        String::from_utf16_lossy(name)
                    },
                    endpoint: String::new(),
                }
            })
            .collect();
        let mut scope =
            "Windows Restart Manager · applications and services reported for this file".to_owned();
        if reasons & (RmRebootReasonPermissionDenied | RmRebootReasonSessionMismatch) as u32 != 0 {
            scope.push_str(" · permissions or session boundaries limit visibility");
        }
        return Ok(Report { owners, scope });
    }
    Err("Windows Restart Manager could not get a stable process list. Try the lookup again.".into())
}
