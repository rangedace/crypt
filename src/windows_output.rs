use std::fs::File;
use std::io;
use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::{
    Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
};

/// Create the plaintext with a protected DACL in the same call that creates its name.
pub fn create_private(path: &Path) -> io::Result<File> {
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // P disables inheritance. OW is the file owner and SY is Local System.
    let sddl: Vec<_> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)\0".encode_utf16().collect();
    let mut descriptor = null_mut();
    // SAFETY: sddl is NUL-terminated and the out pointer lives through the call.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: name and descriptor stay live throughout CreateFileW. CREATE_NEW
    // exclusively creates the file. Sharing deletion allows no-clobber publication.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_DELETE,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    let file = if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: CreateFileW returned a new owned handle, transferred exactly once.
        Ok(unsafe { File::from_raw_handle(handle) })
    };
    // SAFETY: the conversion API allocated this descriptor with LocalAlloc.
    unsafe { LocalFree(descriptor) };
    file
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    #[test]
    fn plaintext_is_exclusive_until_publication() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().canonicalize()?.join("test-output");
        let mut file = create_private(&path)?;
        file.write_all(b"test")?;
        for result in [
            File::open(&path),
            OpenOptions::new().write(true).open(&path),
        ] {
            assert_eq!(
                result.unwrap_err().raw_os_error(),
                Some(ERROR_SHARING_VIOLATION as i32)
            );
        }
        drop(file);
        assert_eq!(
            create_private(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(std::fs::read(path)?, b"test");
        Ok(())
    }
}
