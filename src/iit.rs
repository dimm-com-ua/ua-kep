//! Optional Unix bridge to the IIT EUSignCP SDK. See native/bridge.cpp.
use crate::{Error, Provider, Result, inspect};
use libloading::Library;
use std::{
    ffi::{CStr, c_char, c_ulong},
    path::Path,
    ptr,
    sync::{Mutex, MutexGuard},
};

static SESSION: Mutex<()> = Mutex::new(());
type Init = unsafe extern "C" fn() -> c_ulong;
type Close = unsafe extern "C" fn();
type ReadKey = unsafe extern "C" fn(*mut u8, c_ulong, *mut c_char) -> c_ulong;
type Sign = unsafe extern "C" fn(*mut u8, c_ulong, *mut *mut u8, *mut c_ulong) -> c_ulong;
type Free = unsafe extern "C" fn(*mut u8);
type Verify = unsafe extern "C" fn(*mut u8, c_ulong, *mut u8, c_ulong) -> c_ulong;

fn status(code: c_ulong) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::Iit(code))
    }
}

fn length(bytes: &[u8]) -> Result<c_ulong> {
    bytes.len().try_into().map_err(|_| Error::Unsupported)
}

/// Owns the process-global SDK session. A second session fails immediately.
pub struct Iit {
    close: Close,
    read_key: ReadKey,
    sign: Sign,
    free: Free,
    verify: Verify,
    loaded: bool,
    _library: Library,
    _guard: MutexGuard<'static, ()>,
}

impl Iit {
    /// # Safety
    /// Use only the trusted bridge built from native/bridge.cpp and compatible SDK
    /// binaries. No other consumer may access the SDK during this session.
    pub unsafe fn open(path: &Path) -> Result<Self> {
        let guard = SESSION.try_lock().map_err(|_| Error::IitBusy)?;
        // Resolve every symbol before initializing the global SDK.
        unsafe {
            let library = Library::new(path)?;
            let init = *library.get::<Init>(b"ua_kep_init")?;
            let close = *library.get::<Close>(b"ua_kep_close")?;
            let read_key = *library.get::<ReadKey>(b"ua_kep_read_key")?;
            let sign = *library.get::<Sign>(b"ua_kep_sign")?;
            let free = *library.get::<Free>(b"ua_kep_free")?;
            let verify = *library.get::<Verify>(b"ua_kep_verify")?;
            status(init())?;
            Ok(Self {
                close,
                read_key,
                sign,
                free,
                verify,
                loaded: false,
                _library: library,
                _guard: guard,
            })
        }
    }

    /// Password includes a single trailing NUL. Clear both buffers after use.
    pub fn load_key(&mut self, key: &mut [u8], password: &mut [u8]) -> Result<()> {
        self.loaded = false;
        CStr::from_bytes_with_nul(password).map_err(|_| Error::Key)?;
        if key.is_empty() {
            return Err(Error::Key);
        }
        // Both mutable buffers remain live for the synchronous call.
        status(unsafe {
            (self.read_key)(key.as_mut_ptr(), length(key)?, password.as_mut_ptr().cast())
        })?;
        self.loaded = true;
        Ok(())
    }
}

impl Drop for Iit {
    fn drop(&mut self) {
        // Close before the library and session guard are dropped.
        unsafe { (self.close)() }
    }
}

impl Provider for Iit {
    fn sign_detached(&self, data: &[u8]) -> Result<Vec<u8>> {
        if !self.loaded {
            return Err(Error::NoKey);
        }
        let mut data = data.to_vec();
        let mut ptr = ptr::null_mut();
        let mut size = 0;
        // The bridge owns the output until ua_kep_free, including on errors.
        let code = unsafe { (self.sign)(data.as_mut_ptr(), length(&data)?, &mut ptr, &mut size) };
        if ptr.is_null() {
            status(code)?;
            return Err(Error::InvalidSignature);
        }
        let result = (|| {
            status(code)?;
            let n = usize::try_from(size).map_err(|_| Error::Unsupported)?;
            if n > isize::MAX as usize {
                return Err(Error::Unsupported);
            }
            // Successful SignData returns exactly n readable bytes.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, n) };
            inspect(bytes)?;
            Ok(bytes.to_vec())
        })();
        unsafe { (self.free)(ptr) };
        result
    }

    fn verify_detached(&self, data: &[u8], signature: &[u8]) -> Result<()> {
        inspect(signature)?;
        let mut data = data.to_vec();
        let mut signature = signature.to_vec();
        // SDK takes mutable buffers and does not retain them.
        status(unsafe {
            (self.verify)(
                data.as_mut_ptr(),
                length(&data)?,
                signature.as_mut_ptr(),
                length(&signature)?,
            )
        })
    }
}
