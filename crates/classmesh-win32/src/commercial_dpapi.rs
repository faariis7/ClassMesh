//! Explicitly synthetic CurrentUser DPAPI adapter. Not a rollback-resistant
//! anchor, authenticated Service identity, or a production persistence store.
use std::{io, ptr, slice};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::{Zeroize, Zeroizing};

const MAX_PLAIN: usize = 65_536;
const MAX_CIPHER: usize = 98_304;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid synthetic checkpoint")
}
fn entropy(scope: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    if scope.is_empty()
        || scope.len() > 64
        || !scope.as_bytes()[0].is_ascii_lowercase()
        || !scope
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(invalid());
    }
    let mut value = Zeroizing::new(b"ClassMesh:commercial:testing:dpapi:v1\0".to_vec());
    value.extend_from_slice(scope.as_bytes());
    Ok(value)
}
fn blob(bytes: &mut [u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_mut_ptr(),
    }
}
struct Output(CRYPT_INTEGER_BLOB);
impl Drop for Output {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: successful DPAPI supplies a LocalAlloc-owned buffer of
            // cbData bytes. Own it once, erase before freeing with LocalFree.
            unsafe {
                slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}
fn transform(scope: &str, bytes: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let (input_max, output_max) = if protect {
        (MAX_PLAIN, MAX_CIPHER)
    } else {
        (MAX_CIPHER, MAX_PLAIN)
    };
    if bytes.is_empty() || bytes.len() > input_max {
        return Err(invalid());
    }
    let mut input = Zeroizing::new(bytes.to_vec());
    let mut context = entropy(scope)?;
    let input = blob(&mut input);
    let context = blob(&mut context);
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input/context point to retained mutable allocations of exact
    // lengths; output is initialized. No prompt or machine-wide protection.
    // DPAPI allocates output with LocalAlloc on successful calls.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                ptr::null(),
                &context,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &context,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let output = Output(output);
    if output.0.pbData.is_null() || output.0.cbData == 0 || output.0.cbData as usize > output_max {
        return Err(invalid());
    }
    // SAFETY: successful DPAPI's owned output is non-null and exact-length;
    // copy within the bound before its owner zeroizes and frees it.
    let result =
        unsafe { slice::from_raw_parts(output.0.pbData, output.0.cbData as usize).to_vec() };
    Ok(Zeroizing::new(result))
}
/// CurrentUser protection, fixed testing-only entropy domain + device scope.
/// Requires a separate independently protected reference to reject rollback.
pub fn protect_test_checkpoint(scope: &str, plain: &[u8]) -> io::Result<Vec<u8>> {
    transform(scope, plain, true).map(|value| value.to_vec())
}
/// Decrypt a bounded synthetic checkpoint; caller still verifies exact trusted
/// generation/digest and semantics. No fallback or durable anchor provided.
pub fn unprotect_test_checkpoint(scope: &str, cipher: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    transform(scope, cipher, false)
}
