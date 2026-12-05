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
fn validated_output_length(nonnull: bool, reported: u32, maximum: usize) -> io::Result<usize> {
    let length = reported as usize;
    if !nonnull || length == 0 || length > maximum {
        return Err(invalid());
    }
    Ok(length)
}
struct Output {
    pointer: std::ptr::NonNull<u8>,
    length: usize,
}
impl Drop for Output {
    fn drop(&mut self) {
        // SAFETY: only a validated successful DPAPI allocation is owned;
        // the stored length has already been bounded before any slice.
        unsafe {
            slice::from_raw_parts_mut(self.pointer.as_ptr(), self.length).zeroize();
            LocalFree(self.pointer.as_ptr().cast());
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
    let length = match validated_output_length(!output.pbData.is_null(), output.cbData, output_max)
    {
        Ok(length) => length,
        Err(error) => {
            // SAFETY: the successful API call owns a LocalAlloc pointer if
            // non-null. Rejected metadata must never form a slice.
            if !output.pbData.is_null() {
                unsafe {
                    LocalFree(output.pbData.cast());
                }
            }
            return Err(error);
        }
    };
    let output = Output {
        pointer: std::ptr::NonNull::new(output.pbData).ok_or_else(invalid)?,
        length,
    };
    // SAFETY: validated successful output, exact bounded allocation.
    let result = unsafe { slice::from_raw_parts(output.pointer.as_ptr(), output.length).to_vec() };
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

/// Native testing-only composition using exact committed ciphertext and
/// the fixed CurrentUser DPAPI decoder. All independent reference, retained
/// grant/time, boot and expected identity provenance requirements of the
/// portable lab still apply. Not a persistent store or Service identity.
pub fn evaluate_test_dpapi_session(
    local: classmesh_security::commercial_session_veto::LocalDecision,
    intent: classmesh_security::commercial_session_veto::SessionIntent,
    evidence: classmesh_security::commercial_committed_session::TestCommittedSession<'_>,
) -> classmesh_security::commercial_session_veto::LocalDecision {
    classmesh_security::commercial_committed_session::evaluate_test_committed_session_with_decoder(
        local,
        intent,
        evidence,
        |scope, ciphertext| unprotect_test_checkpoint(scope, ciphertext).ok(),
    )
}

/// Native synthetic coherent-state recovery. The independently retained
/// reference commits the complete encrypted grant/time record; the caller
/// still establishes reference provenance, identity and OS boot/tick trust.
pub fn evaluate_test_dpapi_retained_session(
    local: classmesh_security::commercial_session_veto::LocalDecision,
    intent: classmesh_security::commercial_session_veto::SessionIntent,
    evidence: classmesh_security::commercial_retained_state::TestRetainedSession<'_>,
) -> classmesh_security::commercial_session_veto::LocalDecision {
    classmesh_security::commercial_retained_state::evaluate_test_retained_session(
        local,
        intent,
        evidence,
        |scope, ciphertext| unprotect_test_checkpoint(scope, ciphertext).ok(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejected_output_metadata_never_yields_a_slice_length() {
        assert_eq!(
            validated_output_length(true, 65_536, 65_536).unwrap(),
            65_536
        );
        assert!(validated_output_length(false, 1, MAX_PLAIN).is_err());
        assert!(validated_output_length(true, 0, MAX_PLAIN).is_err());
        assert!(validated_output_length(true, 65_537, MAX_PLAIN).is_err());
        assert!(validated_output_length(true, u32::MAX, MAX_PLAIN).is_err());
    }
}
