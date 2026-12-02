//! C ABI for hosts without wasm-bindgen (the Cloudflare Worker).
//!
//! Call sequence: `ft_alloc` for the op and input buffers, write the UTF-8
//! bytes, call `ft_call`, read `u32` length (little endian) + bytes at the
//! returned pointer, then `ft_free` all three buffers.

#[unsafe(no_mangle)]
pub extern "C" fn ft_alloc(len: usize) -> *mut u8 {
    let mut buffer = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr
}

/// # Safety
/// `ptr` must come from `ft_alloc` (or `ft_call`) with the same `capacity`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_free(ptr: *mut u8, capacity: usize) {
    if !ptr.is_null() {
        drop(unsafe { Vec::from_raw_parts(ptr, 0, capacity.max(1)) });
    }
}

/// Returns a buffer `[len: u32 LE][payload]` whose capacity is `len + 4`.
///
/// # Safety
/// Both pointers must reference initialized UTF-8 buffers of the given length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ft_call(op_ptr: *const u8, op_len: usize, in_ptr: *const u8, in_len: usize) -> *mut u8 {
    let op = unsafe { std::slice::from_raw_parts(op_ptr, op_len) };
    let input = unsafe { std::slice::from_raw_parts(in_ptr, in_len) };
    let output = match (std::str::from_utf8(op), std::str::from_utf8(input)) {
        (Ok(op), Ok(input)) => crate::dispatch(op, input),
        _ => r#"{"error":"input is not valid UTF-8"}"#.to_string(),
    };
    let mut buffer = Vec::with_capacity(output.len() + 4);
    buffer.extend_from_slice(&(output.len() as u32).to_le_bytes());
    buffer.extend_from_slice(output.as_bytes());
    buffer.shrink_to_fit();
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr
}
