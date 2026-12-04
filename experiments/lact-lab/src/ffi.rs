//! Raw `extern "C"` declarations for the bounds shim in `csrc/shim.c`.
//!
//! Exists to keep every `unsafe` declaration in one file, so the safe layer in
//! `lib.rs` can be read without FFI noise and so the set of foreign functions
//! can be audited at a glance. No struct layout is declared here: all LACT+
//! types are opaque blobs whose size the shim reports at run time.
//!
//! # Preconditions
//! - The archive produced by `build.rs` is linked, which is guaranteed by the
//!   build script itself.
//!
//! # Postconditions
//! - Every wrapper in this module returns the shim's `int` result verbatim and
//!   performs no allocation, so an error return never leaks memory.

use std::os::raw::{c_int, c_uint, c_void};

extern "C" {
    fn shim_ctx_size() -> usize;
    fn shim_coin_size() -> usize;
    fn shim_header_size() -> usize;
    fn shim_mask_bytes() -> usize;

    fn shim_ctx_init(ctx: *mut c_void, seed: *const u8) -> c_int;
    fn shim_ctx_free(ctx: *mut c_void);

    fn shim_coin_create(ctx: *mut c_void, coin: *mut c_void, mask: *mut u8, v: u64) -> c_int;
    fn shim_coin_verify(ctx: *mut c_void, coin: *mut c_void) -> c_int;
    fn shim_coin_open(ctx: *mut c_void, coin: *mut c_void, mask: *const u8, v: u64) -> c_int;

    fn shim_header_create(
        ctx: *mut c_void,
        header: *mut c_void,
        out_len: c_uint,
        out_coins: *mut c_void,
        out_masks: *const u8,
        v_out: *const u64,
        in_len: c_uint,
        in_coins: *mut c_void,
        in_masks: *const u8,
        v_in: *const u64,
    ) -> c_int;
    fn shim_header_verify(ctx: *mut c_void, header: *mut c_void) -> c_int;
    fn shim_header_free(header: *mut c_void);
}

/// Byte size of one opaque context blob.
///
/// Exists because the size is a C `sizeof` the Rust side must not hardcode.
///
/// # Postconditions
/// - Returns a non-zero size that is stable for the linked archive.
pub fn ctx_size() -> usize {
    unsafe { shim_ctx_size() }
}

/// Byte size of one opaque coin record.
///
/// Exists so callers can allocate coin storage without knowing the layout.
///
/// # Postconditions
/// - Returns the pinned size (29,035 bytes for the default parameters).
pub fn coin_size() -> usize {
    unsafe { shim_coin_size() }
}

/// Byte size of one opaque transaction header.
///
/// # Postconditions
/// - Returns the size of `header_t` for the pinned parameters.
pub fn header_size() -> usize {
    unsafe { shim_header_size() }
}

/// Byte length of one mask row.
///
/// # Postconditions
/// - Returns `r_BYTES` (32 for the published parameters).
pub fn mask_bytes() -> usize {
    unsafe { shim_mask_bytes() }
}

/// Initialises a context from a 48-byte seed.
///
/// # Preconditions
/// - `ctx` points to at least [`ctx_size`] bytes of 8-byte aligned storage.
/// - `seed` points to 48 readable bytes.
///
/// # Postconditions
/// - Returns 0 on success; the context holds OpenSSL allocations owned by C and
///   must be released with [`ctx_free`].
pub unsafe fn ctx_init(ctx: *mut c_void, seed: *const u8) -> c_int {
    shim_ctx_init(ctx, seed)
}

/// Releases a context previously initialised by [`ctx_init`].
///
/// # Preconditions
/// - `ctx` came from a successful `ctx_init` and is not used afterwards.
///
/// # Postconditions
/// - All C-side allocations inside the context are freed.
pub unsafe fn ctx_free(ctx: *mut c_void) {
    shim_ctx_free(ctx)
}

/// Creates a coin committing to `v`, writing its opening key into `mask`.
///
/// # Preconditions
/// - `mask` is writable for `mask_bytes()` bytes; its contents are ignored.
///
/// # Postconditions
/// - On success the coin verifies and `mask` holds the opening for `v`.
pub unsafe fn coin_create(
    ctx: *mut c_void,
    coin: *mut c_void,
    mask: *mut u8,
    v: u64,
) -> c_int {
    shim_coin_create(ctx, coin, mask, v)
}

/// Verifies a coin's commitment and embedded range proof.
///
/// # Postconditions
/// - Returns 0 if and only if the reference verifier accepts the coin.
pub unsafe fn coin_verify(ctx: *mut c_void, coin: *mut c_void) -> c_int {
    shim_coin_verify(ctx, coin)
}

/// Checks that `mask`/`v` open the commitment in `coin`.
///
/// # Postconditions
/// - Returns 0 if and only if the opening matches.
pub unsafe fn coin_open(
    ctx: *mut c_void,
    coin: *mut c_void,
    mask: *const u8,
    v: u64,
) -> c_int {
    shim_coin_open(ctx, coin, mask, v)
}

/// Builds a header (carry, balance and activity proofs) over the given coins.
///
/// # Preconditions
/// - `out_coins`/`in_coins` point to contiguous arrays of `out_len`/`in_len`
///   coin records, each [`coin_size`] bytes.
/// - `out_masks`/`in_masks` each hold `count * mask_bytes()` bytes.
/// - `v_out`/`v_in` each hold `count` values.
///
/// # Postconditions
/// - Returns 0 on success; the header owns `malloc`ed carry rows and must be
///   released with [`header_free`].
pub unsafe fn header_create(
    ctx: *mut c_void,
    header: *mut c_void,
    out_len: c_uint,
    out_coins: *mut c_void,
    out_masks: *const u8,
    v_out: *const u64,
    in_len: c_uint,
    in_coins: *mut c_void,
    in_masks: *const u8,
    v_in: *const u64,
) -> c_int {
    shim_header_create(
        ctx, header, out_len, out_coins, out_masks, v_out, in_len, in_coins, in_masks, v_in,
    )
}

/// Verifies a header's carry, balance and activity proofs.
///
/// # Postconditions
/// - Returns 0 if and only if every embedded proof verifies.
pub unsafe fn header_verify(ctx: *mut c_void, header: *mut c_void) -> c_int {
    shim_header_verify(ctx, header)
}

/// Frees the carry rows owned by a header.
///
/// # Preconditions
/// - `header` came from a successful `header_create`.
///
/// # Postconditions
/// - The `z0`/`z1` allocations are freed exactly once.
pub unsafe fn header_free(header: *mut c_void) {
    shim_header_free(header)
}
