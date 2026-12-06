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
    fn shim_minted_header_create(
        ctx: *mut c_void,
        header: *mut c_void,
        out_coins: *mut c_void,
        out_mask: *mut u8,
        v_out: u64,
        in_coins: *mut c_void,
        coinbase: u64,
    ) -> c_int;
    fn shim_header_free(header: *mut c_void);

    fn shim_store_size() -> usize;
    fn shim_store_open(store: *mut c_void, seed: *const u8, path: *const std::os::raw::c_char);
    fn shim_store_close(store: *mut c_void);
    fn shim_store_verify(store: *mut c_void) -> c_int;
    fn shim_ucoin_check(store: *mut c_void, coin: *const c_void) -> c_int;
    fn shim_ucoin_add(store: *mut c_void, coin: *const c_void);

    fn shim_coin_offset_u() -> usize;
    fn shim_header_offset_sigma() -> usize;

    fn shim_coin_packed_size() -> usize;
    fn shim_header_packed_size(in_len: c_uint, out_len: c_uint) -> usize;
    fn shim_coin_pack(coin: *const c_void, out: *mut u8, cap: usize) -> c_int;
    fn shim_header_pack(header: *const c_void, out: *mut u8, cap: usize) -> c_int;
    fn shim_coin_unpack(coin: *mut c_void, input: *const u8, len: usize) -> c_int;
    fn shim_coin_fields(coin: *const c_void, out: *mut i64, cap: usize) -> c_int;
    fn shim_header_unpack(header: *mut c_void, input: *const u8, len: usize, in_len: c_uint, out_len: c_uint) -> c_int;
    fn shim_header_verify_trace(
        ctx: *mut c_void,
        header: *mut c_void,
        out: *mut i64,
        cap: usize,
        x0_out: *mut u8,
        x2_out: *mut u8,
    ) -> c_int;
    fn shim_coin_verify_trace(
        ctx: *mut c_void,
        coin: *mut c_void,
        out: *mut i64,
        cap: usize,
        x1_out: *mut u8,
        x2_out: *mut u8,
    ) -> c_int;
    fn shim_ctx_h(ctx: *const c_void, i: c_int, j: c_int, out: *mut i64) -> c_int;
}

/// Byte size of one opaque context blob.
///
/// Exists because the size is a C `sizeof` the Rust side must not hardcode.
///
/// # Postconditions
/// - Returns a non-zero size that is stable for the linked archive.
pub fn ctx_size() -> usize {
    // SAFETY: no arguments, no pointers; it only returns a compile-time constant.
    unsafe { shim_ctx_size() }
}

/// Byte size of one opaque coin record.
///
/// Exists so callers can allocate coin storage without knowing the layout.
///
/// # Postconditions
/// - Returns `sizeof(coin_t)` for the pinned parameters (an in-memory record,
///   not a wire record).
pub fn coin_size() -> usize {
    // SAFETY: no arguments, no pointers; it only returns a compile-time constant.
    unsafe { shim_coin_size() }
}

/// Byte size of one opaque transaction header.
///
/// # Postconditions
/// - Returns the size of `header_t` for the pinned parameters.
pub fn header_size() -> usize {
    // SAFETY: no arguments, no pointers; it only returns a compile-time constant.
    unsafe { shim_header_size() }
}

/// Byte length of one mask row.
///
/// # Postconditions
/// - Returns `sizeof(key)`, i.e. `(LACTX_m - D) * r_BYTES`.
pub fn mask_bytes() -> usize {
    // SAFETY: no arguments, no pointers; it only returns a compile-time constant.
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
/// - Returns 1 if and only if the reference verifier accepts the coin (the C
///   verifiers return 1 for success, unlike `lactx_coin_create` which returns 0).
pub unsafe fn coin_verify(ctx: *mut c_void, coin: *mut c_void) -> c_int {
    shim_coin_verify(ctx, coin)
}

/// Checks that `mask`/`v` open the commitment in `coin`.
///
/// # Postconditions
/// - Returns 1 if and only if the opening matches (1 is success here).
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
/// - Returns 1 on success (1, not 0); the header owns `malloc`ed carry rows and
///   must be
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
/// - Returns 1 if and only if every embedded proof verifies (1 is success).
pub unsafe fn header_verify(ctx: *mut c_void, header: *mut c_void) -> c_int {
    shim_header_verify(ctx, header)
}

/// Creates a minted header (public amounts, one confidential output).
///
/// # Postconditions
/// - Returns the reference's own verdict: 1 on success, 0 for an output above
///   the mint total.
pub unsafe fn minted_header_create(
    ctx: *mut c_void,
    header: *mut c_void,
    out_coins: *mut c_void,
    out_mask: *mut u8,
    v_out: u64,
    in_coins: *mut c_void,
    coinbase: u64,
) -> c_int {
    shim_minted_header_create(ctx, header, out_coins, out_mask, v_out, in_coins, coinbase)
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

/// Byte size of one opaque store blob.
///
/// # Postconditions
/// - Returns `sizeof(store_t)` for the pinned parameters.
pub fn store_size() -> usize {
    // SAFETY: no arguments, no pointers; it only returns a compile-time constant.
    unsafe { shim_store_size() }
}

/// Opens (or creates) the reference store at `path`.
///
/// # Preconditions
/// - `store` points to at least [`store_size`] bytes of aligned storage.
/// - `path` is a NUL-terminated filesystem path; `seed` is 48 bytes.
///
/// # Postconditions
/// - The store holds an sqlite handle and its own context; release it with
///   [`store_close`] or the handle leaks.
pub unsafe fn store_open(store: *mut c_void, seed: *const u8, path: *const std::os::raw::c_char) {
    shim_store_open(store, seed, path)
}

/// Closes a store opened by [`store_open`] and frees its context.
///
/// # Preconditions
/// - `store` came from `store_open` and is not used afterwards.
///
/// # Postconditions
/// - The sqlite handle and the embedded context are released.
pub unsafe fn store_close(store: *mut c_void) {
    shim_store_close(store)
}

/// Runs the aggregate store verification.
///
/// # Postconditions
/// - Returns 1 if and only if the whole store validates.
pub unsafe fn store_verify(store: *mut c_void) -> c_int {
    shim_store_verify(store)
}

/// Reports whether the store already holds this coin.
///
/// # Postconditions
/// - Returns 1 when present, 0 when absent, negative on a null argument.
pub unsafe fn ucoin_check(store: *mut c_void, coin: *const c_void) -> c_int {
    shim_ucoin_check(store, coin)
}

/// Adds a coin to the store's ledger.
///
/// # Postconditions
/// - On return, `ucoin_check` for the same coin reports 1.
pub unsafe fn ucoin_add(store: *mut c_void, coin: *const c_void) {
    shim_ucoin_add(store, coin)
}

/// Byte offset of `coin_t::u` (the commitment component).
///
/// Exists so adversarial tests can corrupt the commitment specifically rather
/// than a random byte.
///
/// # Postconditions
/// - The offset plus `u`'s size is within [`coin_size`].
pub fn coin_offset_u() -> usize {
    // SAFETY: no arguments, no pointers; it only returns an `offsetof` constant.
    unsafe { shim_coin_offset_u() }
}

/// Byte offset of `header_t::sigma` (the balance signature).
///
/// # Postconditions
/// - The offset is within [`header_size`].
pub fn header_offset_sigma() -> usize {
    // SAFETY: no arguments, no pointers; it only returns an `offsetof` constant.
    unsafe { shim_header_offset_sigma() }
}


/// Byte size of one canonically packed coin record.
///
/// Exists so callers allocate the exact buffer the packer writes, derived from
/// the library's constants rather than from a number in this crate.
///
/// # Postconditions
/// - Returns `SEED_BYTES + u + t1 + t2_hints + z + R`.
pub fn coin_packed_size() -> usize {
    // SAFETY: no arguments and no pointers; it only returns a computed constant.
    unsafe { shim_coin_packed_size() }
}

/// Byte size of one canonically packed header for the given shape.
///
/// # Preconditions
/// - `in_len` and `out_len` are the counts the header was created with.
///
/// # Postconditions
/// - The returned size includes the variable carry rows `z0`/`z1`.
pub fn header_packed_size(in_len: usize, out_len: usize) -> usize {
    // SAFETY: no pointers; the shim only reads its two integer arguments.
    unsafe { shim_header_packed_size(in_len as c_uint, out_len as c_uint) }
}

/// Packs a coin into its canonical byte layout.
///
/// # Preconditions
/// - `out` is writable for `cap` bytes, and `cap` is at least
///   [`coin_packed_size`].
///
/// # Postconditions
/// - Returns the number of bytes written, or a negative value on a short buffer.
pub unsafe fn coin_pack(coin: *const c_void, out: *mut u8, cap: usize) -> c_int {
    shim_coin_pack(coin, out, cap)
}

/// Packs a header into its canonical byte layout.
///
/// # Preconditions
/// - `out` is writable for `cap` bytes, and `cap` is at least
///   [`header_packed_size`] for the header's shape.
///
/// # Postconditions
/// - Returns the number of bytes written, or a negative value on a short buffer.
pub unsafe fn header_pack(header: *const c_void, out: *mut u8, cap: usize) -> c_int {
    shim_header_pack(header, out, cap)
}

/// Fills a coin blob from canonical packed bytes.
///
/// # Preconditions
/// - `coin` is writable for [`coin_size`] bytes and `input` holds exactly
///   [`coin_packed_size`] bytes.
///
/// # Postconditions
/// - Returns 0 on success, or a negative value if the length or a pointer is
///   wrong; on failure the blob may be partially written and must not be used.
pub unsafe fn coin_unpack(coin: *mut c_void, input: *const u8, len: usize) -> c_int {
    shim_coin_unpack(coin, input, len)
}

/// Copies a coin's decoded polynomial fields into `out`.
///
/// # Preconditions
/// - `out` is writable for `cap` i64 values; the reference layout needs
///   `(6 + 6 + 6 + 64 + 1) * 256` of them.
///
/// # Postconditions
/// - Returns the number of values written, or a negative value on a short
///   buffer or null pointer.
pub unsafe fn coin_fields(coin: *const c_void, out: *mut i64, cap: usize) -> c_int {
    shim_coin_fields(coin, out, cap)
}

/// Runs the reference verifier and records every intermediate it computes.
///
/// # Preconditions
/// - `out` is writable for 4096 i64 values; `x1_out`/`x2_out` are writable for
///   48 bytes each or null.
///
/// # Postconditions
/// - Returns the C verdict (1 valid, 0 invalid) and fills the trace buffers.
pub unsafe fn coin_verify_trace(
    ctx: *mut c_void,
    coin: *mut c_void,
    out: *mut i64,
    cap: usize,
    x1_out: *mut u8,
    x2_out: *mut u8,
) -> c_int {
    shim_coin_verify_trace(ctx, coin, out, cap, x1_out, x2_out)
}

/// Copies matrix entry `H[i][j]` into a 256-element buffer.
///
/// # Postconditions
/// - Returns 0 on success, negative for a null pointer or out-of-range index.
pub unsafe fn ctx_h(ctx: *const c_void, i: usize, j: usize, out: *mut i64) -> c_int {
    shim_ctx_h(ctx, i as c_int, j as c_int, out)
}

/// Fills a header blob from canonical packed bytes.
///
/// # Preconditions
/// - `input` holds exactly `header_packed_size(in_len, out_len)` bytes.
///
/// # Postconditions
/// - Returns 0 on success; the blob owns heap carry rows that `Drop` releases.
pub unsafe fn header_unpack(
    header: *mut c_void,
    input: *const u8,
    len: usize,
    in_len: usize,
    out_len: usize,
) -> c_int {
    shim_header_unpack(header, input, len, in_len as c_uint, out_len as c_uint)
}

/// Runs the reference header verifier and records its intermediates.
///
/// # Preconditions
/// - `out` is writable for `15 * 256` i64; the challenge buffers are 48 bytes.
///
/// # Postconditions
/// - Returns the reference verdict and fills the trace buffers.
pub unsafe fn header_verify_trace(
    ctx: *mut c_void,
    header: *mut c_void,
    out: *mut i64,
    cap: usize,
    x0_out: *mut u8,
    x2_out: *mut u8,
) -> c_int {
    shim_header_verify_trace(ctx, header, out, cap, x0_out, x2_out)
}
