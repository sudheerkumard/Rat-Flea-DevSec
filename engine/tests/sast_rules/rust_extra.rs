fn demo(v: &[u8], i: usize, p: *const u8, n: usize) {
    unsafe {
        // ruleid: ratflea.rust.unchecked-index
        let _a = v.get_unchecked(i);
        // ruleid: ratflea.rust.raw-slice-from-parts
        let _b = std::slice::from_raw_parts(p, n);
        // ruleid: ratflea.rust.transmute
        let _c: u32 = std::mem::transmute([1u8, 2, 3, 4]);
        // ruleid: ratflea.rust.uninitialised-memory
        let _d: u32 = std::mem::uninitialized();
    }
    // ok: ratflea.rust.unchecked-index
    let _e = v.get(i);
    // ok: ratflea.rust.transmute
    let _f = u32::from_le_bytes([1, 2, 3, 4]);
}
