// FIXTURE Q2 — hand count of unsafe BLOCKS = 4; total lines spanned = 10.
// Definition: an unsafe_expression node (the `unsafe { ... }` block form).
// Lines spanned per block = end_line - start_line + 1 of that node.
// unsafe fn / unsafe impl / unsafe trait are NOT blocks and count 0.

static mut COUNTER: i32 = 0;

fn main() {
    unsafe { COUNTER += 1; }
    let _x = unsafe {
        COUNTER
    };
    unsafe {
        let _y = unsafe { COUNTER };
        COUNTER += 1;
        let _z = COUNTER;
    }
    // Adversarial — all must count 0 blocks:
    // unsafe { COUNTER = 9; } in a comment
    let _s = "unsafe { not a block }";
}

unsafe fn dangerous() {}
struct S;
unsafe impl Send for S {}
unsafe trait T {}
