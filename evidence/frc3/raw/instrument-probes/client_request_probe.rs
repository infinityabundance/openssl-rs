// Throwaway probe #4: verify the amd64 client-request sequence the crate uses
// for RUNNING_ON_VALGRIND, MAKE_MEM_DEFINED/UNDEFINED and CHECK_MEM_IS_DEFINED.

#[inline(never)]
unsafe fn request(req: usize, a: usize, b: usize) -> usize {
    let args: [usize; 6] = [req, a, b, 0, 0, 0];
    let result: usize;
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") 0usize => result,
            out("rdi") _,
            options(nostack),
        );
    }
    result
}

fn main() {
    let running = unsafe { request(0x1001, 0, 0) };
    println!("running_on_valgrind={running}");

    let mut buf = [0u8; 32];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = i as u8;
    }
    let addr = buf.as_mut_ptr() as usize;
    // defined range must check clean
    let d = unsafe { request(0x4D43_0005, addr + 16, 8) };
    println!("defined_check={d} (expect 0)");
    // make undefined, check must be non-zero
    unsafe { request(0x4D43_0001, addr + 16, 8) };
    let u = unsafe { request(0x4D43_0005, addr + 16, 8) };
    println!("undefined_check={u} (expect non-zero)");
    // make defined again, check must be 0
    unsafe { request(0x4D43_0002, addr + 16, 8) };
    let r = unsafe { request(0x4D43_0005, addr + 16, 8) };
    println!("redefined_check={r} (expect 0)");
}
