// SPDX-License-Identifier: GPL-2.0-only
//! From a Windows program into a function of Linux' Vulkan driver.
//!
//! Vulkan's structures are the same for 64-bit programs of both systems. Only the way differs in which a function gets its
//! arguments, and that needs no knowledge of the function: nearly all arguments are integers or pointers, none has more than
//! eight bytes, and what is behind the last one does no harm.

use crate::runtime::{MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE};
use crate::runtime::{REST, SudGuard, mmap, pause_point};
use core::ptr;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// `vkCmdTraceRaysNV` has the most.
const ARGUMENTS: usize = 15;
const STUB: usize = 128;
const ARENA: usize = 0x1_0000;
const NO_CALLBACKS: u32 = u32::MAX;

struct Stubs {
    known: HashMap<(usize, u32), usize>,
    free: usize,
    end: usize,
}

static STUBS: Mutex<Option<Stubs>> = Mutex::new(None);

/// Where a function has its `VkAllocationCallbacks`. They are functions of Windows, which the driver cannot call. It may do
/// without them.
fn callbacks_at(name: &str) -> u32 {
    match name {
        "vkRegisterCustomBorderColorEXT" => NO_CALLBACKS,
        "vkDestroyInstance" | "vkDestroyDevice" | "vkCreateDeferredOperationKHR" => 1,
        "vkCreateDisplayModeKHR"
        | "vkCreateSharedSwapchainsKHR"
        | "vkRegisterDisplayEventEXT"
        | "vkCreateShadersEXT" => 3,
        "vkCreateGraphicsPipelines"
        | "vkCreateComputePipelines"
        | "vkCreateRayTracingPipelinesNV"
        | "vkCreateExecutionGraphPipelinesAMDX" => 4,
        "vkCreateRayTracingPipelinesKHR" | "vkCreateDataGraphPipelinesARM" => 5,
        "vkReleaseCapturedPipelineDataKHR" | "vkAllocateMemory" | "vkFreeMemory" => 2,
        _ if ["vkCreate", "vkDestroy", "vkRegister"]
            .iter()
            .any(|start| name.starts_with(start)) =>
        {
            2
        }
        _ => NO_CALLBACKS,
    }
}

/// What a Windows program calls instead of the function `name` of the driver, which is at `host`
pub fn for_windows(host: usize, name: &str) -> usize {
    if host == 0 {
        return 0;
    }
    let forward: Forward = match name {
        "vkCmdSetLineWidth"
        | "vkCmdSetExtraPrimitiveOverestimationSizeEXT"
        | "vkCmdSetDepthBias"
        | "vkCmdSetDepthBounds" => forward_floats,
        "vkSetDeviceMemoryPriorityEXT" => forward_priority,
        "vkWaitForFences" => forward_wait::<4>,
        "vkWaitSemaphores" | "vkWaitSemaphoresKHR" => forward_wait::<2>,
        _ => forward_integers,
    };
    stub(host, forward, callbacks_at(name))
}

type Forward = unsafe extern "win64" fn(*mut [u64; ARGUMENTS], usize, u32) -> u64;

/// The code puts the first four arguments beside the others, where they have room, and calls `forward(all, host, callbacks)`.
fn stub(host: usize, forward: Forward, callbacks: u32) -> usize {
    let mut guard = STUBS.lock().unwrap_or_else(|e| e.into_inner());
    let stubs = guard.get_or_insert_with(|| Stubs {
        known: HashMap::new(),
        free: 0,
        end: 0,
    });
    if let Some(&at) = stubs.known.get(&(host, callbacks)) {
        return at;
    }
    if stubs.free == stubs.end {
        let protection = PROT_READ | PROT_WRITE | PROT_EXEC;
        let flags = MAP_PRIVATE | MAP_ANONYMOUS;
        let arena = unsafe { mmap(ptr::null_mut(), ARENA, protection, flags, -1, 0) };
        if arena == MAP_FAILED {
            return 0;
        }
        stubs.free = arena as usize;
        stubs.end = stubs.free + ARENA;
    }
    // A float is in the register of its place: xmm1 for the second argument. These functions have no integers behind the first float.
    let first_float = match () {
        () if forward as usize == forward_floats as *const () as usize => 1,
        () if forward as usize == forward_priority as *const () as usize => 2,
        () => 4,
    };
    const INTEGERS: [[u8; 5]; 4] = [
        [0x48, 0x89, 0x4C, 0x24, 0x08], // mov [rsp+8], rcx
        [0x48, 0x89, 0x54, 0x24, 0x10], // mov [rsp+16], rdx
        [0x4C, 0x89, 0x44, 0x24, 0x18], // mov [rsp+24], r8
        [0x4C, 0x89, 0x4C, 0x24, 0x20], // mov [rsp+32], r9
    ];
    const FLOATS: [[u8; 6]; 4] = [
        [0xF3, 0x0F, 0x11, 0x44, 0x24, 0x08], // movss [rsp+8], xmm0
        [0xF3, 0x0F, 0x11, 0x4C, 0x24, 0x10], // movss [rsp+16], xmm1
        [0xF3, 0x0F, 0x11, 0x54, 0x24, 0x18], // movss [rsp+24], xmm2
        [0xF3, 0x0F, 0x11, 0x5C, 0x24, 0x20], // movss [rsp+32], xmm3
    ];
    let mut code = Vec::with_capacity(STUB);
    for place in 0..4 {
        if place < first_float {
            code.extend(INTEGERS[place]);
        } else {
            code.extend(FLOATS[place]);
        }
    }
    code.extend([0x48, 0x8D, 0x4C, 0x24, 0x08]); // lea rcx, [rsp+8]
    code.extend([0x48, 0xBA]); // mov rdx, host
    code.extend(host.to_le_bytes());
    code.extend([0x41, 0xB8]); // mov r8d, callbacks
    code.extend(callbacks.to_le_bytes());
    code.extend([0x48, 0xB8]); // mov rax, forward
    code.extend((forward as usize).to_le_bytes());
    code.extend([0x48, 0x83, 0xEC, 0x28]); // sub rsp, 40
    code.extend([0xFF, 0xD0]); // call rax
    code.extend([0x48, 0x83, 0xC4, 0x28]); // add rsp, 40
    code.push(0xC3); // ret
    let at = stubs.free;
    assert!(code.len() <= STUB);
    unsafe { ptr::copy_nonoverlapping(code.as_ptr(), at as *mut u8, code.len()) };
    stubs.free += STUB;
    stubs.known.insert((host, callbacks), at);
    at
}

type Integers = extern "sysv64" fn(
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
) -> u64;

fn call(host: usize, a: &[u64; ARGUMENTS]) -> u64 {
    let function: Integers = unsafe { core::mem::transmute(host) };
    function(
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13],
        a[14],
    )
}

unsafe extern "win64" fn forward_integers(
    all: *mut [u64; ARGUMENTS],
    host: usize,
    callbacks: u32,
) -> u64 {
    let _linux = SudGuard::enter();
    let mut a = unsafe { all.read() };
    if let Some(argument) = a.get_mut(callbacks as usize) {
        *argument = 0;
    }
    call(host, &a)
}

/// Waits for `limit` nanoseconds in parts, because nobody can pause or end a thread that is in the driver.
pub fn wait_in_parts(limit: u64, mut wait: impl FnMut(u64) -> i32) -> i32 {
    const VK_TIMEOUT: i32 = 2;
    let part = REST.as_nanos() as u64;
    let begin = Instant::now();
    loop {
        let left = limit.saturating_sub(begin.elapsed().as_nanos() as u64);
        let result = wait(left.min(part));
        if result != VK_TIMEOUT || left <= part {
            return result;
        }
        pause_point();
    }
}

/// A function that waits, with the time as argument number `TIME`
unsafe extern "win64" fn forward_wait<const TIME: usize>(
    all: *mut [u64; ARGUMENTS],
    host: usize,
    _callbacks: u32,
) -> u64 {
    let _linux = SudGuard::enter();
    let mut a = unsafe { all.read() };
    let result = wait_in_parts(a[TIME], |time| {
        a[TIME] = time;
        call(host, &a) as i32
    });
    result as u32 as u64
}

fn float(argument: u64) -> f32 {
    f32::from_bits(argument as u32)
}

/// One object and up to three floats
unsafe extern "win64" fn forward_floats(
    all: *mut [u64; ARGUMENTS],
    host: usize,
    _callbacks: u32,
) -> u64 {
    let _linux = SudGuard::enter();
    let [object, x, y, z, ..] = unsafe { all.read() };
    let function: extern "sysv64" fn(u64, f32, f32, f32) = unsafe { core::mem::transmute(host) };
    function(object, float(x), float(y), float(z));
    0
}

unsafe extern "win64" fn forward_priority(
    all: *mut [u64; ARGUMENTS],
    host: usize,
    _callbacks: u32,
) -> u64 {
    let _linux = SudGuard::enter();
    let [device, memory, priority, ..] = unsafe { all.read() };
    let function: extern "sysv64" fn(u64, u64, f32) = unsafe { core::mem::transmute(host) };
    function(device, memory, float(priority));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "sysv64" fn many(
        a: u64,
        b: u32,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        g: u64,
        h: u64,
        i: u64,
        j: u32,
        k: u64,
        l: u64,
        m: u64,
        n: u64,
        o: u64,
    ) -> u64 {
        [a, b.into(), c, d, e, f, g, h, i, j.into(), k, l, m, n, o]
            .iter()
            .fold(0, |sum, part| sum * 3 + part)
    }

    #[test]
    fn all_arguments_arrive_in_their_order() {
        type Many = extern "win64" fn(
            u64,
            u32,
            u64,
            u64,
            u64,
            u64,
            u64,
            u64,
            u64,
            u32,
            u64,
            u64,
            u64,
            u64,
            u64,
        ) -> u64;
        let at = for_windows(many as *const () as usize, "vkCmdTraceRaysNV");
        let function: Many = unsafe { core::mem::transmute(at) };
        let direct = many(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        let through = function(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
        assert_eq!(through, direct);
        assert_eq!(
            for_windows(many as *const () as usize, "vkCmdTraceRaysNV"),
            at
        );
        assert_eq!(for_windows(0, "vkCmdDraw"), 0);
    }

    extern "sysv64" fn third(_: u64, _: u64, callbacks: u64, last: u64) -> u64 {
        callbacks + last
    }

    #[test]
    fn functions_of_windows_do_not_get_to_the_driver() {
        let host = third as *const () as usize;
        let call = |name| {
            let function: extern "win64" fn(u64, u64, u64, u64) -> u64 =
                unsafe { core::mem::transmute(for_windows(host, name)) };
            function(1, 2, 40, 2)
        };
        assert_eq!(call("vkCreateBuffer"), 2);
        assert_eq!(call("vkCmdBindPipeline"), 42);
        assert_eq!(call("vkRegisterCustomBorderColorEXT"), 42);
    }

    static WAITS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

    /// Nothing happens in the first `after` parts of the wait.
    extern "sysv64" fn wait(after: u64, _: u64, time: u64) -> i32 {
        std::thread::sleep(std::time::Duration::from_nanos(time));
        let mut waits = WAITS.lock().unwrap();
        waits.push(time);
        if waits.len() as u64 > after { 0 } else { 2 }
    }

    #[test]
    fn a_long_wait_has_parts() {
        let host = wait as *const () as usize;
        let at = for_windows(host, "vkWaitSemaphores");
        let function: extern "win64" fn(u64, u64, u64) -> i32 = unsafe { core::mem::transmute(at) };
        let part = REST.as_nanos() as u64;
        let run = |after, limit| {
            WAITS.lock().unwrap().clear();
            (function(after, 0, limit), WAITS.lock().unwrap().clone())
        };
        assert_eq!(run(2, u64::MAX), (0, vec![part; 3]));
        assert_eq!(run(9, 0), (2, vec![0]));
        let (result, waits) = run(9, part + part / 2);
        assert_eq!((result, waits.len(), waits[0]), (2, 2, part));
        assert!(waits[1] <= part / 2);
    }

    static SEEN: Mutex<[f32; 3]> = Mutex::new([0.0; 3]);

    extern "sysv64" fn depth_bias(_: u64, x: f32, y: f32, z: f32) {
        *SEEN.lock().unwrap() = [x, y, z];
    }

    extern "sysv64" fn priority(device: u64, memory: u64, priority: f32) {
        *SEEN.lock().unwrap() = [device as f32, memory as f32, priority];
    }

    #[test]
    fn floats_keep_their_values() {
        let at = for_windows(depth_bias as *const () as usize, "vkCmdSetDepthBias");
        let function: extern "win64" fn(u64, f32, f32, f32) = unsafe { core::mem::transmute(at) };
        function(1, 0.5, -2.0, 1e9);
        assert_eq!(*SEEN.lock().unwrap(), [0.5, -2.0, 1e9]);
        let at = for_windows(
            priority as *const () as usize,
            "vkSetDeviceMemoryPriorityEXT",
        );
        let function: extern "win64" fn(u64, u64, f32) = unsafe { core::mem::transmute(at) };
        function(3, 4, 0.25);
        assert_eq!(*SEEN.lock().unwrap(), [3.0, 4.0, 0.25]);
    }
}
