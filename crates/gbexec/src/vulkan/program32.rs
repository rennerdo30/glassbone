// SPDX-License-Identifier: GPL-2.0-only
//! Vulkan for 32-bit programs, on the functions for 64-bit programs.
//!
//! Handles, numbers and most structures are the same for both. What has addresses, sizes or objects (`VkDevice`, `VkQueue`,
//! `VkCommandBuffer`, ...) is not: `layouts` says where each part is, and here copies are made for the time of a call. An address of
//! the program is one for the driver, too, so what the driver only reads or fills stays where it is.
//!
//! - An object is an address in the driver, which does not fit into 32 bits. The program gets a small object for it.
//! - Memory of the graphics card must appear below 4 GB (`VK_EXT_map_memory_placed`).

use super::layouts::{FUNCTIONS, LEFT_OUT, STRUCTURES, WITH_KIND};
use super::{
    DEVICE_OWNER, DeviceInfo, Extension, Handle, VK_SUCCESS, add_name, all_extensions, close_file,
    get_device_proc, get_instance_proc, get_physical_device_proc, host::host, negotiate,
};
use crate::runtime::{PROT_NONE, SudGuard, WOW64_MODE, alloc_low32_pages, munmap};
use crate::wow64_bridge::{self, call_win32, function32, place_low};
use core::arch::global_asm;
use core::ffi::{CStr, c_char, c_void};
use core::mem::MaybeUninit;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, OnceLock};

const VK_ERROR_MEMORY_MAP_FAILED: i32 = -5;
const VK_WHOLE_SIZE: u64 = u64::MAX;

/// A structure that is not the same for both kinds of programs
pub struct Structure {
    pub kind: u32,
    /// The bytes that it has in a 32-bit and in a 64-bit program
    pub small: u16,
    pub large: u16,
    /// It begins with its kind and the address of another structure.
    pub chained: bool,
    pub fields: &'static [Field],
}

/// A part of a structure. The first two numbers are its places in a 32-bit and in a 64-bit program.
pub enum Field {
    /// So many equal bytes
    Same(u16, u16, u16),
    Address(u16, u16),
    /// `size_t`
    Size(u16, u16),
    SizeOut(u16, u16),
    /// So many objects
    Object(u16, u16, u16),
    /// The address of a list of objects
    Objects(u16, u16, Length),
    /// So many of these structures
    Inner(u16, u16, u16, u16),
    /// The address of a list of these structures
    Structures(u16, u16, u16, Length),
    /// The address of a list of addresses, maybe of these structures
    Addresses(u16, u16, Option<u16>, Length),
    /// One of these, as the number at this place says
    Choice(u16, &'static [(i32, Field)]),
}

pub enum Length {
    One,
    /// As the number at this place of the structure says
    At(u16),
}

/// An argument of a function
pub enum Argument {
    /// A number or an address
    Word,
    /// A number with 64 bits
    Long,
    Object,
    Objects(Count),
    NewObjects(Count),
    /// The address of a `size_t` that the driver reads and changes
    SizeOut,
    In(u16, Count),
    InOut(u16, Count),
    Addresses(Option<u16>, Count),
}

/// How long the list of an argument is
pub enum Count {
    One,
    /// As this argument says
    Value(u8),
    /// As the number says whose address this argument is
    Through(u8),
    /// As a number says in the structure whose address this argument is
    Member(u8, u16),
}

const MOST_ARGUMENTS: usize = 15;

/// Whether this is a 32-bit program
pub fn active() -> bool {
    WOW64_MODE.load(Ordering::Relaxed) != 0
}

/// Extensions that such a program does not get. The one for placed memory is for our own use.
pub fn left_out(extension: &str) -> bool {
    extension == MAP_PLACED.to_str().unwrap_or_default() || LEFT_OUT.contains(&extension)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

unsafe fn read<T: Copy>(base: *const u8, at: u16) -> T {
    unsafe { base.add(at.into()).cast::<T>().read_unaligned() }
}

unsafe fn write<T: Copy>(base: *mut u8, at: u16, value: T) {
    unsafe { base.add(at.into()).cast::<T>().write_unaligned(value) }
}

/// An address in a 32-bit program
fn address(small: u32) -> *mut u8 {
    small as usize as *mut u8
}

/* ---------------- Objects ---------------- */

/// What a 32-bit program gets for an object of the driver. The first word belongs to the loader of the program.
#[repr(C)]
#[derive(Clone, Copy)]
struct Object {
    loader: u32,
    reserved: u32,
    driver: u64,
}
const LOADER_MAGIC: u32 = 0x01CD_C0DE;

/// The small objects, by those of the driver. They stay: the driver makes new objects where old ones were.
static OBJECTS: OnceLock<Mutex<HashMap<u64, u32>>> = OnceLock::new();

fn small_object(driver: u64) -> u32 {
    if driver == 0 {
        return 0;
    }
    let mut known = lock(OBJECTS.get_or_init(Mutex::default));
    *known.entry(driver).or_insert_with(|| {
        let object = Object {
            loader: LOADER_MAGIC,
            reserved: 0,
            driver,
        };
        place_low(object).map_or(0, |at| ptr::from_ref(at) as usize as u32)
    })
}

unsafe fn driver_object(small: u32) -> u64 {
    match small {
        0 => 0,
        _ => unsafe { (*address(small).cast::<Object>()).driver },
    }
}

/* ---------------- Structures ---------------- */

/// Memory for the time of one call. Most calls need little.
struct Room<'a> {
    free: &'a mut [MaybeUninit<u64>],
    more: Vec<Box<[u64]>>,
}

impl Room<'_> {
    /// Zeros
    fn take(&mut self, bytes: usize) -> *mut u8 {
        let words = bytes.div_ceil(8);
        if words > self.free.len() {
            self.more.push(vec![0; words].into_boxed_slice());
            return self
                .more
                .last_mut()
                .map_or(ptr::null_mut(), |all| all.as_mut_ptr().cast());
        }
        let (taken, rest) = core::mem::take(&mut self.free).split_at_mut(words);
        self.free = rest;
        taken.fill(MaybeUninit::zeroed());
        taken.as_mut_ptr().cast()
    }
}

struct Conversion<'a> {
    room: Room<'a>,
    /// Structures that the driver fills: where they are in the program, and the copy
    filled: Vec<(*mut u8, *const u8, u16)>,
    sizes: Vec<(*mut u32, *const u64)>,
}

fn find_kind(kind: u32) -> Option<u16> {
    let known = &STRUCTURES[..WITH_KIND];
    let at = known.binary_search_by_key(&kind, |one| one.kind).ok()?;
    Some(at as u16)
}

impl<'a> Conversion<'a> {
    fn new(space: &'a mut [MaybeUninit<u64>]) -> Self {
        Self {
            room: Room {
                free: space,
                more: Vec::new(),
            },
            filled: Vec::new(),
            sizes: Vec::new(),
        }
    }

    /// The structures of a list. `out`: the driver fills them.
    unsafe fn list(&mut self, which: u16, small: u32, count: usize, out: bool) -> u64 {
        if small == 0 || count == 0 {
            return 0;
        }
        let sizes = &STRUCTURES[usize::from(which)];
        let (one, one_large) = (usize::from(sizes.small), usize::from(sizes.large));
        let large = self.room.take(one_large * count);
        for i in 0..count {
            let (from, to) = unsafe { (address(small).add(i * one), large.add(i * one_large)) };
            unsafe { self.structure(which, from, to, out) };
            if out {
                self.filled.push((from, to, which));
            }
        }
        large as u64
    }

    unsafe fn structure(&mut self, which: u16, small: *const u8, large: *mut u8, out: bool) {
        let layout = &STRUCTURES[usize::from(which)];
        if layout.chained {
            unsafe {
                write(large, 0, read::<u32>(small, 0));
                let next = self.chain(read(small, 4), out);
                write(large, 8, next);
            }
        }
        for field in layout.fields {
            unsafe { self.field(field, small, large, out) };
        }
    }

    /// The structures behind another one. Unknown ones are for somebody else, for example for the loader.
    unsafe fn chain(&mut self, mut small: u32, out: bool) -> u64 {
        let mut first = 0;
        let mut link: *mut u64 = &mut first;
        while small != 0 {
            let from = address(small);
            small = unsafe { read(from, 4) };
            let Some(which) = find_kind(unsafe { read(from, 0) }) else {
                continue;
            };
            let to = self.room.take(STRUCTURES[usize::from(which)].large.into());
            unsafe {
                write(to, 0, read::<u32>(from, 0));
                for field in STRUCTURES[usize::from(which)].fields {
                    self.field(field, from, to, out);
                }
                *link = to as u64;
                link = to.add(8).cast();
            }
            if out {
                self.filled.push((from, to, which));
            }
        }
        first
    }

    unsafe fn field(&mut self, field: &Field, small: *const u8, large: *mut u8, out: bool) {
        let length = |length: &Length| match *length {
            Length::One => 1,
            Length::At(at) => unsafe { read::<u32>(small, at) as usize },
        };
        unsafe {
            match *field {
                Field::Same(a, b, bytes) => {
                    let to = large.add(b.into());
                    ptr::copy_nonoverlapping(small.add(a.into()), to, bytes.into());
                }
                Field::Address(a, b) | Field::Size(a, b) => {
                    write(large, b, u64::from(read::<u32>(small, a)));
                }
                Field::SizeOut(a, b) => write(large, b, self.size(read(small, a))),
                // What the driver fills has no objects yet, only what was in the memory before.
                Field::Object(..) if out => {}
                Field::Object(a, b, count) => {
                    for i in 0..count {
                        write(large, b + i * 8, driver_object(read(small, a + i * 4)));
                    }
                }
                Field::Objects(a, b, ref count) => {
                    write(large, b, self.objects(read(small, a), length(count)));
                }
                Field::Inner(a, b, which, count) => {
                    let sizes = &STRUCTURES[usize::from(which)];
                    for i in 0..count {
                        let from = small.add((a + i * sizes.small).into());
                        self.structure(which, from, large.add((b + i * sizes.large).into()), out);
                    }
                }
                Field::Structures(a, b, which, ref count) => {
                    write(
                        large,
                        b,
                        self.list(which, read(small, a), length(count), out),
                    );
                }
                Field::Addresses(a, b, which, ref count) => {
                    write(
                        large,
                        b,
                        self.addresses(which, read(small, a), length(count)),
                    );
                }
                Field::Choice(at, cases) => {
                    let choice: i32 = read(small, at);
                    if let Some((_, field)) = cases.iter().find(|(number, _)| *number == choice) {
                        self.field(field, small, large, out);
                    }
                }
            }
        }
    }

    unsafe fn size(&mut self, small: u32) -> u64 {
        if small == 0 {
            return 0;
        }
        let (small, large) = (
            address(small).cast::<u32>(),
            self.room.take(8).cast::<u64>(),
        );
        unsafe { *large = small.read_unaligned().into() };
        self.sizes.push((small, large));
        large as u64
    }

    unsafe fn objects(&mut self, small: u32, count: usize) -> u64 {
        if small == 0 || count == 0 {
            return 0;
        }
        let (list, large) = (address(small).cast::<u32>(), self.room.take(count * 8));
        for i in 0..count {
            unsafe {
                let object = driver_object(list.add(i).read_unaligned());
                large.cast::<u64>().add(i).write(object);
            }
        }
        large as u64
    }

    unsafe fn addresses(&mut self, which: Option<u16>, small: u32, count: usize) -> u64 {
        if small == 0 || count == 0 {
            return 0;
        }
        let (list, large) = (address(small).cast::<u32>(), self.room.take(count * 8));
        for i in 0..count {
            unsafe {
                let one = list.add(i).read_unaligned();
                let one = match which {
                    Some(which) => self.list(which, one, 1, false),
                    None => one.into(),
                };
                large.cast::<u64>().add(i).write(one);
            }
        }
        large as u64
    }

    /// Gives the program what the driver has filled.
    unsafe fn give_back(&mut self) {
        for (small, large) in self.sizes.drain(..) {
            unsafe { small.write_unaligned((*large).try_into().unwrap_or(u32::MAX)) };
        }
        for (small, large, which) in core::mem::take(&mut self.filled) {
            unsafe { fill(which, small, large) };
        }
    }
}

unsafe fn fill(which: u16, small: *mut u8, large: *const u8) {
    for field in STRUCTURES[usize::from(which)].fields {
        unsafe { fill_field(field, small, large) };
    }
}

unsafe fn fill_field(field: &Field, small: *mut u8, large: *const u8) {
    unsafe {
        match *field {
            Field::Same(a, b, bytes) => {
                ptr::copy_nonoverlapping(large.add(b.into()), small.add(a.into()), bytes.into());
            }
            Field::Size(a, b) => {
                let size: u64 = read(large, b);
                write(small, a, u32::try_from(size).unwrap_or(u32::MAX));
            }
            // Mostly the address of memory of the program
            Field::Address(a, b) => write(small, a, read::<u64>(large, b) as u32),
            Field::Object(a, b, count) => {
                for i in 0..count {
                    write(small, a + i * 4, small_object(read(large, b + i * 8)));
                }
            }
            Field::Inner(a, b, which, count) => {
                let sizes = &STRUCTURES[usize::from(which)];
                for i in 0..count {
                    let to = small.add((a + i * sizes.small).into());
                    fill(which, to, large.add((b + i * sizes.large).into()));
                }
            }
            Field::Choice(at, cases) => {
                let choice: i32 = read(small, at);
                if let Some((_, field)) = cases.iter().find(|(number, _)| *number == choice) {
                    fill_field(field, small, large);
                }
            }
            // Lists have their own entries, and their addresses do not change.
            Field::SizeOut(..)
            | Field::Objects(..)
            | Field::Structures(..)
            | Field::Addresses(..) => {}
        }
    }
}

/* ---------------- Calls ---------------- */

global_asm!(
    ".text",
    ".p2align 4",
    // gb_call_win64(function, arguments): 15 arguments, each as an integer and, as far as they are in registers, as a float
    "gb_call_win64:",
    "  push rbp",
    "  mov rbp, rsp",
    "  sub rsp, 128",
    "  mov r10, rdi",
    "  mov r11, rsi",
    "  mov ecx, 14",
    "2:",
    "  mov rax, qword ptr [r11 + rcx * 8]",
    "  mov qword ptr [rsp + rcx * 8], rax",
    "  dec ecx",
    "  jns 2b",
    "  mov rcx, qword ptr [r11]",
    "  mov rdx, qword ptr [r11 + 8]",
    "  mov r8, qword ptr [r11 + 16]",
    "  mov r9, qword ptr [r11 + 24]",
    "  movq xmm0, rcx",
    "  movq xmm1, rdx",
    "  movq xmm2, r8",
    "  movq xmm3, r9",
    "  call r10",
    "  leave",
    "  ret",
);

unsafe extern "sysv64" {
    fn gb_call_win64(function: usize, arguments: *const [u64; MOST_ARGUMENTS]) -> u64;
}

/// The arguments of a call as the program gave them (of a long one the lower half) and as the driver gets them
struct Call<'a> {
    small: [u32; MOST_ARGUMENTS],
    large: [u64; MOST_ARGUMENTS],
    arguments: &'static [Argument],
    conversion: Conversion<'a>,
}

const SPACE: usize = 512;

impl<'a> Call<'a> {
    unsafe fn new(
        arguments: &'static [Argument],
        mut stack: *const u32,
        space: &'a mut [MaybeUninit<u64>],
    ) -> Self {
        let mut call = Self {
            small: [0; MOST_ARGUMENTS],
            large: [0; MOST_ARGUMENTS],
            arguments,
            conversion: Conversion::new(space),
        };
        for (i, argument) in arguments.iter().enumerate() {
            unsafe {
                call.small[i] = stack.read();
                stack = stack.add(1);
                call.large[i] = call.small[i].into();
                if matches!(argument, Argument::Long) {
                    call.large[i] |= u64::from(stack.read()) << 32;
                    stack = stack.add(1);
                }
            }
        }
        for (i, argument) in arguments.iter().enumerate() {
            let small = call.small[i];
            unsafe {
                let converted = match argument {
                    Argument::Word | Argument::Long => continue,
                    Argument::Object => driver_object(small),
                    Argument::SizeOut => call.conversion.size(small),
                    Argument::Objects(count) => {
                        let count = call.count(count);
                        call.conversion.objects(small, count)
                    }
                    Argument::NewObjects(count) => match (small, call.count(count)) {
                        (0, _) | (_, 0) => 0,
                        (_, count) => call.conversion.room.take(count * 8) as u64,
                    },
                    Argument::In(which, count) => {
                        let count = call.count(count);
                        call.conversion.list(*which, small, count, false)
                    }
                    Argument::InOut(which, count) => {
                        let count = call.count(count);
                        call.conversion.list(*which, small, count, true)
                    }
                    Argument::Addresses(which, count) => {
                        let count = call.count(count);
                        call.conversion.addresses(*which, small, count)
                    }
                };
                call.large[i] = converted;
            }
        }
        call
    }

    unsafe fn count(&self, count: &Count) -> usize {
        let number = match *count {
            Count::One => 1,
            Count::Value(index) => self.small[usize::from(index)],
            Count::Through(index) | Count::Member(index, _) => {
                let at = match *count {
                    Count::Member(_, at) => at,
                    _ => 0,
                };
                match self.small[usize::from(index)] {
                    0 => 0,
                    list => unsafe { read(address(list), at) },
                }
            }
        };
        number as usize
    }

    /// Calls the function for 64-bit programs and gives the program what came back.
    unsafe fn run(&mut self, function: usize) -> u64 {
        let result = unsafe { gb_call_win64(function, &self.large) };
        unsafe { self.conversion.give_back() };
        for (i, argument) in self.arguments.iter().enumerate() {
            let Argument::NewObjects(count) = argument else {
                continue;
            };
            let (small, large) = (address(self.small[i]).cast::<u32>(), self.large[i]);
            if large == 0 {
                continue;
            }
            for one in 0..unsafe { self.count(count) } {
                unsafe {
                    let object = (large as *const u64).add(one).read();
                    small.add(one).write_unaligned(small_object(object));
                }
            }
        }
        result
    }
}

/// What is behind a function of a 32-bit program
struct Function32 {
    arguments: &'static [Argument],
    /// The function for 64-bit programs
    target: usize,
}

/// A function without anything special
unsafe extern "C" fn plain(function: &Function32, stack: *const u32) -> u64 {
    let mut space = [const { MaybeUninit::uninit() }; SPACE];
    unsafe { Call::new(function.arguments, stack, &mut space).run(function.target) }
}

type Run = unsafe extern "C" fn(&Function32, *const u32) -> u64;

fn special(name: &str) -> Run {
    match name {
        "vkGetInstanceProcAddr"
        | "vkGetDeviceProcAddr"
        | "vk_icdGetInstanceProcAddr"
        | "vk_icdGetPhysicalDeviceProcAddr" => find_function,
        "vkCreateDevice" => create_device,
        "vkDestroyDevice" => destroy_device,
        "vkAllocateMemory" => allocate_memory,
        "vkFreeMemory" => free_memory,
        "vkMapMemory" => map_memory,
        "vkMapMemory2" | "vkMapMemory2KHR" => map_memory2,
        "vkUnmapMemory" => unmap_memory,
        "vkUnmapMemory2" | "vkUnmapMemory2KHR" => unmap_memory2,
        _ => plain,
    }
}

fn place(run: Run, arguments: &'static [Argument], target: usize) -> u32 {
    let words: usize = arguments
        .iter()
        .map(|one| 1 + usize::from(matches!(one, Argument::Long)))
        .sum();
    let function = Box::leak(Box::new(Function32 { arguments, target }));
    // An address is an address for the function that gets it.
    let run = unsafe { core::mem::transmute::<Run, wow64_bridge::Run>(run) };
    function32(run, ptr::from_mut(function) as usize, words as u16 * 4)
}

/// Those that are not in the table, because they are not of Vulkan or their results need care
fn arguments_of(name: &str) -> Option<&'static [Argument]> {
    use Argument::{Long, Object, Word};
    Some(match name {
        "vkCloseFileGLASSBONE" | "vk_icdNegotiateLoaderICDInterfaceVersion" => &[Word],
        "vk_icdGetInstanceProcAddr" | "vk_icdGetPhysicalDeviceProcAddr" => &[Object, Word],
        "vkMapMemory" => &[Object, Long, Long, Long, Word, Word],
        "vkMapMemory2" | "vkMapMemory2KHR" => &[Object, Word, Word],
        _ => {
            let at = FUNCTIONS
                .binary_search_by(|(one, _)| (*one).cmp(name))
                .ok()?;
            FUNCTIONS[at].1
        }
    })
}

/// The function that a 32-bit program calls for `target`, one for 64-bit programs. 0: such a program cannot have it.
fn for_program(name: &str, target: usize) -> u32 {
    static MADE: OnceLock<Mutex<HashMap<(String, usize), u32>>> = OnceLock::new();
    let Some(arguments) = arguments_of(name).filter(|_| target != 0) else {
        return 0;
    };
    let mut made = lock(MADE.get_or_init(Mutex::default));
    *made
        .entry((name.to_owned(), target))
        .or_insert_with(|| place(special(name), arguments, target))
}

/// The three exports of `glassbone_vk32.dll` in the order of their names
pub fn exports() -> [u32; 3] {
    [
        ("vk_icdGetInstanceProcAddr", get_instance_proc as *const ()),
        (
            "vk_icdGetPhysicalDeviceProcAddr",
            get_physical_device_proc as *const (),
        ),
        (
            "vk_icdNegotiateLoaderICDInterfaceVersion",
            negotiate as *const (),
        ),
    ]
    .map(|(name, target)| for_program(name, target as usize))
}

/// `vkGetInstanceProcAddr` and the like
unsafe extern "C" fn find_function(function: &Function32, stack: *const u32) -> u64 {
    let found = unsafe { plain(function, stack) } as usize;
    let name = unsafe { address(stack.add(1).read()) }.cast::<c_char>();
    if found == 0 || name.is_null() {
        return 0;
    }
    if found == close_file as *const () as usize {
        return for_program("vkCloseFileGLASSBONE", found).into();
    }
    let name = unsafe { CStr::from_ptr(name) }.to_str();
    name.map_or(0, |name| for_program(name, found)).into()
}

/* ---------------- Windows' own functions ---------------- */

/// Those that `screen` calls and that exist only for 32-bit code in such a program: `GetClientRect`, `GetDC`, `ReleaseDC`,
/// `CreateThread` and `CloseHandle`, as functions for 64-bit code. Their pointers are below 4 GB, because the stack is there.
pub fn functions_for_windows() -> Option<[usize; 5]> {
    for (place, (library, name)) in WINDOWS.iter().zip([
        ("user32.dll", "GetClientRect"),
        ("user32.dll", "GetDC"),
        ("user32.dll", "ReleaseDC"),
        ("kernel32.dll", "CreateThread"),
        ("kernel32.dll", "CloseHandle"),
    ]) {
        place.store(function_of_program(library, name)?, Ordering::Release);
    }
    Some([
        client_rect as *const () as usize,
        in_program::<1, 1> as *const () as usize,
        in_program::<2, 2> as *const () as usize,
        create_thread as *const () as usize,
        in_program::<4, 1> as *const () as usize,
    ])
}

/// Finds a function of a 32-bit DLL as the program does it: with Windows' own loader.
fn function_of_program(library: &str, name: &str) -> Option<u32> {
    /// UNICODE_STRING and ANSI_STRING of 32-bit code
    #[repr(C)]
    struct Text {
        length: u16,
        room: u16,
        at: u32,
    }
    /// Everything that the loader reads or writes
    #[repr(C)]
    struct Question {
        library: Text,
        name: Text,
        module: u32,
        at: u32,
        wide: [u16; 32],
        narrow: [u8; 32],
    }
    let of_ntdll = |name| {
        crate::find_export_in_loaded("ntdll32.dll", crate::ImportSymbol::Name(name), 0)
            .map(|at| at as u32)
    };
    let (load, find) = (of_ntdll("LdrLoadDll")?, of_ntdll("LdrGetProcedureAddress")?);
    let none = || Text {
        length: 0,
        room: 0,
        at: 0,
    };
    let question = place_low(Question {
        library: none(),
        name: none(),
        module: 0,
        at: 0,
        wide: [0; 32],
        narrow: [0; 32],
    })?;
    for (to, unit) in question.wide.iter_mut().zip(library.encode_utf16()) {
        *to = unit;
    }
    question
        .narrow
        .get_mut(..name.len())?
        .copy_from_slice(name.as_bytes());
    let text = |bytes: usize, at: usize| Text {
        length: bytes as u16,
        room: bytes as u16,
        at: at as u32,
    };
    question.library = text(library.len() * 2, question.wide.as_ptr() as usize);
    question.name = text(name.len(), question.narrow.as_ptr() as usize);
    let low = |at: usize| at as u32;
    let library = low(&raw const question.library as usize);
    if (call_win32(
        load,
        &[0, 0, library, low(&raw mut question.module as usize)],
    ) as i32)
        < 0
    {
        return None;
    }
    let module = unsafe { (&raw const question.module).read_volatile() };
    let name = low(&raw const question.name as usize);
    if (call_win32(find, &[module, name, 0, low(&raw mut question.at as usize)]) as i32) < 0 {
        return None;
    }
    Some(unsafe { (&raw const question.at).read_volatile() }).filter(|at| *at != 0)
}

static WINDOWS: [AtomicU32; 5] = [const { AtomicU32::new(0) }; 5];
const CLIENT_RECT: usize = 0;
const GET_DC: usize = 1;
const RELEASE_DC: usize = 2;
const CREATE_THREAD: usize = 3;

/// Calls one of these functions with one or two arguments.
unsafe extern "win64" fn in_program<const WHICH: usize, const ARGUMENTS: usize>(
    a: u64,
    b: u64,
) -> u64 {
    let _linux = SudGuard::enter();
    let function = WINDOWS[WHICH].load(Ordering::Acquire);
    call_win32(function, &[a as u32, b as u32][..ARGUMENTS]).into()
}

/// The function writes a rectangle, and its address has to fit into 32 bits. The stacks of the driver lie above that.
unsafe extern "win64" fn client_rect(window: u64, area: *mut [i32; 4]) -> u64 {
    static LOW: OnceLock<Option<Mutex<&mut [i32; 4]>>> = OnceLock::new();
    let _linux = SudGuard::enter();
    let Some(low) = LOW.get_or_init(|| place_low([0; 4]).map(Mutex::new)) else {
        return 0;
    };
    let mut low = lock(low);
    let function = WINDOWS[CLIENT_RECT].load(Ordering::Acquire);
    let done = call_win32(function, &[window as u32, low.as_mut_ptr() as u32]);
    unsafe { area.write(**low) };
    done.into()
}

type Start = unsafe extern "win64" fn(*mut c_void) -> u32;

/// What the threads do that have not begun yet, by the number that they get
static STARTS: Mutex<BTreeMap<u32, (Start, usize)>> = Mutex::new(BTreeMap::new());

unsafe extern "win64" fn create_thread(
    _security: *const c_void,
    _stack: usize,
    start: Start,
    argument: *mut c_void,
    _flags: u32,
    _id: *mut u32,
) -> u64 {
    static ENTRY: OnceLock<u32> = OnceLock::new();
    let _linux = SudGuard::enter();
    let entry = *ENTRY.get_or_init(|| function32(begin_thread, 0, 4));
    let mut starts = lock(&STARTS);
    let number = starts.last_key_value().map_or(1, |(last, _)| last + 1);
    starts.insert(number, (start, argument as usize));
    drop(starts);
    let create = WINDOWS[CREATE_THREAD].load(Ordering::Acquire);
    let thread = match entry {
        0 => 0,
        _ => call_win32(create, &[0, 0, entry, number, 0, 0]),
    };
    if thread == 0 {
        lock(&STARTS).remove(&number);
    }
    thread.into()
}

unsafe extern "C" fn begin_thread(_: usize, stack: *const u32) -> u64 {
    let start = lock(&STARTS).remove(&unsafe { stack.read() });
    // The first call of win32k makes a thread one with windows, and for that the kernel calls the program. This works only on the
    // stack that Windows gave the thread, so the program's own code makes that call.
    let windows = |function: usize| WINDOWS[function].load(Ordering::Acquire);
    let dc = call_win32(windows(GET_DC), &[0]);
    call_win32(windows(RELEASE_DC), &[0, dc]);
    start.map_or(0, |(start, argument)| unsafe {
        start(argument as *mut c_void).into()
    })
}

/* ---------------- Memory of the graphics card ---------------- */

const MAP_PLACED: &CStr = c"VK_EXT_map_memory_placed";
const MAP_2: &CStr = c"VK_KHR_map_memory2";

/// VkPhysicalDeviceMapMemoryPlacedFeaturesEXT
#[repr(C)]
struct PlacedFeatures {
    kind: u32,
    next: *const c_void,
    placed: u32,
    placed_parts: u32,
    keeps_reserved: u32,
}
const PLACED_FEATURES: u32 = 1_000_272_000;

/// VkMemoryMapInfo with a VkMemoryMapPlacedInfoEXT behind it
#[repr(C)]
struct MapInfo {
    kind: u32,
    next: *const PlacedInfo,
    flags: u32,
    memory: u64,
    offset: u64,
    size: u64,
}
const MAP_INFO: u32 = 1_000_271_000;
const MAP_PLACED_FLAG: u32 = 1;

#[repr(C)]
struct PlacedInfo {
    kind: u32,
    next: *const c_void,
    address: *mut c_void,
}
const PLACED_INFO: u32 = 1_000_272_002;

/// VkMemoryUnmapInfo
#[repr(C)]
struct UnmapInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    memory: u64,
}
const UNMAP_INFO: u32 = 1_000_271_001;
const KEEP_RESERVED_FLAG: u32 = 1;

struct Memory {
    size: u64,
    mapped: Option<u32>,
}

#[derive(Default)]
struct Device {
    /// `vkMapMemory2KHR` and `vkUnmapMemory2KHR` for 64-bit programs. 0: the driver cannot place memory.
    map: usize,
    unmap: usize,
    keeps_reserved: bool,
    /// The driver shows each memory once, at its first place, and takes that away itself when the memory is freed.
    shows_once: bool,
    memory: HashMap<u64, Memory>,
}

static DEVICES: OnceLock<Mutex<HashMap<u64, Device>>> = OnceLock::new();

fn devices() -> MutexGuard<'static, HashMap<u64, Device>> {
    lock(DEVICES.get_or_init(Mutex::default))
}

fn call(function: usize, arguments: &[u64]) -> i32 {
    let mut all = [0; MOST_ARGUMENTS];
    all[..arguments.len()].copy_from_slice(arguments);
    unsafe { gb_call_win64(function, &all) as i32 }
}

impl Device {
    /// Lets the whole memory appear below 4 GB. Parts can overlap in the program's eyes, so there is one place for all.
    fn map(&mut self, device: u64, memory: u64, offset: u64) -> Result<u32, i32> {
        let known = self
            .memory
            .get_mut(&memory)
            .filter(|_| self.map != 0)
            .ok_or(VK_ERROR_MEMORY_MAP_FAILED)?;
        if let Some(at) = known.mapped {
            return Ok((at as u64 + offset) as u32);
        }
        let place = usize::try_from(known.size)
            .ok()
            .and_then(|size| alloc_low32_pages(size, 0, PROT_NONE))
            .ok_or(VK_ERROR_MEMORY_MAP_FAILED)?;
        let placed = PlacedInfo {
            kind: PLACED_INFO,
            next: ptr::null(),
            address: place.cast(),
        };
        let info = MapInfo {
            kind: MAP_INFO,
            next: &placed,
            flags: MAP_PLACED_FLAG,
            memory,
            offset: 0,
            size: VK_WHOLE_SIZE,
        };
        let mut at = 0u64;
        let arguments = [device, &raw const info as u64, &raw mut at as u64];
        let result = call(self.map, &arguments);
        if result != VK_SUCCESS {
            unsafe { munmap(place.cast(), reserved(known.size)) };
            return Err(result);
        }
        known.mapped = Some(at as u32);
        Ok((at + offset) as u32)
    }

    fn unmap(&mut self, device: u64, memory: u64) {
        let Some(known) = self.memory.get_mut(&memory) else {
            return;
        };
        if self.shows_once {
            return;
        }
        let Some(at) = known.mapped.take() else {
            return;
        };
        // Until we free the place nobody else shall get it.
        let info = UnmapInfo {
            kind: UNMAP_INFO,
            next: ptr::null(),
            flags: if self.keeps_reserved {
                KEEP_RESERVED_FLAG
            } else {
                0
            },
            memory,
        };
        call(self.unmap, &[device, &raw const info as u64]);
        unsafe { munmap(address(at).cast(), reserved(known.size)) };
    }
}

impl Memory {
    /// After a driver that shows memory once has freed this one: what it did not take away of the place
    fn free_rest(&self) {
        let shown = (self.size as usize).next_multiple_of(0x1000);
        let rest = reserved(self.size) - shown;
        if let Some(at) = self.mapped
            && rest != 0
        {
            unsafe { munmap(address(at).add(shown).cast(), rest) };
        }
    }
}

/// What `alloc_low32_pages` takes for so many bytes
fn reserved(size: u64) -> usize {
    (size as usize).max(0x1000).next_multiple_of(0x1_0000)
}

unsafe extern "C" fn create_device(function: &Function32, stack: *const u32) -> u64 {
    let mut space = [const { MaybeUninit::uninit() }; SPACE];
    let mut call = unsafe { Call::new(function.arguments, stack, &mut space) };
    let card = call.large[0] as Handle;
    let mut features = PlacedFeatures {
        kind: PLACED_FEATURES,
        next: ptr::null(),
        placed: 0,
        placed_parts: 0,
        keeps_reserved: 0,
    };
    let there = extensions_of(card);
    let has = |name: &CStr| there.iter().any(|one| one.name() == name.to_bytes());
    if has(MAP_PLACED) && has(MAP_2) {
        ask_for_features(card, &mut features);
    }
    let mut wanted = Vec::new();
    if let Some(info) = unsafe { (call.large[1] as *mut DeviceInfo).as_mut() }
        && features.placed != 0
    {
        let (list, count) = (info.extensions, info.extension_count as usize);
        if !list.is_null() {
            wanted.extend_from_slice(unsafe { core::slice::from_raw_parts(list, count) });
        }
        add_name(&mut wanted, MAP_PLACED, &there);
        add_name(&mut wanted, MAP_2, &there);
        info.extensions = wanted.as_ptr();
        info.extension_count = wanted.len() as u32;
        features.placed_parts = 0;
        features.next = info.next;
        info.next = (&raw const features).cast();
    }
    let result = unsafe { call.run(function.target) };
    if result as i32 == VK_SUCCESS {
        let device = unsafe { driver_object(address(call.small[3]).cast::<u32>().read()) };
        let find = |name: &CStr| unsafe { get_device_proc(device as Handle, name.as_ptr()) };
        let mut known = Device::default();
        if features.placed != 0 {
            known.map = find(c"vkMapMemory2KHR");
            known.unmap = find(c"vkUnmapMemory2KHR");
            known.keeps_reserved = features.keeps_reserved != 0;
            known.shows_once = driver_id(card) == DRIVER_VENUS;
        } else {
            eprintln!(
                "[glassbone-vulkan] the driver cannot show its memory to 32-bit programs (VK_EXT_map_memory_placed)"
            );
        }
        devices().insert(device, known);
    }
    result
}

/// All that the driver has
fn extensions_of(card: Handle) -> Vec<Extension> {
    type Ask = extern "C" fn(Handle, *const c_char, *mut u32, *mut Extension) -> i32;
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(
            DEVICE_OWNER.load(Ordering::Acquire),
            c"vkEnumerateDeviceExtensionProperties",
        )
    });
    ask.map_or_else(Vec::new, |ask| {
        all_extensions(|count, out| ask(card, ptr::null(), count, out))
    })
}

/// The driver for the graphics card of a virtual machine. Up to Mesa 26.3 it does nothing when memory is unmapped, and answers the next
/// time with the old address, whatever place it is given.
const DRIVER_VENUS: u32 = 22;

fn driver_id(card: Handle) -> u32 {
    /// VkPhysicalDeviceDriverProperties
    #[repr(C)]
    struct Driver {
        kind: u32,
        next: *const c_void,
        id: u32,
        texts: [u8; 512],
        version: u32,
    }
    /// VkPhysicalDeviceProperties2
    #[repr(C)]
    struct Properties {
        kind: u32,
        next: *mut Driver,
        all: [u64; 103],
    }
    type Ask = extern "C" fn(Handle, *mut Properties);
    let mut driver = Driver {
        kind: 1_000_196_000,
        next: ptr::null(),
        id: 0,
        texts: [0; 512],
        version: 0,
    };
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(
            DEVICE_OWNER.load(Ordering::Acquire),
            c"vkGetPhysicalDeviceProperties2",
        )
    });
    if let Some(ask) = ask {
        let mut all = Properties {
            kind: 1_000_059_001,
            next: &raw mut driver,
            all: [0; 103],
        };
        ask(card, &mut all);
    }
    driver.id
}

fn ask_for_features(card: Handle, features: &mut PlacedFeatures) {
    /// VkPhysicalDeviceFeatures2
    #[repr(C)]
    struct Features {
        kind: u32,
        next: *mut PlacedFeatures,
        all: [u32; 55],
    }
    type Ask = extern "C" fn(Handle, *mut Features);
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(
            DEVICE_OWNER.load(Ordering::Acquire),
            c"vkGetPhysicalDeviceFeatures2",
        )
    });
    if let Some(ask) = ask {
        let mut all = Features {
            kind: 1_000_059_000,
            next: features,
            all: [0; 55],
        };
        ask(card, &mut all);
    }
}

unsafe extern "C" fn destroy_device(function: &Function32, stack: *const u32) -> u64 {
    let device = unsafe { driver_object(stack.read()) };
    let known = devices().remove(&device);
    if let Some(mut known) = known {
        let all: Vec<_> = known.memory.keys().copied().collect();
        for memory in all {
            known.unmap(device, memory);
        }
    }
    unsafe { plain(function, stack) }
}

unsafe extern "C" fn allocate_memory(function: &Function32, stack: *const u32) -> u64 {
    let result = unsafe { plain(function, stack) };
    if result as i32 == VK_SUCCESS {
        const ALLOCATION_SIZE: u16 = 8;
        let (device, size, memory) = unsafe {
            (
                driver_object(stack.read()),
                read::<u64>(address(stack.add(1).read()), ALLOCATION_SIZE),
                read::<u64>(address(stack.add(3).read()), 0),
            )
        };
        if let Some(known) = devices().get_mut(&device) {
            known.memory.insert(memory, Memory { size, mapped: None });
        }
    }
    result
}

/// The device and the memory, which are the first arguments of a call
unsafe fn device_and_memory(stack: *const u32) -> (u64, u64) {
    unsafe {
        (
            driver_object(stack.read()),
            stack.add(1).cast::<u64>().read_unaligned(),
        )
    }
}

unsafe extern "C" fn free_memory(function: &Function32, stack: *const u32) -> u64 {
    let (device, memory) = unsafe { device_and_memory(stack) };
    let mut rest = None;
    if let Some(known) = devices().get_mut(&device) {
        known.unmap(device, memory);
        rest = known.memory.remove(&memory).filter(|_| known.shows_once);
    }
    let result = unsafe { plain(function, stack) };
    if let Some(rest) = rest {
        rest.free_rest();
    }
    result
}

unsafe fn map(device: u64, memory: u64, offset: u64, out: u32) -> u64 {
    let mapped = devices()
        .get_mut(&device)
        .ok_or(VK_ERROR_MEMORY_MAP_FAILED)
        .and_then(|known| known.map(device, memory, offset));
    unsafe { write(address(out), 0, *mapped.as_ref().unwrap_or(&0)) };
    mapped.err().unwrap_or(VK_SUCCESS) as u32 as u64
}

/// `vkMapMemory(device, memory, offset, size, flags, address)`
unsafe extern "C" fn map_memory(_: &Function32, stack: *const u32) -> u64 {
    unsafe {
        let (device, memory) = device_and_memory(stack);
        let offset = stack.add(3).cast::<u64>().read_unaligned();
        map(device, memory, offset, stack.add(8).read())
    }
}

/// `vkMapMemory2(device, info, address)`
unsafe extern "C" fn map_memory2(_: &Function32, stack: *const u32) -> u64 {
    unsafe {
        let info = address(stack.add(1).read());
        let device = driver_object(stack.read());
        map(device, read(info, 16), read(info, 24), stack.add(2).read())
    }
}

unsafe fn unmap(device: u64, memory: u64) -> u64 {
    if let Some(known) = devices().get_mut(&device) {
        known.unmap(device, memory);
    }
    VK_SUCCESS as u64
}

unsafe extern "C" fn unmap_memory(_: &Function32, stack: *const u32) -> u64 {
    unsafe {
        let (device, memory) = device_and_memory(stack);
        unmap(device, memory)
    }
}

/// `vkUnmapMemory2(device, info)`
unsafe extern "C" fn unmap_memory2(_: &Function32, stack: *const u32) -> u64 {
    unsafe {
        let info = address(stack.add(1).read());
        unmap(driver_object(stack.read()), read(info, 16))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{PROT_READ, PROT_WRITE};

    /// Memory of a 32-bit program
    fn low<T: Copy>(value: T) -> u32 {
        let at = alloc_low32_pages(size_of::<T>(), 0, PROT_READ | PROT_WRITE).unwrap();
        unsafe { at.cast::<T>().write(value) };
        at as usize as u32
    }

    #[test]
    fn the_tables_are_in_order() {
        assert!(STRUCTURES[..WITH_KIND].is_sorted_by_key(|one| one.kind));
        assert!(FUNCTIONS.is_sorted_by_key(|(name, _)| *name));
        for one in &STRUCTURES {
            assert!(one.small <= one.large);
        }
        for (name, arguments) in &FUNCTIONS {
            assert!(arguments.len() <= MOST_ARGUMENTS, "{name}");
        }
    }

    #[test]
    fn a_structure_with_others_behind_and_below_it() {
        // VkSubmitInfo with a VkTimelineSemaphoreSubmitInfo, and something for somebody else between them
        let object = low(Object {
            loader: 0,
            reserved: 0,
            driver: 0x7F00_1234_5678,
        });
        let semaphore = low(0x1_0000_0002u64);
        let value = low(7u64);
        let commands = low([object, 0]);
        let timeline = low([1_000_207_003u32, 0, 1, value, 0, 0]);
        let other = low([47u32, timeline]);
        let submit = low([4u32, other, 1, semaphore, 0, 2, commands, 0, 0]);
        let mut space = [const { MaybeUninit::uninit() }; 64];
        let mut conversion = Conversion::new(&mut space);
        let which = find_kind(4).unwrap();
        let large = unsafe { conversion.list(which, submit, 1, false) } as *const u64;
        let word = |at: usize| unsafe { *large.add(at) };
        assert_eq!(word(0) as u32, 4);
        assert_eq!(word(2) as u32, 1);
        assert_eq!(word(3), semaphore.into());
        assert_eq!(word(5) as u32, 2);
        let list = word(6) as *const [u64; 2];
        assert_eq!(unsafe { *list }, [0x7F00_1234_5678, 0]);
        let behind = word(1) as *const [u64; 6];
        let behind = unsafe { *behind };
        assert_eq!(behind[0] as u32, 1_000_207_003);
        assert_eq!(behind[1], 0);
        assert_eq!((behind[2] as u32, behind[3]), (1, value.into()));
    }

    #[test]
    fn what_the_driver_fills_comes_back() {
        // VkPhysicalDeviceProperties has a size_t in its middle.
        let which = STRUCTURES
            .iter()
            .position(|one| (one.kind, one.small, one.large) == (0, 816, 824))
            .unwrap() as u16;
        let small = low([0xFFu8; 816]);
        let mut space = [const { MaybeUninit::uninit() }; 8];
        let mut conversion = Conversion::new(&mut space);
        let large = unsafe { conversion.list(which, small, 1, true) } as *mut u8;
        unsafe {
            write(large, 8, 0x1002u32);
            write(large, 296 + 304, 64u64); // minMemoryMapAlignment
            write(large, 296 + 312, 16u64);
            conversion.give_back();
            assert_eq!(read::<u32>(address(small), 8), 0x1002);
            assert_eq!(read::<u32>(address(small), 296 + 300), 64);
            assert_eq!(read::<u64>(address(small), 296 + 304), 16);
        }
    }

    #[test]
    fn one_of_several_kinds_of_data() {
        // VkDescriptorGetInfoEXT: a buffer by its address, or a structure
        let which = find_kind(1_000_316_004).unwrap();
        let place = low([1_000_316_003u32, 0, 0, 0, 0, 0, 0, 0]);
        let uniform = low([1_000_316_004u32, 0, 6, 0, place, 0xDEAD_BEEF]);
        let scene = low([1_000_316_004u32, 0, 1_000_150_000, 0, 5, 6]);
        let mut space = [const { MaybeUninit::uninit() }; 64];
        let mut conversion = Conversion::new(&mut space);
        unsafe {
            let large = conversion.list(which, uniform, 1, false) as *const u8;
            let inner: u64 = read(large, 24);
            assert_eq!(read::<u32>(inner as *const u8, 0), 1_000_316_003);
            let large = conversion.list(which, scene, 1, false) as *const u8;
            assert_eq!(read::<u64>(large, 24), 0x6_0000_0005);
        }
    }

    #[test]
    fn calls_convert_their_arguments_and_results() {
        static DRIVER: [u64; 2] = [0x7F00_0000_1000, 0x7F00_0000_2000];
        unsafe extern "win64" fn cards(instance: u64, count: *mut u32, out: *mut u64) -> i32 {
            assert_eq!(instance, 0x7F00_0000_0008);
            unsafe {
                if !out.is_null() {
                    assert_eq!(*count, 3);
                    ptr::copy_nonoverlapping(DRIVER.as_ptr(), out, 2);
                }
                *count = 2;
            }
            VK_SUCCESS
        }
        let instance = low(Object {
            loader: 0,
            reserved: 0,
            driver: 0x7F00_0000_0008,
        });
        let count = low(3u32);
        let out = low([1u32; 3]);
        let stack = [instance, count, out];
        let arguments = arguments_of("vkEnumeratePhysicalDevices").unwrap();
        let mut space = [const { MaybeUninit::uninit() }; 64];
        let list = unsafe {
            let target = cards as *const () as usize;
            Call::new(arguments, stack.as_ptr(), &mut space).run(target);
            assert_eq!(read::<u32>(address(count), 0), 2);
            read::<[u32; 3]>(address(out), 0)
        };
        assert_eq!(list[2], 1);
        for (small, driver) in list.into_iter().zip(DRIVER) {
            assert_eq!(unsafe { driver_object(small) }, driver);
            assert_eq!(small_object(driver), small);
        }
    }

    #[test]
    fn numbers_and_floats_arrive() {
        unsafe extern "win64" fn bias(commands: u64, x: f32, y: f32, z: f32) -> u64 {
            commands + (x + y + z) as u64
        }
        unsafe extern "win64" fn long(_: u64, a: u64, _: u64, _: u32, e: u64, f: u32) -> u64 {
            a + e + u64::from(f)
        }
        let mut space = [const { MaybeUninit::uninit() }; 8];
        let stack = [0, 1f32.to_bits(), 2f32.to_bits(), 3f32.to_bits()];
        unsafe {
            let arguments = arguments_of("vkCmdSetDepthBias").unwrap();
            let target = bias as *const () as usize;
            let mut call = Call::new(arguments, stack.as_ptr(), &mut space);
            assert_eq!(call.run(target), 6);
        }
        let mut space = [const { MaybeUninit::uninit() }; 8];
        use Argument::{Long, Object, Word};
        static ARGUMENTS: [Argument; 6] = [Object, Long, Long, Word, Long, Word];
        let stack = [0, 1, 1, 0, 0, 9, 2, 3, 4];
        unsafe {
            let mut call = Call::new(&ARGUMENTS, stack.as_ptr(), &mut space);
            let target = long as *const () as usize;
            assert_eq!(call.run(target), 0x4_0000_0007);
        }
    }
}
