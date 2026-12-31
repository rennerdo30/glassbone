//! The mouse pointer of Windows, for the window that shows its desktop.

use crate::ioctl;
use glassbone_uapi::{
    GB_POINTER_BYTES, GB_POINTER_COLOR, GB_POINTER_MASKED, GB_POINTER_MONOCHROME,
    GLASSBONE_IOC_GET_POINTER, GbPointer,
};
use std::fs::File;
use std::os::fd::AsRawFd;

const BYTES_PER_PIXEL: usize = 4;
const CLEAR: [u8; 4] = [0, 0, 0, 0];
const BLACK: [u8; 4] = [0, 0, 0, 255];
const WHITE: [u8; 4] = [255, 255, 255, 255];

/// As a Wayland compositor takes it: blue, green, red, alpha, with the colours multiplied by alpha
#[derive(Debug, Default, PartialEq)]
pub struct Shape {
    pub width: u32,
    pub height: u32,
    pub hot: (u32, u32),
    pub pixels: Vec<u8>,
}

/// What a pixel of the pointer does with the screen
#[derive(Clone, Copy, PartialEq)]
enum Pixel {
    Paint([u8; 4]),
    /// Turns the colour of the screen into its opposite. No compositor does that.
    Invert,
}

fn bit(plane: &[u8], pitch: usize, x: usize, y: usize) -> bool {
    plane[y * pitch + x / 8] & (0x80 >> (x % 8)) != 0
}

fn pixel(pointer: &GbPointer, raw: &[u8], x: usize, y: usize) -> Pixel {
    let pitch = pointer.pitch as usize;
    if pointer.kind == GB_POINTER_MONOCHROME {
        // First the plane that says what of the screen stays, then the one that is turned
        let turned = &raw[pitch * pointer.height as usize..];
        return match (bit(raw, pitch, x, y), bit(turned, pitch, x, y)) {
            (false, false) => Pixel::Paint(BLACK),
            (false, true) => Pixel::Paint(WHITE),
            (true, false) => Pixel::Paint(CLEAR),
            (true, true) => Pixel::Invert,
        };
    }
    let at = y * pitch + x * BYTES_PER_PIXEL;
    let [blue, green, red, alpha] = raw[at..at + BYTES_PER_PIXEL] else {
        return Pixel::Paint(CLEAR);
    };
    if pointer.kind == GB_POINTER_MASKED {
        return match (alpha, blue | green | red) {
            (0, _) => Pixel::Paint([blue, green, red, 255]),
            (_, 0) => Pixel::Paint(CLEAR),
            _ => Pixel::Invert,
        };
    }
    let part = |colour: u8| (u32::from(colour) * u32::from(alpha) / 255) as u8;
    Pixel::Paint([part(blue), part(green), part(red), alpha])
}

/// Pixels that invert become black with a white edge: that can be seen on everything.
fn shape(pointer: &GbPointer, raw: &[u8]) -> Shape {
    let (width, height) = (pointer.width as usize, pointer.height as usize);
    let all: Vec<Pixel> = (0..width * height)
        .map(|i| pixel(pointer, raw, i % width, i / width))
        .collect();
    let inverts =
        |x: usize, y: usize| x < width && y < height && matches!(all[y * width + x], Pixel::Invert);
    let mut pixels = Vec::with_capacity(all.len() * BYTES_PER_PIXEL);
    for (i, pixel) in all.iter().enumerate() {
        let (x, y) = (i % width, i / width);
        let is_edge = || {
            [
                (x.wrapping_sub(1), y),
                (x + 1, y),
                (x, y.wrapping_sub(1)),
                (x, y + 1),
            ]
            .iter()
            .any(|(x, y)| inverts(*x, *y))
        };
        pixels.extend_from_slice(&match *pixel {
            Pixel::Invert => BLACK,
            Pixel::Paint(CLEAR) if is_edge() => WHITE,
            Pixel::Paint(colour) => colour,
        });
    }
    Shape {
        width: pointer.width,
        height: pointer.height,
        hot: (pointer.hot_x, pointer.hot_y),
        pixels,
    }
}

#[derive(Default)]
pub struct Pointer {
    sequence: u32,
    visible: bool,
    shape: Option<Shape>,
    /// Where it is on the screen of Windows
    pub place: (i32, i32),
}

impl Pointer {
    /// Asks the kernel. True when something is different now.
    pub fn look(&mut self, device: &File) -> Result<bool, String> {
        let mut raw = [0u8; GB_POINTER_BYTES];
        let mut pointer = GbPointer {
            sequence: self.sequence,
            pixels: raw.as_mut_ptr() as u64,
            ..Default::default()
        };
        if unsafe { ioctl(device.as_raw_fd(), GLASSBONE_IOC_GET_POINTER, &mut pointer) } < 0 {
            return Err(format!(
                "GLASSBONE_IOC_GET_POINTER failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let visible = pointer.visible != 0;
        let is_other = pointer.sequence != self.sequence;
        if is_other {
            self.sequence = pointer.sequence;
            let known = [GB_POINTER_MONOCHROME, GB_POINTER_COLOR, GB_POINTER_MASKED]
                .contains(&pointer.kind);
            self.shape = known.then(|| shape(&pointer, &raw));
        }
        self.place = (pointer.x, pointer.y);
        let changed = is_other || visible != self.visible;
        self.visible = visible;
        Ok(changed)
    }

    /// Before Windows has said anything, the pointer of Linux stays.
    pub fn is_known(&self) -> bool {
        self.shape.is_some()
    }

    /// Also when Windows shows none
    pub fn last(&self) -> Option<&Shape> {
        self.shape.as_ref()
    }

    pub fn shown(&self) -> Option<&Shape> {
        self.shape.as_ref().filter(|_| self.visible)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pointer(kind: u32, width: u32, height: u32, pitch: u32) -> GbPointer {
        GbPointer {
            kind,
            width,
            height,
            pitch,
            ..Default::default()
        }
    }

    #[test]
    fn two_planes_make_a_pointer() {
        // 3 pixels: black, white, and one that inverts; in the second line only what stays
        let raw = [0b0010_0000, 0, 0b1110_0000, 0, 0b0110_0000, 0, 0, 0];
        let made = shape(&pointer(GB_POINTER_MONOCHROME, 3, 2, 2), &raw);
        let pixels = made.pixels.as_chunks::<4>().0;
        assert_eq!(pixels[..3], [BLACK, WHITE, BLACK]);
        assert_eq!(pixels[3..], [CLEAR, CLEAR, WHITE]);
    }

    #[test]
    fn colours_are_multiplied_by_alpha() {
        let raw = [100, 200, 0, 128, 10, 20, 30, 255];
        let made = shape(&pointer(GB_POINTER_COLOR, 2, 1, 8), &raw);
        assert_eq!(made.pixels, [50, 100, 0, 128, 10, 20, 30, 255]);
    }

    #[test]
    fn a_mask_says_what_replaces_the_screen() {
        let raw = [1, 2, 3, 0, 0, 0, 0, 255, 255, 255, 255, 255];
        let made = shape(&pointer(GB_POINTER_MASKED, 3, 1, 12), &raw);
        let pixels = made.pixels.as_chunks::<4>().0;
        assert_eq!(pixels, [[1, 2, 3, 255], WHITE, BLACK]);
    }
}
