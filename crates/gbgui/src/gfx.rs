//! Software 2D renderer over a premultiplied ARGB8888 `wl_shm` buffer:
//! anti-aliased rounded rectangles (signed-distance coverage with span fast
//! paths), soft shadows, gradients, SDF icons, clipped glyph blitting and
//! bilinear image scaling.

use crate::font::{Font, Fonts};

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const fn hex(rgb: u32) -> Color {
        Color {
            r: (rgb >> 16) as u8,
            g: (rgb >> 8) as u8,
            b: rgb as u8,
            a: 255,
        }
    }
    pub const fn hexa(rgb: u32, a: u8) -> Color {
        Color {
            r: (rgb >> 16) as u8,
            g: (rgb >> 8) as u8,
            b: rgb as u8,
            a,
        }
    }
    pub fn alpha(self, f: f32) -> Color {
        Color {
            a: (self.a as f32 * f.clamp(0.0, 1.0)).round() as u8,
            ..self
        }
    }
    pub fn lerp(self, o: Color, t: f32) -> Color {
        let t = t.clamp(0.0, 1.0);
        let m = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round() as u8;
        Color {
            r: m(self.r, o.r),
            g: m(self.g, o.g),
            b: m(self.b, o.b),
            a: m(self.a, o.a),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct R {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl R {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> R {
        R { x, y, w, h }
    }
    pub fn right(&self) -> f32 {
        self.x + self.w
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }
    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && x < self.right() && y >= self.y && y < self.bottom()
    }
    pub fn inset(&self, d: f32) -> R {
        R::new(
            self.x + d,
            self.y + d,
            (self.w - 2.0 * d).max(0.0),
            (self.h - 2.0 * d).max(0.0),
        )
    }
    pub fn intersect(&self, o: &R) -> R {
        let x0 = self.x.max(o.x);
        let y0 = self.y.max(o.y);
        let x1 = self.right().min(o.right());
        let y1 = self.bottom().min(o.bottom());
        R::new(x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
    }
    pub fn cy(&self) -> f32 {
        self.y + self.h * 0.5
    }
    pub fn cx(&self) -> f32 {
        self.x + self.w * 0.5
    }
}

/// Premultiplied ARGB image (e.g. a decoded PE icon).
pub struct Image {
    pub w: u32,
    pub h: u32,
    pub px: Vec<u32>,
}

#[inline]
fn premul(c: Color, cov: f32) -> (u32, u32) {
    let a = (c.a as f32 * cov).round().clamp(0.0, 255.0) as u32;
    let r = (c.r as u32 * a + 127) / 255;
    let g = (c.g as u32 * a + 127) / 255;
    let b = (c.b as u32 * a + 127) / 255;
    ((a << 24) | (r << 16) | (g << 8) | b, 255 - a)
}

#[inline]
fn over(dst: u32, src: u32, inv: u32) -> u32 {
    if inv == 0 {
        return src;
    }
    let ch = |shift: u32| -> u32 {
        let s = (src >> shift) & 0xff;
        let d = (dst >> shift) & 0xff;
        (s + (d * inv + 127) / 255).min(255)
    };
    (ch(24) << 24) | (ch(16) << 16) | (ch(8) << 8) | ch(0)
}

#[inline]
fn aa(d: f32, soft: f32) -> f32 {
    (0.5 - d / soft).clamp(0.0, 1.0)
}

#[inline]
fn smooth(t: f32) -> f32 {
    t * t * (3.0 - 2.0 * t)
}

pub fn sd_rrect(px: f32, py: f32, r: &R, rad: f32) -> f32 {
    let hw = r.w * 0.5;
    let hh = r.h * 0.5;
    let rad = rad.min(hw).min(hh);
    let qx = (px - r.cx()).abs() - (hw - rad);
    let qy = (py - r.cy()).abs() - (hh - rad);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - rad
}

pub fn sd_circle(px: f32, py: f32, cx: f32, cy: f32, rad: f32) -> f32 {
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt() - rad
}

pub fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (pax, pay) = (px - ax, py - ay);
    let (bax, bay) = (bx - ax, by - ay);
    let len2 = bax * bax + bay * bay;
    let h = if len2 > 0.0 {
        ((pax * bax + pay * bay) / len2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    ((pax - bax * h).powi(2) + (pay - bay * h).powi(2)).sqrt()
}

/// Signed distance to a convex polygon given in clockwise or counter-clockwise order.
pub fn sd_convex(px: f32, py: f32, pts: &[(f32, f32)]) -> f32 {
    let n = pts.len();
    let mut d = f32::MAX;
    let mut inside = true;
    let mut sign = 0.0f32;
    for i in 0..n {
        let (ax, ay) = pts[i];
        let (bx, by) = pts[(i + 1) % n];
        d = d.min(sd_segment(px, py, ax, ay, bx, by));
        let cross = (bx - ax) * (py - ay) - (by - ay) * (px - ax);
        if sign == 0.0 {
            sign = cross.signum();
        } else if cross.signum() != sign && cross != 0.0 {
            inside = false;
        }
    }
    if inside { -d } else { d }
}

pub struct Canvas<'a> {
    px: &'a mut [u32],
    pub w: i32,
    pub h: i32,
    clip: R,
    clip_stack: Vec<R>,
    pub fonts: &'a mut Fonts,
}

impl<'a> Canvas<'a> {
    pub fn new(px: &'a mut [u32], w: u32, h: u32, fonts: &'a mut Fonts) -> Canvas<'a> {
        let full = R::new(0.0, 0.0, w as f32, h as f32);
        Canvas {
            px,
            w: w as i32,
            h: h as i32,
            clip: full,
            clip_stack: Vec::new(),
            fonts,
        }
    }

    pub fn push_clip(&mut self, r: R) {
        self.clip_stack.push(self.clip);
        self.clip = self.clip.intersect(&r);
    }

    pub fn pop_clip(&mut self) {
        if let Some(c) = self.clip_stack.pop() {
            self.clip = c;
        }
    }

    pub fn clip(&self) -> R {
        self.clip
    }

    fn bounds(&self, r: &R) -> (i32, i32, i32, i32) {
        let c = self.clip.intersect(r);
        (
            c.x.floor().max(0.0) as i32,
            c.y.floor().max(0.0) as i32,
            (c.right().ceil() as i32).min(self.w),
            (c.bottom().ceil() as i32).min(self.h),
        )
    }

    /// A canvas without pixels: layout and hit-testing only.
    pub fn new_dry(w: u32, h: u32, fonts: &'a mut Fonts) -> Canvas<'a> {
        Canvas::new(&mut [], w, h, fonts)
    }

    #[inline]
    fn dry(&self) -> bool {
        self.px.is_empty()
    }

    #[inline]
    fn put(&mut self, x: i32, y: i32, c: Color, cov: f32) {
        if cov <= 0.0 || self.dry() {
            return;
        }
        let i = (y * self.w + x) as usize;
        let (s, inv) = premul(c, cov);
        self.px[i] = over(self.px[i], s, inv);
    }

    fn span(&mut self, y: i32, x0: i32, x1: i32, c: Color, cov: f32) {
        if cov <= 0.0 || x1 <= x0 || self.dry() {
            return;
        }
        let (s, inv) = premul(c, cov);
        let row = (y * self.w) as usize;
        let slice = &mut self.px[row + x0 as usize..row + x1 as usize];
        if inv == 0 {
            slice.fill(s);
        } else {
            for p in slice {
                *p = over(*p, s, inv);
            }
        }
    }

    pub fn clear(&mut self, c: Color) {
        if self.dry() {
            return;
        }
        let (s, _) = premul(c, 1.0);
        self.px.fill(s);
    }

    pub fn fill_rect(&mut self, r: R, c: Color) {
        let (x0, y0, x1, y1) =
            self.bounds(&R::new(r.x.round(), r.y.round(), r.w.round(), r.h.round()));
        for y in y0..y1 {
            self.span(y, x0, x1, c, 1.0);
        }
    }

    /// Rounded rectangle fill with a per-row color (vertical gradients), AA edges,
    /// and `soft` > 1 for blurred shadows.
    fn rrect_impl(
        &mut self,
        r: R,
        rad: f32,
        soft: f32,
        ring: Option<f32>,
        color_at: &dyn Fn(f32) -> Color,
    ) {
        let grow = soft.max(1.0);
        let (x0, y0, x1, y1) = self.bounds(&R::new(
            r.x - grow,
            r.y - grow,
            r.w + 2.0 * grow,
            r.h + 2.0 * grow,
        ));
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let soft_eff = soft.max(1.0);
        let shadow = soft > 1.0;
        let cov_of = |d: f32| -> f32 {
            let outer = if shadow {
                smooth(aa(d, soft_eff))
            } else {
                aa(d, soft_eff)
            };
            match ring {
                Some(w) => (outer - aa(d + w, 1.0)).max(0.0),
                None => outer,
            }
        };
        let band = rad + soft_eff + 2.0;
        let bx0 = ((r.x + band).ceil() as i32).clamp(x0, x1);
        let bx1 = ((r.right() - band).floor() as i32).clamp(bx0, x1);
        let cx = r.cx();
        for y in y0..y1 {
            let py = y as f32 + 0.5;
            let t = ((py - r.y) / r.h.max(1.0)).clamp(0.0, 1.0);
            let c = color_at(t);
            for x in x0..bx0 {
                let d = sd_rrect(x as f32 + 0.5, py, &r, rad);
                let cov = cov_of(d);
                self.put(x, y, c, cov);
            }
            let mid = cov_of(sd_rrect(cx, py, &r, rad));
            self.span(y, bx0, bx1, c, mid);
            for x in bx1..x1 {
                let d = sd_rrect(x as f32 + 0.5, py, &r, rad);
                let cov = cov_of(d);
                self.put(x, y, c, cov);
            }
        }
    }

    pub fn rrect(&mut self, r: R, rad: f32, c: Color) {
        self.rrect_impl(r, rad, 1.0, None, &|_| c);
    }

    pub fn rrect_vgrad(&mut self, r: R, rad: f32, top: Color, bottom: Color) {
        self.rrect_impl(r, rad, 1.0, None, &|t| top.lerp(bottom, t));
    }

    pub fn rrect_border(&mut self, r: R, rad: f32, width: f32, c: Color) {
        self.rrect_impl(r, rad, 1.0, Some(width), &|_| c);
    }

    pub fn shadow(&mut self, r: R, rad: f32, blur: f32, c: Color) {
        self.rrect_impl(r, rad, blur, None, &|_| c);
    }

    /// Generic per-pixel SDF fill for small shapes (icons, pills, logos).
    pub fn sdf(
        &mut self,
        bounds: R,
        f: &dyn Fn(f32, f32) -> f32,
        paint: &dyn Fn(f32, f32) -> Color,
    ) {
        let (x0, y0, x1, y1) = self.bounds(&bounds.inset(-1.0));
        for y in y0..y1 {
            let py = y as f32 + 0.5;
            for x in x0..x1 {
                let pxf = x as f32 + 0.5;
                let d = f(pxf, py);
                if d < 0.5 {
                    let c = paint(pxf, py);
                    self.put(x, y, c, aa(d, 1.0));
                }
            }
        }
    }

    pub fn circle(&mut self, cx: f32, cy: f32, rad: f32, c: Color) {
        let b = R::new(cx - rad, cy - rad, rad * 2.0, rad * 2.0);
        self.sdf(b, &|x, y| sd_circle(x, y, cx, cy, rad), &|_, _| c);
    }

    /// Draw `text` with its baseline at `baseline`; returns the advance width.
    pub fn text(
        &mut self,
        font: Font,
        px: u32,
        x: f32,
        baseline: f32,
        text: &str,
        c: Color,
    ) -> f32 {
        if self.dry() {
            return self.fonts.measure(font, px, text);
        }
        let mut pen = x;
        let clip = self.clip;
        // `(cx0..cx1, cy0..cy1)` is the clip in whole pixels.
        let (cx0, cy0) = (
            clip.x.floor().max(0.0) as i32,
            clip.y.floor().max(0.0) as i32,
        );
        let (cx1, cy1) = (
            (clip.right().ceil() as i32).min(self.w),
            (clip.bottom().ceil() as i32).min(self.h),
        );
        let by = baseline.round() as i32;
        let stride = self.w;
        let fonts = &mut *self.fonts;
        let pixels = &mut *self.px;
        for ch in text.chars() {
            let Some(g) = fonts.glyph(font, px, ch) else {
                continue;
            };
            let gx = pen.round() as i32 + g.left;
            let gy = by - g.top;
            let (gw, gh) = (g.width as i32, g.height as i32);
            if gw > 0 && gx < cx1 && gx + gw > cx0 && gy < cy1 && gy + gh > cy0 {
                for row in (cy0 - gy).max(0)..gh.min(cy1 - gy) {
                    let y = gy + row;
                    for col in (cx0 - gx).max(0)..gw.min(cx1 - gx) {
                        let a = g.coverage[(row * gw + col) as usize];
                        if a > 0 {
                            let i = (y * stride + gx + col) as usize;
                            let (s, inv) = premul(c, a as f32 / 255.0);
                            pixels[i] = over(pixels[i], s, inv);
                        }
                    }
                }
            }
            pen += g.advance;
        }
        pen - x
    }

    /// Draw text vertically centred in `r` (left aligned at `r.x`).
    pub fn text_in(&mut self, font: Font, px: u32, r: R, text: &str, c: Color) -> f32 {
        let m = self.fonts.metrics(font, px);
        let baseline = r.cy() + (m.ascent - m.descent) * 0.5;
        self.text(font, px, r.x, baseline, text, c)
    }

    pub fn measure(&mut self, font: Font, px: u32, text: &str) -> f32 {
        self.fonts.measure(font, px, text)
    }

    /// Shorten `text` with an ellipsis so it fits `max_w`. `middle` keeps both ends (paths).
    pub fn ellipsize(
        &mut self,
        font: Font,
        px: u32,
        text: &str,
        max_w: f32,
        middle: bool,
    ) -> String {
        if self.measure(font, px, text) <= max_w {
            return text.to_string();
        }
        let chars: Vec<char> = text.chars().collect();
        let ell = "…";
        let mut lo = 0usize;
        let mut hi = chars.len();
        let build = |n: usize| -> String {
            if middle {
                let head = n / 2;
                let tail = n - head;
                let s: String = chars[..head].iter().collect();
                let e: String = chars[chars.len() - tail..].iter().collect();
                format!("{s}{ell}{e}")
            } else {
                let s: String = chars[..n].iter().collect();
                format!("{}{ell}", s.trim_end())
            }
        };
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let candidate = build(mid);
            if self.measure(font, px, &candidate) <= max_w {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        build(lo)
    }

    pub fn image(&mut self, img: &Image, dst: R) {
        if img.w == 0 || img.h == 0 || self.dry() {
            return;
        }
        let (x0, y0, x1, y1) = self.bounds(&dst);
        let sx = img.w as f32 / dst.w;
        let sy = img.h as f32 / dst.h;
        for y in y0..y1 {
            let fy = ((y as f32 + 0.5 - dst.y) * sy - 0.5).clamp(0.0, img.h as f32 - 1.0);
            let iy0 = fy.floor() as u32;
            let iy1 = (iy0 + 1).min(img.h - 1);
            let ty = fy - iy0 as f32;
            for x in x0..x1 {
                let fx = ((x as f32 + 0.5 - dst.x) * sx - 0.5).clamp(0.0, img.w as f32 - 1.0);
                let ix0 = fx.floor() as u32;
                let ix1 = (ix0 + 1).min(img.w - 1);
                let tx = fx - ix0 as f32;
                let p = |xx: u32, yy: u32| img.px[(yy * img.w + xx) as usize];
                let mix = |shift: u32| -> u32 {
                    let c = |v: u32| ((v >> shift) & 0xff) as f32;
                    let top = c(p(ix0, iy0)) * (1.0 - tx) + c(p(ix1, iy0)) * tx;
                    let bot = c(p(ix0, iy1)) * (1.0 - tx) + c(p(ix1, iy1)) * tx;
                    (top * (1.0 - ty) + bot * ty).round().clamp(0.0, 255.0) as u32
                };
                let s = (mix(24) << 24) | (mix(16) << 16) | (mix(8) << 8) | mix(0);
                let inv = 255 - (s >> 24);
                let i = (y * self.w + x) as usize;
                self.px[i] = over(self.px[i], s, inv);
            }
        }
    }
}
