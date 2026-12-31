//! Resolution-independent line icons drawn from signed-distance primitives on a
//! 24-unit design grid, so they stay crisp at any (fractional) scale.

use crate::gfx::{Canvas, Color, R, sd_circle, sd_convex, sd_rrect, sd_segment};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Dashboard,
    Apps,
    Chip,
    Terminal,
    Play,
    Stop,
    Plus,
    Refresh,
    Copy,
    Trash,
    Folder,
    File,
    Check,
    Cross,
    Minimize,
    Maximize,
    Lock,
    ArrowUp,
    Monitor,
    Drive,
    Bolt,
    Pulse,
    Bone,
}

enum P {
    Seg(f32, f32, f32, f32),
    Dot(f32, f32, f32),
    Box(f32, f32, f32, f32, f32),
    BoxFill(f32, f32, f32, f32, f32),
    Tri([(f32, f32); 3]),
    /// Arc ring: centre, radius, start/end angle in degrees (clockwise from +x, y down).
    Arc(f32, f32, f32, f32, f32),
}

fn polyline(pts: &[(f32, f32)]) -> Vec<P> {
    pts.windows(2)
        .map(|w| P::Seg(w[0].0, w[0].1, w[1].0, w[1].1))
        .collect()
}

fn shape(icon: Icon) -> Vec<P> {
    use P::*;
    match icon {
        Icon::Dashboard => vec![
            Box(3.5, 3.5, 7.0, 8.5, 1.8),
            Box(13.5, 3.5, 7.0, 5.0, 1.8),
            Box(13.5, 11.5, 7.0, 9.0, 1.8),
            Box(3.5, 15.0, 7.0, 5.5, 1.8),
        ],
        Icon::Apps => {
            let mut v = Vec::new();
            for gy in [5.5, 12.0, 18.5] {
                for gx in [5.5, 12.0, 18.5] {
                    v.push(BoxFill(gx - 2.4, gy - 2.4, 4.8, 4.8, 1.4));
                }
            }
            v
        }
        Icon::Chip => {
            let mut v = vec![
                Box(6.0, 6.0, 12.0, 12.0, 2.2),
                BoxFill(9.5, 9.5, 5.0, 5.0, 1.0),
            ];
            for k in [9.0, 12.0, 15.0] {
                v.push(Seg(k, 2.5, k, 6.0));
                v.push(Seg(k, 18.0, k, 21.5));
                v.push(Seg(2.5, k, 6.0, k));
                v.push(Seg(18.0, k, 21.5, k));
            }
            v
        }
        Icon::Terminal => {
            let mut v = vec![Box(2.5, 4.0, 19.0, 16.0, 2.5)];
            v.extend(polyline(&[(6.5, 9.0), (9.5, 12.0), (6.5, 15.0)]));
            v.push(Seg(12.0, 15.0, 17.0, 15.0));
            v
        }
        Icon::Play => vec![Tri([(8.0, 5.0), (19.0, 12.0), (8.0, 19.0)])],
        Icon::Stop => vec![BoxFill(6.0, 6.0, 12.0, 12.0, 2.2)],
        Icon::Plus => vec![Seg(12.0, 5.0, 12.0, 19.0), Seg(5.0, 12.0, 19.0, 12.0)],
        Icon::Refresh => vec![
            Arc(12.0, 12.0, 7.0, -40.0, 250.0),
            Tri([(15.6, 2.8), (20.4, 8.4), (13.2, 9.4)]),
        ],
        Icon::Copy => {
            let mut v = vec![Box(8.5, 8.5, 12.0, 12.0, 2.2)];
            v.extend(polyline(&[
                (15.5, 5.5),
                (15.5, 4.8),
                (14.8, 3.5),
                (5.0, 3.5),
                (3.5, 5.0),
                (3.5, 14.8),
                (4.8, 15.5),
                (5.5, 15.5),
            ]));
            v
        }
        Icon::Trash => {
            let mut v = vec![Seg(4.0, 6.5, 20.0, 6.5)];
            v.extend(polyline(&[
                (9.0, 6.5),
                (9.5, 3.5),
                (14.5, 3.5),
                (15.0, 6.5),
            ]));
            v.extend(polyline(&[
                (6.0, 6.5),
                (7.0, 20.5),
                (17.0, 20.5),
                (18.0, 6.5),
            ]));
            v.push(Seg(10.0, 10.5, 10.0, 16.5));
            v.push(Seg(14.0, 10.5, 14.0, 16.5));
            v
        }
        Icon::Folder => polyline(&[
            (3.0, 18.0),
            (3.0, 6.0),
            (9.5, 6.0),
            (11.5, 8.5),
            (21.0, 8.5),
            (21.0, 18.5),
            (3.5, 18.5),
            (3.0, 18.0),
        ]),
        Icon::File => {
            let mut v = polyline(&[
                (6.0, 3.0),
                (14.0, 3.0),
                (18.5, 7.5),
                (18.5, 21.0),
                (6.0, 21.0),
                (6.0, 3.0),
            ]);
            v.extend(polyline(&[(14.0, 3.0), (14.0, 7.5), (18.5, 7.5)]));
            v
        }
        Icon::Check => polyline(&[(5.0, 12.5), (10.0, 17.5), (19.0, 7.0)]),
        Icon::Cross => vec![Seg(6.5, 6.5, 17.5, 17.5), Seg(17.5, 6.5, 6.5, 17.5)],
        Icon::Minimize => vec![Seg(6.5, 16.5, 17.5, 16.5)],
        Icon::Maximize => vec![Box(6.5, 6.5, 11.0, 11.0, 1.5)],
        Icon::Lock => vec![
            BoxFill(5.0, 10.5, 14.0, 10.5, 2.4),
            Arc(12.0, 9.0, 4.0, 180.0, 360.0),
            Seg(8.0, 9.0, 8.0, 10.5),
            Seg(16.0, 9.0, 16.0, 10.5),
        ],
        Icon::ArrowUp => {
            let mut v = vec![Seg(12.0, 19.0, 12.0, 5.5)];
            v.extend(polyline(&[(6.5, 11.0), (12.0, 5.5), (17.5, 11.0)]));
            v
        }
        Icon::Monitor => vec![
            Box(2.5, 4.0, 19.0, 12.5, 2.2),
            Seg(12.0, 16.5, 12.0, 20.0),
            Seg(8.0, 20.0, 16.0, 20.0),
        ],
        Icon::Drive => {
            let mut v = vec![Box(3.0, 13.0, 18.0, 7.5, 2.0), Dot(16.8, 16.75, 1.2)];
            v.extend(polyline(&[
                (4.0, 13.0),
                (7.0, 5.0),
                (17.0, 5.0),
                (20.0, 13.0),
            ]));
            v
        }
        Icon::Bolt => vec![
            Tri([(13.5, 2.5), (5.0, 13.5), (12.5, 13.5)]),
            Tri([(10.5, 21.5), (19.0, 10.5), (11.5, 10.5)]),
            Tri([(13.5, 2.5), (11.5, 10.5), (12.5, 13.5)]),
        ],
        Icon::Pulse => polyline(&[
            (2.5, 12.0),
            (6.5, 12.0),
            (9.5, 5.0),
            (14.5, 19.0),
            (17.5, 12.0),
            (21.5, 12.0),
        ]),
        Icon::Bone => vec![
            Seg(8.0, 16.0, 16.0, 8.0),
            Dot(5.6, 15.4, 2.7),
            Dot(8.6, 18.4, 2.7),
            Dot(15.4, 5.6, 2.7),
            Dot(18.4, 8.6, 2.7),
        ],
    }
}

fn is_filled(p: &P) -> bool {
    matches!(p, P::Dot(..) | P::BoxFill(..) | P::Tri(..))
}

fn dist(p: &P, x: f32, y: f32) -> f32 {
    match *p {
        P::Seg(ax, ay, bx, by) => sd_segment(x, y, ax, ay, bx, by),
        P::Dot(cx, cy, r) => sd_circle(x, y, cx, cy, r),
        P::Box(bx, by, w, h, r) => sd_rrect(x, y, &R::new(bx, by, w, h), r).abs(),
        P::BoxFill(bx, by, w, h, r) => sd_rrect(x, y, &R::new(bx, by, w, h), r),
        P::Tri(pts) => sd_convex(x, y, &pts),
        P::Arc(cx, cy, r, a0, a1) => {
            let ang = (y - cy).atan2(x - cx).to_degrees();
            let norm = |a: f32| a.rem_euclid(360.0);
            let span = (a1 - a0).abs();
            let rel = norm(ang - a0);
            if rel <= span {
                sd_circle(x, y, cx, cy, r).abs()
            } else {
                let end = |a: f32| {
                    let t = a.to_radians();
                    ((x - (cx + r * t.cos())).powi(2) + (y - (cy + r * t.sin())).powi(2)).sqrt()
                };
                end(a0).min(end(a1))
            }
        }
    }
}

/// Draw `icon` centred at `(cx, cy)` with edge length `size` (physical px).
pub fn draw(c: &mut Canvas, icon: Icon, cx: f32, cy: f32, size: f32, color: Color) {
    let prims = shape(icon);
    let u = size / 24.0;
    let ox = cx - size * 0.5;
    let oy = cy - size * 0.5;
    // Stroke ~1.75 design units, never thinner than 1.25 device px.
    let hw = (1.75 * u).max(1.25) * 0.5 / u;
    let bounds = R::new(ox, oy, size, size);
    c.sdf(
        bounds,
        &|px, py| {
            let gx = (px - ox) / u;
            let gy = (py - oy) / u;
            let mut d = f32::MAX;
            for p in &prims {
                let dd = if is_filled(p) {
                    dist(p, gx, gy)
                } else {
                    dist(p, gx, gy) - hw
                };
                d = d.min(dd);
            }
            d * u
        },
        &|_, _| color,
    );
}
