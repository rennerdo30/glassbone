//! Clean-room DirectX 9 Shader Model 1.1 / 2.0 / 3.0 bytecode -> GLSL 330 compiler.
//!
//! Runs inside Glassbone's WDDM user-mode display driver (`glassbone_umd32.dll`) to
//! compile unmodified D3D9 shader bytecode streams received via `CreateVertexShaderFunc`
//! and `CreatePixelShader` into hardware OpenGL 3.30 shaders for Linux Mesa (`virgl`/AMD).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

#[derive(Clone, Debug)]
pub struct CompiledShader {
    pub glsl: String,
    /// For VS: `(d3d_usage, usage_idx) -> vertex input slot (0..15)`
    pub vs_inputs: Vec<(u8, u8, u32)>,
    /// Max float constant index referenced (`c0..cN`)
    pub max_const_f: usize,
    /// Samplers referenced `(slot, dim)` where `dim`: 2=2D, 3=Cube, 4=3D
    pub samplers: Vec<(u32, u8)>,
    /// Output varyings (VS) or input varyings (PS)
    pub varyings: Vec<String>,
}

fn usage_name(usage: u8) -> &'static str {
    match usage {
        0 => "POSITION",
        1 => "BLENDWEIGHT",
        2 => "BLENDINDICES",
        3 => "NORMAL",
        4 => "PSIZE",
        5 => "TEXCOORD",
        6 => "TANGENT",
        7 => "BINORMAL",
        8 => "TESSFACTOR",
        9 => "POSITIONT",
        10 => "COLOR",
        11 => "FOG",
        12 => "DEPTH",
        13 => "SAMPLE",
        _ => "ATTR",
    }
}

fn varying_ident(usage: u8, idx: u8) -> String {
    format!("sem_{}{}", usage_name(usage), idx)
}

#[derive(Clone, Copy)]
struct ParamToken {
    raw: u32,
    rel: Option<u32>,
}

impl ParamToken {
    fn reg_num(self) -> u32 {
        self.raw & 0x7FF
    }
    fn reg_type(self) -> u32 {
        ((self.raw >> 28) & 0x7) | ((self.raw >> 8) & 0x18)
    }
    fn write_mask(self) -> u32 {
        (self.raw >> 16) & 0xF
    }
    fn saturate(self) -> bool {
        ((self.raw >> 20) & 1) != 0
    }
    fn partial_shift(self) -> u32 {
        (self.raw >> 24) & 0xF
    }
    fn swizzle(self) -> u32 {
        (self.raw >> 16) & 0xFF
    }
    fn src_mod(self) -> u32 {
        (self.raw >> 24) & 0xF
    }
    fn has_rel(self) -> bool {
        (self.raw & 0x2000) != 0
    }
}

fn mask_str(mask: u32) -> &'static str {
    match mask & 0xF {
        0x1 => "x",
        0x2 => "y",
        0x3 => "xy",
        0x4 => "z",
        0x5 => "xz",
        0x6 => "yz",
        0x7 => "xyz",
        0x8 => "w",
        0x9 => "xw",
        0xA => "yw",
        0xB => "xyw",
        0xC => "zw",
        0xD => "xzw",
        0xE => "yzw",
        _ => "xyzw",
    }
}

fn mask_count(mask: u32) -> usize {
    (mask & 0xF).count_ones().max(1) as usize
}

fn swizzle_str(swiz: u32) -> String {
    const CH: [char; 4] = ['x', 'y', 'z', 'w'];
    let mut s = String::with_capacity(4);
    for i in 0..4 {
        let c = ((swiz >> (i * 2)) & 3) as usize;
        s.push(CH[c]);
    }
    s
}

fn swizzle_for_mask(swiz: u32, mask: u32) -> String {
    const CH: [char; 4] = ['x', 'y', 'z', 'w'];
    let m = if (mask & 0xF) == 0 { 0xF } else { mask & 0xF };
    let mut s = String::with_capacity(4);
    for i in 0..4u32 {
        if (m & 1u32.wrapping_shl(i)) != 0 {
            let c = ((swiz >> (i * 2)) & 3) as usize;
            s.push(CH[c]);
        }
    }
    if s.is_empty() { "xyzw".to_string() } else { s }
}

fn rel_index_expr(rel_tok: u32) -> String {
    let rt = ((rel_tok >> 28) & 0x7) | ((rel_tok >> 8) & 0x18);
    let sw = (rel_tok >> 16) & 3;
    let comp = ['x', 'y', 'z', 'w'][sw as usize];
    match rt {
        15 => "aL".to_string(),
        _ => format!("a0.{comp}"),
    }
}

/// Compile D3D9 SM 1.1 / 2.0 / 3.0 bytecode words into GLSL 330 core source.
pub fn compile_d3d9_shader(words: &[u32]) -> Result<CompiledShader, String> {
    if words.is_empty() {
        return Err("empty shader bytecode".into());
    }
    let ver = words[0];
    let stage = ver >> 16;
    let is_vs = match stage {
        0xFFFE => true,
        0xFFFF => false,
        _ => return Err(format!("invalid D3D9 shader version token 0x{ver:08x}")),
    };
    let major = ((ver >> 8) & 0xFF) as u8;
    let minor = (ver & 0xFF) as u8;

    struct Inst {
        op: u16,
        ctrl: u8,
        predicated: bool,
        params: Vec<ParamToken>,
        def_f: [f32; 4],
        def_i: [i32; 4],
        def_b: bool,
    }

    let mut insts: Vec<Inst> = Vec::new();
    let mut vs_input_decls: BTreeMap<u32, (u8, u8)> = BTreeMap::new();
    let mut vs_output_decls: BTreeMap<u32, (u8, u8)> = BTreeMap::new();
    let mut ps_input_decls: BTreeMap<u32, (u8, u8)> = BTreeMap::new();
    let mut samplers: BTreeMap<u32, u8> = BTreeMap::new();
    let mut def_consts_f: BTreeMap<u32, [f32; 4]> = BTreeMap::new();
    let mut def_consts_i: BTreeMap<u32, [i32; 4]> = BTreeMap::new();
    let mut def_consts_b: BTreeMap<u32, bool> = BTreeMap::new();
    let mut temp_regs: BTreeSet<u32> = BTreeSet::new();
    let mut ps_t_regs: BTreeSet<u32> = BTreeSet::new();
    let mut ps_v_regs: BTreeSet<u32> = BTreeSet::new();
    let mut ps_color_outs: BTreeSet<u32> = BTreeSet::new();
    let mut uses_depth_out = false;
    let mut uses_vpos = false;
    let mut uses_vface = false;
    let mut uses_a0 = false;
    let mut uses_rel_const = false;
    let mut max_const_f: usize = 0;

    let mut pc = 1usize;
    while pc < words.len() {
        let tok = words[pc];
        pc += 1;
        let op = (tok & 0xFFFF) as u16;
        if op == 0xFFFF {
            break; // D3DSIO_END
        }
        if op == 0xFFFE {
            // D3DSIO_COMMENT
            let skip = ((tok >> 16) & 0x7FFF) as usize;
            pc = (pc + skip).min(words.len());
            continue;
        }
        let ctrl = ((tok >> 16) & 0xFF) as u8;
        let predicated = ((tok >> 28) & 1) != 0;
        let tok_len = if major >= 2 {
            ((tok >> 24) & 0xF) as usize
        } else {
            match op {
                0x0000 => 0,
                0x001F => 2,
                0x0051 => 5,
                0x0001 | 0x0006 | 0x0007 | 0x000E | 0x000F | 0x0013 | 0x001D | 0x001E | 0x0023
                | 0x0024 | 0x0041 => 2,
                0x0004 | 0x0012 | 0x0020 | 0x0050 | 0x0058 => 4,
                0x0042 => {
                    if major == 1 && minor < 4 {
                        1
                    } else {
                        2
                    }
                }
                _ => 3,
            }
        };

        let end_pc = (pc + tok_len).min(words.len());
        if op == 0x001F {
            if pc + 1 < words.len() {
                let dcl_tok = words[pc];
                let reg_tok = ParamToken {
                    raw: words[pc + 1],
                    rel: None,
                };
                let rtype = reg_tok.reg_type();
                let rnum = reg_tok.reg_num();
                let usage = (dcl_tok & 0x1F) as u8;
                let uidx = ((dcl_tok >> 16) & 0xF) as u8;
                if rtype == 10 {
                    let dim = ((dcl_tok >> 27) & 0xF) as u8;
                    samplers.insert(rnum, if dim == 0 { 2 } else { dim });
                } else if is_vs {
                    if rtype == 1 {
                        vs_input_decls.insert(rnum, (usage, uidx));
                    } else if rtype == 6 {
                        vs_output_decls.insert(rnum, (usage, uidx));
                    }
                } else if rtype == 1 {
                    if major >= 3 {
                        ps_input_decls.insert(rnum, (usage, uidx));
                    } else {
                        ps_v_regs.insert(rnum);
                    }
                } else if rtype == 3 {
                    ps_t_regs.insert(rnum);
                } else if rtype == 17 {
                    if rnum == 0 {
                        uses_vpos = true;
                    } else {
                        uses_vface = true;
                    }
                }
            }
            pc = end_pc;
            continue;
        }
        if op == 0x0051 && pc + 4 < words.len() {
            let dst = ParamToken {
                raw: words[pc],
                rel: None,
            };
            let v = [
                f32::from_bits(words[pc + 1]),
                f32::from_bits(words[pc + 2]),
                f32::from_bits(words[pc + 3]),
                f32::from_bits(words[pc + 4]),
            ];
            def_consts_f.insert(dst.reg_num(), v);
            pc = end_pc;
            continue;
        }
        if op == 0x0030 && pc + 4 < words.len() {
            let dst = ParamToken {
                raw: words[pc],
                rel: None,
            };
            let v = [
                words[pc + 1] as i32,
                words[pc + 2] as i32,
                words[pc + 3] as i32,
                words[pc + 4] as i32,
            ];
            def_consts_i.insert(dst.reg_num(), v);
            pc = end_pc;
            continue;
        }
        if op == 0x002F && pc + 1 < words.len() {
            let dst = ParamToken {
                raw: words[pc],
                rel: None,
            };
            def_consts_b.insert(dst.reg_num(), words[pc + 1] != 0);
            pc = end_pc;
            continue;
        }

        let mut params = Vec::new();
        let mut p = pc;
        while p < end_pc {
            let raw = words[p];
            p += 1;
            let rel = if (raw & 0x2000) != 0 && major >= 2 && p < end_pc {
                let r = words[p];
                p += 1;
                Some(r)
            } else {
                None
            };
            let pt = ParamToken { raw, rel };
            let rt = pt.reg_type();
            let rn = pt.reg_num();
            match rt {
                0 => {
                    temp_regs.insert(rn);
                }
                2 => {
                    if pt.has_rel() {
                        uses_rel_const = true;
                    }
                    if !def_consts_f.contains_key(&rn) {
                        max_const_f = max_const_f.max(rn as usize + 1);
                    }
                }
                3 => {
                    if is_vs {
                        uses_a0 = true;
                    } else {
                        ps_t_regs.insert(rn);
                    }
                }
                1 => {
                    if !is_vs && major < 3 {
                        ps_v_regs.insert(rn);
                    }
                }
                8 => {
                    ps_color_outs.insert(rn);
                }
                9 => {
                    uses_depth_out = true;
                }
                10 => {
                    samplers.entry(rn).or_insert(2);
                }
                17 => {
                    if rn == 0 {
                        uses_vpos = true;
                    } else {
                        uses_vface = true;
                    }
                }
                _ => {}
            }
            if pt.has_rel() && is_vs {
                uses_a0 = true;
            }
            params.push(pt);
        }
        pc = end_pc;
        insts.push(Inst {
            op,
            ctrl,
            predicated,
            params,
            def_f: [0.0; 4],
            def_i: [0; 4],
            def_b: false,
        });
    }
    let _ = (uses_vpos, uses_vface);

    if uses_rel_const {
        max_const_f = if is_vs { 256 } else { 224 };
    } else if max_const_f == 0 {
        max_const_f = 1;
    }

    let mut g = String::with_capacity(4096);
    g.push_str("#version 330 core\n");

    let mut vs_inputs_out = Vec::new();
    let const_arr = if is_vs { "u_vc" } else { "u_pc" };
    let iconst_arr = if is_vs { "u_vi" } else { "u_pi" };
    let bconst_arr = if is_vs { "u_vb" } else { "u_pb" };
    let max_c_cap = if is_vs { 256 } else { 224 };
    let _ = writeln!(g, "uniform vec4 {const_arr}[{max_c_cap}];");
    let _ = writeln!(g, "uniform ivec4 {iconst_arr}[16];");
    let _ = writeln!(g, "uniform int {bconst_arr}[16];");

    if is_vs {
        g.push_str("uniform vec4 u_vp_fix;\n");
        for (&rnum, &(usage, uidx)) in &vs_input_decls {
            let loc = rnum.min(15);
            let _ = writeln!(g, "layout(location = {loc}) in vec4 a_v{rnum};");
            vs_inputs_out.push((usage, uidx, loc));
        }
        if major >= 3 {
            for &(usage, uidx) in vs_output_decls.values() {
                if usage == 0 && uidx == 0 {
                    continue;
                }
                let _ = writeln!(g, "out vec4 {};", varying_ident(usage, uidx));
            }
        } else {
            g.push_str("out vec4 sem_COLOR0;\n");
            g.push_str("out vec4 sem_COLOR1;\n");
            g.push_str("out vec4 sem_FOG0;\n");
            for i in 0..8 {
                let _ = writeln!(g, "out vec4 sem_TEXCOORD{i};");
            }
        }
    } else {
        g.push_str("uniform vec4 u_alpha_test;\n");
        if major >= 3 {
            for &(usage, uidx) in ps_input_decls.values() {
                if usage == 0 && uidx == 0 {
                    continue;
                }
                let _ = writeln!(g, "in vec4 {};", varying_ident(usage, uidx));
            }
        } else {
            for &rn in &ps_v_regs {
                let _ = writeln!(g, "in vec4 sem_COLOR{rn};");
            }
            for &rn in &ps_t_regs {
                let _ = writeln!(g, "in vec4 sem_TEXCOORD{rn};");
            }
        }
        if ps_color_outs.is_empty() {
            ps_color_outs.insert(0);
        }
        for &c in &ps_color_outs {
            let _ = writeln!(g, "layout(location = {c}) out vec4 o_color{c};");
        }
    }

    let mut samplers_out = Vec::new();
    for (&snum, &dim) in &samplers {
        let stype = match dim {
            3 => "samplerCube",
            4 => "sampler3D",
            _ => "sampler2D",
        };
        let _ = writeln!(g, "uniform {stype} u_s{snum};");
        samplers_out.push((snum, dim));
    }

    g.push_str(
        "float gb_rcp(float x) { return abs(x) < 1e-20 ? 1e20 : 1.0 / x; }\n\
         float gb_rsq(float x) { float ax = abs(x); return ax < 1e-20 ? 1e20 : inversesqrt(ax); }\n\
         float gb_log(float x) { return log2(max(abs(x), 1e-20)); }\n\
         vec4 gb_lit(vec4 s) {\n\
           float d = max(s.x, 0.0);\n\
           float sp = (s.x > 0.0 && s.y > 0.0) ? pow(s.y, clamp(s.w, -128.0, 128.0)) : 0.0;\n\
           return vec4(1.0, d, sp, 1.0);\n\
         }\n",
    );

    g.push_str("void main() {\n");
    for &r in &temp_regs {
        let _ = writeln!(g, "  vec4 r{r} = vec4(0.0);");
    }
    if uses_a0 {
        g.push_str("  ivec4 a0 = ivec4(0);\n");
    }
    for (&cn, &v) in &def_consts_f {
        let _ = writeln!(
            g,
            "  const vec4 dc{cn} = vec4({:.8e}, {:.8e}, {:.8e}, {:.8e});",
            v[0], v[1], v[2], v[3]
        );
    }
    for (&in_, &v) in &def_consts_i {
        let _ = writeln!(
            g,
            "  const ivec4 di{in_} = ivec4({}, {}, {}, {});",
            v[0], v[1], v[2], v[3]
        );
    }
    for (&bn, &v) in &def_consts_b {
        let _ = writeln!(
            g,
            "  const bool db{bn} = {};",
            if v { "true" } else { "false" }
        );
    }

    if is_vs {
        g.push_str("  vec4 oPos = vec4(0.0, 0.0, 0.0, 1.0);\n");
        if major >= 3 {
            for &rnum in vs_output_decls.keys() {
                let _ = writeln!(g, "  vec4 o{rnum} = vec4(0.0);");
            }
        } else {
            g.push_str(
                "  vec4 oD0 = vec4(1.0);\n  vec4 oD1 = vec4(0.0);\n  vec4 oFog = vec4(1.0);\n  vec4 oPts = vec4(1.0);\n",
            );
            for i in 0..8 {
                let _ = writeln!(g, "  vec4 oT{i} = vec4(0.0);");
            }
        }
    } else {
        for &c in &ps_color_outs {
            let _ = writeln!(g, "  vec4 oC{c} = vec4(0.0, 0.0, 0.0, 1.0);");
        }
        if uses_depth_out {
            g.push_str("  float oDepth = gl_FragCoord.z;\n");
        }
    }

    let fmt_src_base = |pt: ParamToken| -> String {
        let rt = pt.reg_type();
        let rn = pt.reg_num();
        match rt {
            0 => format!("r{rn}"),
            1 => {
                if is_vs {
                    if vs_input_decls.contains_key(&rn) {
                        format!("a_v{rn}")
                    } else {
                        "vec4(0.0)".to_string()
                    }
                } else if major >= 3 {
                    if let Some(&(u, idx)) = ps_input_decls.get(&rn) {
                        if u == 0 && idx == 0 {
                            "gl_FragCoord".to_string()
                        } else {
                            varying_ident(u, idx)
                        }
                    } else {
                        "vec4(0.0)".to_string()
                    }
                } else {
                    format!("sem_COLOR{rn}")
                }
            }
            2 => {
                if let Some(rel) = pt.rel {
                    format!(
                        "{const_arr}[clamp({rn} + {}, 0, {})]",
                        rel_index_expr(rel),
                        max_c_cap - 1
                    )
                } else if def_consts_f.contains_key(&rn) {
                    format!("dc{rn}")
                } else {
                    format!("{const_arr}[{}]", (rn as usize).min(max_c_cap - 1))
                }
            }
            3 => {
                if is_vs {
                    "vec4(a0)".to_string()
                } else {
                    format!("sem_TEXCOORD{rn}")
                }
            }
            4 => match rn {
                0 => "oPos".to_string(),
                1 => "oFog".to_string(),
                _ => "oPts".to_string(),
            },
            5 => format!("oD{rn}"),
            6 => {
                if major >= 3 {
                    format!("o{rn}")
                } else {
                    format!("oT{rn}")
                }
            }
            7 => {
                if def_consts_i.contains_key(&rn) {
                    format!("vec4(di{rn})")
                } else {
                    format!("vec4({iconst_arr}[{}])", (rn as usize).min(15))
                }
            }
            8 => format!("oC{rn}"),
            17 => {
                if rn == 0 {
                    "gl_FragCoord".to_string()
                } else {
                    "vec4(gl_FrontFacing ? 1.0 : -1.0)".to_string()
                }
            }
            _ => "vec4(0.0)".to_string(),
        }
    };

    let fmt_src_vec4 = |pt: ParamToken| -> String {
        let base = fmt_src_base(pt);
        let sw = swizzle_str(pt.swizzle());
        let v = if sw == "xyzw" {
            base
        } else {
            format!("({base}).{sw}")
        };
        match pt.src_mod() {
            1 => format!("(-({v}))"),
            2 => format!("(({v}) - 0.5)"),
            3 => format!("(-(({v}) - 0.5))"),
            4 => format!("((({v}) - 0.5) * 2.0)"),
            5 => format!("(-((({v}) - 0.5) * 2.0))"),
            6 => format!("(1.0 - ({v}))"),
            7 => format!("(({v}) * 2.0)"),
            8 => format!("(-(({v}) * 2.0))"),
            11 => format!("abs({v})"),
            12 => format!("(-abs({v}))"),
            13 => format!("(1.0 - ({v}))"),
            _ => v,
        }
    };

    let fmt_src_masked = |pt: ParamToken, mask: u32| -> String {
        let v4 = fmt_src_vec4(pt);
        let m = mask & 0xF;
        if m == 0 || m == 0xF {
            v4
        } else {
            format!("({v4}).{}", mask_str(m))
        }
    };

    let fmt_src_scalar = |pt: ParamToken| -> String {
        let base = fmt_src_base(pt);
        let sw = swizzle_for_mask(pt.swizzle(), 1);
        let v = format!("({base}).{sw}");
        match pt.src_mod() {
            1 => format!("(-({v}))"),
            11 => format!("abs({v})"),
            12 => format!("(-abs({v}))"),
            _ => v,
        }
    };

    let fmt_dst = |pt: ParamToken| -> (String, u32, bool) {
        let rt = pt.reg_type();
        let rn = pt.reg_num();
        let mask = pt.write_mask();
        let sat = pt.saturate();
        let name = match rt {
            0 => format!("r{rn}"),
            3 => {
                if is_vs {
                    "a0".to_string()
                } else {
                    format!("r{rn}")
                }
            }
            4 => match rn {
                0 => "oPos".to_string(),
                1 => "oFog".to_string(),
                _ => "oPts".to_string(),
            },
            5 => format!("oD{rn}"),
            6 => {
                if major >= 3 {
                    if vs_output_decls.contains_key(&rn) {
                        format!("o{rn}")
                    } else {
                        "oPos".to_string()
                    }
                } else {
                    format!("oT{rn}")
                }
            }
            8 => format!("oC{rn}"),
            9 => "oDepth".to_string(),
            _ => format!("r{rn}"),
        };
        (name, if mask == 0 { 0xF } else { mask }, sat)
    };

    let emit_assign = |g: &mut String, dst: ParamToken, expr: String| {
        let (dname, mask, sat) = fmt_dst(dst);
        if dname == "oDepth" {
            let _ = writeln!(g, "  oDepth = clamp(({expr}).x, 0.0, 1.0);");
            return;
        }
        let val = if sat {
            format!("clamp({expr}, 0.0, 1.0)")
        } else {
            expr
        };
        if dname == "a0" {
            let ms = mask_str(mask);
            let n = mask_count(mask);
            if n == 1 {
                let _ = writeln!(g, "  a0.{ms} = int(round({val}));");
            } else {
                let _ = writeln!(g, "  a0.{ms} = ivec{n}(round({val}));");
            }
            return;
        }
        if mask == 0xF {
            let _ = writeln!(g, "  {dname} = {val};");
        } else {
            let ms = mask_str(mask);
            let _ = writeln!(g, "  {dname}.{ms} = {val};");
        }
    };

    let mut loop_depth = 0usize;

    for inst in &insts {
        let _ = (inst.def_f, inst.def_i, inst.def_b, inst.predicated);
        let p = &inst.params;
        match inst.op {
            0x0000 => {}
            0x0001 if p.len() >= 2 => {
                let m = p[0].write_mask();
                emit_assign(&mut g, p[0], fmt_src_masked(p[1], m));
            }
            0x0002 if p.len() >= 3 => {
                let m = p[0].write_mask();
                emit_assign(
                    &mut g,
                    p[0],
                    format!(
                        "({} + {})",
                        fmt_src_masked(p[1], m),
                        fmt_src_masked(p[2], m)
                    ),
                );
            }
            0x0003 if p.len() >= 3 => {
                let m = p[0].write_mask();
                emit_assign(
                    &mut g,
                    p[0],
                    format!(
                        "({} - {})",
                        fmt_src_masked(p[1], m),
                        fmt_src_masked(p[2], m)
                    ),
                );
            }
            0x0004 if p.len() >= 4 => {
                let m = p[0].write_mask();
                emit_assign(
                    &mut g,
                    p[0],
                    format!(
                        "({} * {} + {})",
                        fmt_src_masked(p[1], m),
                        fmt_src_masked(p[2], m),
                        fmt_src_masked(p[3], m)
                    ),
                );
            }
            0x0005 if p.len() >= 3 => {
                let m = p[0].write_mask();
                emit_assign(
                    &mut g,
                    p[0],
                    format!(
                        "({} * {})",
                        fmt_src_masked(p[1], m),
                        fmt_src_masked(p[2], m)
                    ),
                );
            }
            0x0006 if p.len() >= 2 => {
                let m = p[0].write_mask();
                let s = fmt_src_scalar(p[1]);
                let n = mask_count(m);
                let expr = if n == 1 {
                    format!("gb_rcp({s})")
                } else {
                    format!("vec{n}(gb_rcp({s}))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x0007 if p.len() >= 2 => {
                let m = p[0].write_mask();
                let s = fmt_src_scalar(p[1]);
                let n = mask_count(m);
                let expr = if n == 1 {
                    format!("gb_rsq({s})")
                } else {
                    format!("vec{n}(gb_rsq({s}))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x0008 if p.len() >= 3 => {
                let m = p[0].write_mask();
                let d = format!(
                    "dot(({}).xyz, ({}).xyz)",
                    fmt_src_vec4(p[1]),
                    fmt_src_vec4(p[2])
                );
                let n = mask_count(m);
                let expr = if n == 1 { d } else { format!("vec{n}({d})") };
                emit_assign(&mut g, p[0], expr);
            }
            0x0009 if p.len() >= 3 => {
                let m = p[0].write_mask();
                let d = format!("dot({}, {})", fmt_src_vec4(p[1]), fmt_src_vec4(p[2]));
                let n = mask_count(m);
                let expr = if n == 1 { d } else { format!("vec{n}({d})") };
                emit_assign(&mut g, p[0], expr);
            }
            0x000A if p.len() >= 3 => {
                let m = p[0].write_mask();
                emit_assign(
                    &mut g,
                    p[0],
                    format!(
                        "min({}, {})",
                        fmt_src_masked(p[1], m),
                        fmt_src_masked(p[2], m)
                    ),
                );
            }
            0x000B if p.len() >= 3 => {
                let m = p[0].write_mask();
                emit_assign(
                    &mut g,
                    p[0],
                    format!(
                        "max({}, {})",
                        fmt_src_masked(p[1], m),
                        fmt_src_masked(p[2], m)
                    ),
                );
            }
            0x000C if p.len() >= 3 => {
                let m = p[0].write_mask();
                let n = mask_count(m);
                let s1 = fmt_src_masked(p[1], m);
                let s2 = fmt_src_masked(p[2], m);
                let expr = if n == 1 {
                    format!("(({s1}) < ({s2}) ? 1.0 : 0.0)")
                } else {
                    format!("vec{n}(lessThan({s1}, {s2}))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x000D if p.len() >= 3 => {
                let m = p[0].write_mask();
                let n = mask_count(m);
                let s1 = fmt_src_masked(p[1], m);
                let s2 = fmt_src_masked(p[2], m);
                let expr = if n == 1 {
                    format!("(({s1}) >= ({s2}) ? 1.0 : 0.0)")
                } else {
                    format!("vec{n}(greaterThanEqual({s1}, {s2}))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x000E | 0x004E if p.len() >= 2 => {
                let m = p[0].write_mask();
                let s = fmt_src_scalar(p[1]);
                let n = mask_count(m);
                let expr = if n == 1 {
                    format!("exp2({s})")
                } else {
                    format!("vec{n}(exp2({s}))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x000F | 0x004F if p.len() >= 2 => {
                let m = p[0].write_mask();
                let s = fmt_src_scalar(p[1]);
                let n = mask_count(m);
                let expr = if n == 1 {
                    format!("gb_log({s})")
                } else {
                    format!("vec{n}(gb_log({s}))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x0010 if p.len() >= 2 => {
                let m = p[0].write_mask();
                let expr = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    format!("gb_lit({})", fmt_src_vec4(p[1]))
                } else {
                    format!("gb_lit({}).{}", fmt_src_vec4(p[1]), mask_str(m))
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x0011 if p.len() >= 3 => {
                let s1 = fmt_src_vec4(p[1]);
                let s2 = fmt_src_vec4(p[2]);
                let expr = format!("vec4(1.0, ({s1}).y * ({s2}).y, ({s1}).z, ({s2}).w)");
                let m = p[0].write_mask();
                let out = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    expr
                } else {
                    format!("({expr}).{}", mask_str(m))
                };
                emit_assign(&mut g, p[0], out);
            }
            0x0012 if p.len() >= 4 => {
                let m = p[0].write_mask();
                emit_assign(
                    &mut g,
                    p[0],
                    format!(
                        "mix({}, {}, {})",
                        fmt_src_masked(p[3], m),
                        fmt_src_masked(p[2], m),
                        fmt_src_masked(p[1], m)
                    ),
                );
            }
            0x0013 if p.len() >= 2 => {
                let m = p[0].write_mask();
                emit_assign(&mut g, p[0], format!("fract({})", fmt_src_masked(p[1], m)));
            }
            0x0014..=0x0018 if p.len() >= 3 => {
                let (rows, is_dp4) = match inst.op {
                    0x0014 => (4u32, true),
                    0x0015 => (3u32, true),
                    0x0016 => (4u32, false),
                    0x0017 => (3u32, false),
                    _ => (2u32, false),
                };
                let v = fmt_src_vec4(p[1]);
                let base_rn = p[2].reg_num();
                let mut comps = Vec::new();
                for row in 0..rows {
                    let row_tok = ParamToken {
                        raw: (p[2].raw & !0x7FF) | ((base_rn + row) & 0x7FF),
                        rel: p[2].rel,
                    };
                    let r = fmt_src_vec4(row_tok);
                    if is_dp4 {
                        comps.push(format!("dot({v}, {r})"));
                    } else {
                        comps.push(format!("dot(({v}).xyz, ({r}).xyz)"));
                    }
                }
                let full = match rows {
                    2 => format!("vec4({}, {}, 0.0, 1.0)", comps[0], comps[1]),
                    3 => format!("vec4({}, {}, {}, 1.0)", comps[0], comps[1], comps[2]),
                    _ => format!(
                        "vec4({}, {}, {}, {})",
                        comps[0], comps[1], comps[2], comps[3]
                    ),
                };
                let m = p[0].write_mask();
                let out = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    full
                } else {
                    format!("({full}).{}", mask_str(m))
                };
                emit_assign(&mut g, p[0], out);
            }
            0x0020 if p.len() >= 3 => {
                let m = p[0].write_mask();
                let s0 = fmt_src_scalar(p[1]);
                let s1 = fmt_src_scalar(p[2]);
                let pv = format!("pow(max(abs({s0}), 1e-20), {s1})");
                let n = mask_count(m);
                let expr = if n == 1 { pv } else { format!("vec{n}({pv})") };
                emit_assign(&mut g, p[0], expr);
            }
            0x0021 if p.len() >= 3 => {
                let c = format!(
                    "vec4(cross(({}).xyz, ({}).xyz), 1.0)",
                    fmt_src_vec4(p[1]),
                    fmt_src_vec4(p[2])
                );
                let m = p[0].write_mask();
                let out = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    c
                } else {
                    format!("({c}).{}", mask_str(m))
                };
                emit_assign(&mut g, p[0], out);
            }
            0x0023 if p.len() >= 2 => {
                let m = p[0].write_mask();
                emit_assign(&mut g, p[0], format!("abs({})", fmt_src_masked(p[1], m)));
            }
            0x0024 if p.len() >= 2 => {
                let s = fmt_src_vec4(p[1]);
                let expr = format!("vec4(({s}).xyz * gb_rsq(dot(({s}).xyz, ({s}).xyz)), 0.0)");
                let m = p[0].write_mask();
                let out = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    expr
                } else {
                    format!("({expr}).{}", mask_str(m))
                };
                emit_assign(&mut g, p[0], out);
            }
            0x0025 if p.len() >= 2 => {
                let a = fmt_src_scalar(p[1]);
                let expr = format!("vec4(cos({a}), sin({a}), 0.0, 1.0)");
                let m = p[0].write_mask();
                let out = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    expr
                } else {
                    format!("({expr}).{}", mask_str(m))
                };
                emit_assign(&mut g, p[0], out);
            }
            0x0026 if !p.is_empty() => {
                let rn = p[0].reg_num();
                let cnt = if def_consts_i.contains_key(&rn) {
                    format!("di{rn}.x")
                } else {
                    format!("{iconst_arr}[{}].x", (rn as usize).min(15))
                };
                let _ = writeln!(
                    g,
                    "  for (int _rep{loop_depth} = 0; _rep{loop_depth} < {cnt}; _rep{loop_depth}++) {{"
                );
                loop_depth += 1;
            }
            0x0027 | 0x001D => {
                loop_depth = loop_depth.saturating_sub(1);
                g.push_str("  }\n");
            }
            0x001B if p.len() >= 2 => {
                let rn = p[1].reg_num();
                let iv = if def_consts_i.contains_key(&rn) {
                    format!("di{rn}")
                } else {
                    format!("{iconst_arr}[{}]", (rn as usize).min(15))
                };
                let _ = writeln!(
                    g,
                    "  for (int _li{loop_depth} = 0, aL = {iv}.y; _li{loop_depth} < {iv}.x; _li{loop_depth}++, aL += {iv}.z) {{"
                );
                loop_depth += 1;
            }
            0x0028 if !p.is_empty() => {
                let rn = p[0].reg_num();
                let cond = if def_consts_b.contains_key(&rn) {
                    format!("db{rn}")
                } else {
                    format!("({bconst_arr}[{}] != 0)", (rn as usize).min(15))
                };
                let _ = writeln!(g, "  if ({cond}) {{");
            }
            0x0029 if p.len() >= 2 => {
                let cmp_op = match inst.ctrl & 7 {
                    1 => ">",
                    2 => "==",
                    3 => ">=",
                    4 => "<",
                    5 => "!=",
                    6 => "<=",
                    _ => "!=",
                };
                let _ = writeln!(
                    g,
                    "  if (({}) {cmp_op} ({})) {{",
                    fmt_src_scalar(p[0]),
                    fmt_src_scalar(p[1])
                );
            }
            0x002A => {
                g.push_str("  } else {\n");
            }
            0x002B => {
                g.push_str("  }\n");
            }
            0x002C => {
                g.push_str("    break;\n");
            }
            0x002D if p.len() >= 2 => {
                let cmp_op = match inst.ctrl & 7 {
                    1 => ">",
                    2 => "==",
                    3 => ">=",
                    4 => "<",
                    5 => "!=",
                    6 => "<=",
                    _ => "!=",
                };
                let _ = writeln!(
                    g,
                    "    if (({}) {cmp_op} ({})) break;",
                    fmt_src_scalar(p[0]),
                    fmt_src_scalar(p[1])
                );
            }
            0x002E if p.len() >= 2 => {
                let m = p[0].write_mask();
                let ms = mask_str(m);
                let n = mask_count(m);
                if n == 1 {
                    let _ = writeln!(g, "  a0.{ms} = int(round({}));", fmt_src_masked(p[1], m));
                } else {
                    let _ = writeln!(
                        g,
                        "  a0.{ms} = ivec{n}(round({}));",
                        fmt_src_masked(p[1], m)
                    );
                }
            }
            0x0041 if !p.is_empty() => {
                let v = fmt_src_vec4(p[0]);
                let _ = writeln!(g, "  if (any(lessThan(({v}).xyz, vec3(0.0)))) discard;");
            }
            0x0042 if p.len() >= 3 => {
                let coord = fmt_src_vec4(p[1]);
                let snum = p[2].reg_num();
                let dim = samplers.get(&snum).copied().unwrap_or(2);
                let sample_expr = if inst.ctrl == 1 {
                    match dim {
                        3 | 4 => format!("texture(u_s{snum}, ({coord}).xyz / ({coord}).w)"),
                        _ => format!("textureProj(u_s{snum}, ({coord}).xyw)"),
                    }
                } else if inst.ctrl == 2 {
                    match dim {
                        3 | 4 => format!("texture(u_s{snum}, ({coord}).xyz, ({coord}).w)"),
                        _ => format!("texture(u_s{snum}, ({coord}).xy, ({coord}).w)"),
                    }
                } else {
                    match dim {
                        3 | 4 => format!("texture(u_s{snum}, ({coord}).xyz)"),
                        _ => format!("texture(u_s{snum}, ({coord}).xy)"),
                    }
                };
                let m = p[0].write_mask();
                let out = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    sample_expr
                } else {
                    format!("({sample_expr}).{}", mask_str(m))
                };
                emit_assign(&mut g, p[0], out);
            }
            0x0050 if p.len() >= 4 => {
                let m = p[0].write_mask();
                let n = mask_count(m);
                let s0 = fmt_src_masked(p[1], m);
                let s1 = fmt_src_masked(p[2], m);
                let s2 = fmt_src_masked(p[3], m);
                let expr = if n == 1 {
                    format!("(({s0}) > 0.5 ? ({s1}) : ({s2}))")
                } else {
                    format!("mix({s2}, {s1}, vec{n}(greaterThan({s0}, vec{n}(0.5))))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x0058 if p.len() >= 4 => {
                let m = p[0].write_mask();
                let n = mask_count(m);
                let s0 = fmt_src_masked(p[1], m);
                let s1 = fmt_src_masked(p[2], m);
                let s2 = fmt_src_masked(p[3], m);
                let expr = if n == 1 {
                    format!("(({s0}) >= 0.0 ? ({s1}) : ({s2}))")
                } else {
                    format!("mix({s2}, {s1}, vec{n}(greaterThanEqual({s0}, vec{n}(0.0))))")
                };
                emit_assign(&mut g, p[0], expr);
            }
            0x005A if p.len() >= 4 => {
                let m = p[0].write_mask();
                let d = format!(
                    "(dot(({}).xy, ({}).xy) + {})",
                    fmt_src_vec4(p[1]),
                    fmt_src_vec4(p[2]),
                    fmt_src_scalar(p[3])
                );
                let n = mask_count(m);
                let expr = if n == 1 { d } else { format!("vec{n}({d})") };
                emit_assign(&mut g, p[0], expr);
            }
            0x005B if p.len() >= 2 => {
                let m = p[0].write_mask();
                emit_assign(&mut g, p[0], format!("dFdx({})", fmt_src_masked(p[1], m)));
            }
            0x005C if p.len() >= 2 => {
                let m = p[0].write_mask();
                emit_assign(&mut g, p[0], format!("dFdy({})", fmt_src_masked(p[1], m)));
            }
            0x005F if p.len() >= 3 => {
                let coord = fmt_src_vec4(p[1]);
                let snum = p[2].reg_num();
                let dim = samplers.get(&snum).copied().unwrap_or(2);
                let sample_expr = match dim {
                    3 | 4 => format!("textureLod(u_s{snum}, ({coord}).xyz, ({coord}).w)"),
                    _ => format!("textureLod(u_s{snum}, ({coord}).xy, ({coord}).w)"),
                };
                let m = p[0].write_mask();
                let out = if (m & 0xF) == 0 || (m & 0xF) == 0xF {
                    sample_expr
                } else {
                    format!("({sample_expr}).{}", mask_str(m))
                };
                emit_assign(&mut g, p[0], out);
            }
            other => {
                eprintln!(
                    "[glassbone-d3d9] unhandled shader opcode 0x{other:04x} (is_vs={is_vs}, sm={major}.{minor}, nparams={})",
                    p.len()
                );
                let _ = p.first().map(|t| t.partial_shift());
            }
        }
    }

    if is_vs {
        if major >= 3 {
            for (&rnum, &(usage, uidx)) in &vs_output_decls {
                if usage == 0 && uidx == 0 {
                    let _ = writeln!(g, "  oPos = o{rnum};");
                } else {
                    let _ = writeln!(g, "  {} = o{rnum};", varying_ident(usage, uidx));
                }
            }
        } else {
            g.push_str("  sem_COLOR0 = oD0;\n  sem_COLOR1 = oD1;\n  sem_FOG0 = oFog;\n");
            for i in 0..8 {
                let _ = writeln!(g, "  sem_TEXCOORD{i} = oT{i};");
            }
        }
        g.push_str(
            "  oPos.xy += u_vp_fix.xy * oPos.w;\n\
               oPos.y = -oPos.y;\n\
               oPos.z = oPos.z * 2.0 - oPos.w;\n\
               gl_Position = oPos;\n",
        );
    } else {
        g.push_str(
            "  if (u_alpha_test.x > 0.5) {\n\
               float a = oC0.a;\n\
               float r = u_alpha_test.y;\n\
               int fn = int(u_alpha_test.z + 0.5);\n\
               bool pass = true;\n\
               if (fn == 1) pass = false;\n\
               else if (fn == 2) pass = (a < r);\n\
               else if (fn == 3) pass = (abs(a - r) < 0.002);\n\
               else if (fn == 4) pass = (a <= r);\n\
               else if (fn == 5) pass = (a > r);\n\
               else if (fn == 6) pass = (abs(a - r) >= 0.002);\n\
               else if (fn == 7) pass = (a >= r);\n\
               if (!pass) discard;\n\
             }\n",
        );
        for &c in &ps_color_outs {
            let _ = writeln!(g, "  o_color{c} = oC{c};");
        }
        if uses_depth_out {
            g.push_str("  gl_FragDepth = oDepth;\n");
        }
    }
    g.push_str("}\n");

    let mut varyings_out = Vec::new();
    if is_vs {
        if major >= 3 {
            for &(usage, uidx) in vs_output_decls.values() {
                if !(usage == 0 && uidx == 0) {
                    varyings_out.push(varying_ident(usage, uidx));
                }
            }
        } else {
            varyings_out.push("sem_COLOR0".into());
            varyings_out.push("sem_COLOR1".into());
            varyings_out.push("sem_FOG0".into());
            for i in 0..8 {
                varyings_out.push(format!("sem_TEXCOORD{i}"));
            }
        }
    } else if major >= 3 {
        for &(usage, uidx) in ps_input_decls.values() {
            if !(usage == 0 && uidx == 0) {
                varyings_out.push(varying_ident(usage, uidx));
            }
        }
    } else {
        for &rn in &ps_v_regs {
            varyings_out.push(format!("sem_COLOR{rn}"));
        }
        for &rn in &ps_t_regs {
            varyings_out.push(format!("sem_TEXCOORD{rn}"));
        }
    }

    Ok(CompiledShader {
        glsl: g,
        vs_inputs: vs_inputs_out,
        max_const_f,
        samplers: samplers_out,
        varyings: varyings_out,
    })
}
