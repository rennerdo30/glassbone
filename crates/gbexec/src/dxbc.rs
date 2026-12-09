//! Clean-room pure-Rust DXBC (Shader Model 4.0 / 5.0) container parser and
//! GLSL 4.30 core shader compiler for Glassbone's WDDM D3D11 UMD.
//!
//! Supports Vertex (`vs_4_0`/`vs_5_0`), Pixel (`ps_4_0`/`ps_5_0`), and Compute
//! (`cs_4_0`/`cs_5_0`) DXBC containers produced by HLSL compilers (`fxc`/`d3dcompiler`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Mutex;

static LOGGED_UNKNOWN_OPCODES: Mutex<Option<BTreeSet<u32>>> = Mutex::new(None);

fn log_unknown_opcode_once(opcode: u32) {
    let mut g = LOGGED_UNKNOWN_OPCODES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let set = g.get_or_insert_with(BTreeSet::new);
    if set.insert(opcode) {
        eprintln!("[glassbone-dxbc] unhandled SM 4/5 opcode 0x{opcode:02x} (emitted safe no-op)");
    }
}

/// Base uniform-buffer binding slots per stage so VS and PS CB slots never collide
/// inside a linked OpenGL 4.3 program.
pub const VS_CB_BINDING_BASE: u32 = 0;
pub const PS_CB_BINDING_BASE: u32 = 14;
pub const CS_CB_BINDING_BASE: u32 = 0;

/// Base texture unit bindings per stage inside a linked OpenGL 4.3 program.
pub const PS_TEX_UNIT_BASE: u32 = 0;
pub const VS_TEX_UNIT_BASE: u32 = 16;
pub const CS_TEX_UNIT_BASE: u32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShaderStage {
    Pixel,
    Vertex,
    Geometry,
    Hull,
    Domain,
    Compute,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentType {
    Unknown,
    Uint32,
    Sint32,
    Float32,
}

impl ComponentType {
    fn from_raw(v: u32) -> Self {
        match v {
            1 => Self::Uint32,
            2 => Self::Sint32,
            3 => Self::Float32,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureElement {
    pub stream: u32,
    pub semantic_name: String,
    pub semantic_index: u32,
    pub system_value: u32,
    pub component_type: ComponentType,
    pub register: u32,
    pub mask: u8,
    pub rw_mask: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceDim {
    Buffer,
    Texture1D,
    Texture2D,
    Texture2DMS,
    Texture3D,
    TextureCube,
    Texture1DArray,
    Texture2DArray,
    Texture2DMSArray,
    TextureCubeArray,
    RawBuffer,
    StructuredBuffer,
}

impl ResourceDim {
    fn from_sb(v: u32) -> Self {
        match v {
            1 => Self::Buffer,
            2 => Self::Texture1D,
            3 => Self::Texture2D,
            4 => Self::Texture2DMS,
            5 => Self::Texture3D,
            6 => Self::TextureCube,
            7 => Self::Texture1DArray,
            8 => Self::Texture2DArray,
            9 => Self::Texture2DMSArray,
            10 => Self::TextureCubeArray,
            11 => Self::RawBuffer,
            12 => Self::StructuredBuffer,
            _ => Self::Texture2D,
        }
    }

    fn glsl_sampler_type(self) -> &'static str {
        match self {
            Self::Texture1D => "sampler1D",
            Self::Texture2D => "sampler2D",
            Self::Texture2DMS => "sampler2DMS",
            Self::Texture3D => "sampler3D",
            Self::TextureCube => "samplerCube",
            Self::Texture1DArray => "sampler1DArray",
            Self::Texture2DArray => "sampler2DArray",
            Self::Texture2DMSArray => "sampler2DMSArray",
            Self::TextureCubeArray => "samplerCubeArray",
            Self::Buffer | Self::RawBuffer | Self::StructuredBuffer => "samplerBuffer",
        }
    }

    fn coord_components(self) -> usize {
        match self {
            Self::Texture1D | Self::Buffer | Self::RawBuffer | Self::StructuredBuffer => 1,
            Self::Texture2D | Self::Texture2DMS | Self::Texture1DArray => 2,
            Self::Texture3D | Self::TextureCube | Self::Texture2DArray | Self::Texture2DMSArray => {
                3
            }
            Self::TextureCubeArray => 4,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceBindingInfo {
    pub slot: u32,
    pub dim: ResourceDim,
    pub return_type: u32,
    pub stride: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UavBindingInfo {
    pub slot: u32,
    pub dim: ResourceDim,
    pub return_type: u32,
    pub stride: u32,
    pub is_typed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdefConstantBuffer {
    pub name: String,
    pub size_bytes: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdefResourceBinding {
    pub name: String,
    pub bind_type: u32,
    pub bind_point: u32,
    pub bind_count: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RdefInfo {
    pub constant_buffers: Vec<RdefConstantBuffer>,
    pub bindings: Vec<RdefResourceBinding>,
}

#[derive(Clone, Debug)]
pub struct DxbcContainer<'a> {
    pub inputs: Vec<SignatureElement>,
    pub outputs: Vec<SignatureElement>,
    pub rdef: Option<RdefInfo>,
    pub shader_bytes: &'a [u8],
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct CompiledDxbc {
    pub stage: ShaderStage,
    pub major: u8,
    pub minor: u8,
    pub glsl: String,
    pub inputs: Vec<SignatureElement>,
    pub outputs: Vec<SignatureElement>,
    pub cb_slots: Vec<(u32, u32)>,
    pub resources: Vec<ResourceBindingInfo>,
    pub samplers: Vec<u32>,
    pub tex_samplers: BTreeMap<u32, u32>,
    pub uavs: Vec<UavBindingInfo>,
    pub thread_group: [u32; 3],
    pub rdef: Option<RdefInfo>,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_cstr(buf: &[u8], off: usize) -> String {
    let Some(tail) = buf.get(off..) else {
        return String::new();
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

fn parse_signature_chunk(data: &[u8], has_stream_and_prec: bool) -> Vec<SignatureElement> {
    let mut out = Vec::new();
    let Some(count) = read_u32_le(data, 0) else {
        return out;
    };
    let stride = if has_stream_and_prec { 32 } else { 24 };
    for i in 0..(count as usize).min(256) {
        let base = 8 + i * stride;
        if base + stride > data.len() {
            break;
        }
        let (stream, name_off, sem_idx, sv, comp_ty, reg, mask_off) = if has_stream_and_prec {
            (
                read_u32_le(data, base).unwrap_or(0),
                read_u32_le(data, base + 4).unwrap_or(0),
                read_u32_le(data, base + 8).unwrap_or(0),
                read_u32_le(data, base + 12).unwrap_or(0),
                read_u32_le(data, base + 16).unwrap_or(3),
                read_u32_le(data, base + 20).unwrap_or(0),
                base + 24,
            )
        } else {
            (
                0,
                read_u32_le(data, base).unwrap_or(0),
                read_u32_le(data, base + 4).unwrap_or(0),
                read_u32_le(data, base + 8).unwrap_or(0),
                read_u32_le(data, base + 12).unwrap_or(3),
                read_u32_le(data, base + 16).unwrap_or(0),
                base + 20,
            )
        };
        let mask = *data.get(mask_off).unwrap_or(&0xF) & 0xF;
        let rw_mask = *data.get(mask_off + 1).unwrap_or(&0xF) & 0xF;
        out.push(SignatureElement {
            stream,
            semantic_name: read_cstr(data, name_off as usize),
            semantic_index: sem_idx,
            system_value: sv,
            component_type: ComponentType::from_raw(comp_ty),
            register: reg,
            mask,
            rw_mask,
        });
    }
    out
}

fn parse_rdef_chunk(data: &[u8]) -> Option<RdefInfo> {
    if data.len() < 28 {
        return None;
    }
    let cb_count = read_u32_le(data, 0)? as usize;
    let cb_offset = read_u32_le(data, 4)? as usize;
    let rb_count = read_u32_le(data, 8)? as usize;
    let rb_offset = read_u32_le(data, 12)? as usize;
    let major = *data.get(17)?;
    let rb_stride = if major >= 5 { 40 } else { 32 };

    let mut info = RdefInfo::default();
    for i in 0..cb_count.min(64) {
        let base = cb_offset + i * 24;
        if base + 24 > data.len() {
            break;
        }
        let name_off = read_u32_le(data, base).unwrap_or(0) as usize;
        let size_bytes = read_u32_le(data, base + 12).unwrap_or(0);
        info.constant_buffers.push(RdefConstantBuffer {
            name: read_cstr(data, name_off),
            size_bytes,
        });
    }
    for i in 0..rb_count.min(128) {
        let base = rb_offset + i * rb_stride;
        if base + 32 > data.len() {
            break;
        }
        let name_off = read_u32_le(data, base).unwrap_or(0) as usize;
        let bind_type = read_u32_le(data, base + 4).unwrap_or(0);
        let bind_point = read_u32_le(data, base + 16).unwrap_or(0);
        let bind_count = read_u32_le(data, base + 20).unwrap_or(1);
        info.bindings.push(RdefResourceBinding {
            name: read_cstr(data, name_off),
            bind_type,
            bind_point,
            bind_count,
        });
    }
    Some(info)
}

/// Parse a DXBC binary container into its signature tables, resource definitions,
/// and raw `SHDR`/`SHEX` token stream slice.
pub fn parse_dxbc_container(bytes: &[u8]) -> Result<DxbcContainer<'_>, String> {
    if bytes.len() < 32 {
        return Err("DXBC container too small (< 32 bytes)".into());
    }
    if &bytes[0..4] != b"DXBC" {
        return Err("invalid DXBC magic".into());
    }
    let chunk_count = read_u32_le(bytes, 28).ok_or("missing DXBC chunk count")? as usize;
    if chunk_count > 64 || 32 + chunk_count * 4 > bytes.len() {
        return Err(format!("invalid DXBC chunk count: {chunk_count}"));
    }

    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut rdef = None;
    let mut shader_bytes: Option<&[u8]> = None;

    for i in 0..chunk_count {
        let off = read_u32_le(bytes, 32 + i * 4).ok_or("truncated chunk offset")? as usize;
        if off + 8 > bytes.len() {
            return Err(format!("chunk {i} header out of bounds"));
        }
        let fourcc = &bytes[off..off + 4];
        let sz = read_u32_le(bytes, off + 4).unwrap_or(0) as usize;
        let data = bytes
            .get(off + 8..off + 8 + sz)
            .ok_or_else(|| format!("chunk {i} payload out of bounds"))?;
        match fourcc {
            b"ISGN" => inputs = parse_signature_chunk(data, false),
            b"ISG1" => inputs = parse_signature_chunk(data, true),
            b"OSGN" => outputs = parse_signature_chunk(data, false),
            b"OSG1" => outputs = parse_signature_chunk(data, true),
            b"RDEF" => rdef = parse_rdef_chunk(data),
            b"SHEX" => shader_bytes = Some(data),
            b"SHDR" if shader_bytes.is_none() => shader_bytes = Some(data),
            _ => {}
        }
    }

    let shader_bytes = shader_bytes.ok_or("DXBC container missing SHDR/SHEX chunk")?;
    Ok(DxbcContainer {
        inputs,
        outputs,
        rdef,
        shader_bytes,
    })
}

/* ---------------- SM 4.0 / 5.0 Token & Operand Decoder ---------------- */

#[derive(Clone, Debug)]
enum OperandIndex {
    Imm(u32),
    Reg(Box<Operand>, u32),
}

#[derive(Clone, Debug)]
struct Operand {
    op_type: u8,
    write_mask: u8,
    swizzle: [u8; 4],
    indices: Vec<OperandIndex>,
    imm32: [u32; 4],
    negate: bool,
    abs: bool,
}

impl Operand {
    fn is_null(&self) -> bool {
        self.op_type == 13
    }

    fn first_imm(&self) -> u32 {
        match self.indices.first() {
            Some(OperandIndex::Imm(v)) => *v,
            Some(OperandIndex::Reg(_, off)) => *off,
            None => 0,
        }
    }

    fn second_imm(&self) -> Option<u32> {
        match self.indices.get(1) {
            Some(OperandIndex::Imm(v)) => Some(*v),
            _ => None,
        }
    }
}

fn decode_operand(tokens: &[u32], cur: &mut usize) -> Result<Operand, String> {
    if *cur >= tokens.len() {
        return Err("unexpected EOF while decoding DXBC operand".into());
    }
    let tok = tokens[*cur];
    *cur += 1;

    let num_comp_code = (tok & 0x3) as u8;
    let sel_mode = ((tok >> 2) & 0x3) as u8;
    let op_type = ((tok >> 12) & 0xFF) as u8;
    let index_dim = ((tok >> 20) & 0x3) as usize;
    let mut extended = (tok & 0x8000_0000) != 0;

    let (write_mask, swizzle) = if num_comp_code == 2 {
        match sel_mode {
            0 => {
                let m = ((tok >> 4) & 0xF) as u8;
                (m, [0, 1, 2, 3])
            }
            1 => {
                let sw = [
                    ((tok >> 4) & 0x3) as u8,
                    ((tok >> 6) & 0x3) as u8,
                    ((tok >> 8) & 0x3) as u8,
                    ((tok >> 10) & 0x3) as u8,
                ];
                (0xF, sw)
            }
            2 => {
                let c = ((tok >> 4) & 0x3) as u8;
                (1u8.wrapping_shl(c as u32), [c, c, c, c])
            }
            _ => (0xF, [0, 1, 2, 3]),
        }
    } else if num_comp_code == 1 {
        (0x1, [0, 0, 0, 0])
    } else {
        (0xF, [0, 1, 2, 3])
    };

    let mut negate = false;
    let mut abs = false;
    while extended {
        if *cur >= tokens.len() {
            return Err("unexpected EOF in extended operand token".into());
        }
        let ext = tokens[*cur];
        *cur += 1;
        extended = (ext & 0x8000_0000) != 0;
        let ext_ty = ext & 0x3F;
        if ext_ty == 1 {
            // D3D10_SB_EXTENDED_OPERAND_MODIFIER
            let modifier = (ext >> 6) & 0xFF;
            negate = (modifier & 1) != 0;
            abs = (modifier & 2) != 0;
        }
    }

    let mut imm32 = [0u32; 4];
    if op_type == 4 {
        // IMMEDIATE32
        let count = match num_comp_code {
            1 => 1usize,
            2 => 4usize,
            _ => 1usize,
        };
        for slot in imm32.iter_mut().take(count) {
            if *cur >= tokens.len() {
                return Err("unexpected EOF in IMMEDIATE32".into());
            }
            *slot = tokens[*cur];
            *cur += 1;
        }
        if count == 1 {
            imm32 = [imm32[0]; 4];
        }
    } else if op_type == 5 {
        // IMMEDIATE64 (downsample double to f32 for GLSL vec4 temps)
        let pairs = if num_comp_code == 2 { 2usize } else { 1usize };
        for i in 0..pairs {
            if *cur + 2 > tokens.len() {
                return Err("unexpected EOF in IMMEDIATE64".into());
            }
            let lo = tokens[*cur] as u64;
            let hi = tokens[*cur + 1] as u64;
            *cur += 2;
            let d = f64::from_bits(lo | hi.wrapping_shl(32));
            imm32[i * 2] = (d as f32).to_bits();
        }
    }

    let mut indices = Vec::with_capacity(index_dim);
    for d in 0..index_dim {
        let rep = (tok >> (22 + d * 3)) & 0x7;
        match rep {
            0 => {
                if *cur >= tokens.len() {
                    return Err("unexpected EOF in index IMM32".into());
                }
                let v = tokens[*cur];
                *cur += 1;
                indices.push(OperandIndex::Imm(v));
            }
            1 => {
                if *cur + 2 > tokens.len() {
                    return Err("unexpected EOF in index IMM64".into());
                }
                let v = tokens[*cur];
                *cur += 2;
                indices.push(OperandIndex::Imm(v));
            }
            2 => {
                let sub = decode_operand(tokens, cur)?;
                indices.push(OperandIndex::Reg(Box::new(sub), 0));
            }
            3 => {
                if *cur >= tokens.len() {
                    return Err("unexpected EOF in index IMM32+REG".into());
                }
                let imm = tokens[*cur];
                *cur += 1;
                let sub = decode_operand(tokens, cur)?;
                indices.push(OperandIndex::Reg(Box::new(sub), imm));
            }
            4 => {
                if *cur + 2 > tokens.len() {
                    return Err("unexpected EOF in index IMM64+REG".into());
                }
                let imm = tokens[*cur];
                *cur += 2;
                let sub = decode_operand(tokens, cur)?;
                indices.push(OperandIndex::Reg(Box::new(sub), imm));
            }
            _ => indices.push(OperandIndex::Imm(0)),
        }
    }

    Ok(Operand {
        op_type,
        write_mask,
        swizzle,
        indices,
        imm32,
        negate,
        abs,
    })
}

/* ---------------- GLSL 4.30 Code Generator ---------------- */

const CHAN_CHAR: [char; 4] = ['x', 'y', 'z', 'w'];
const SHL_OP: &str = "\x3c\x3c";

fn mask_to_str(mask: u8) -> String {
    let mut s = String::with_capacity(4);
    for (i, ch) in CHAN_CHAR.iter().enumerate() {
        if (mask & (1u8.wrapping_shl(i as u32))) != 0 {
            s.push(*ch);
        }
    }
    if s.is_empty() {
        s.push('x');
    }
    s
}

fn mask_count(mask: u8) -> usize {
    ((mask & 0xF).count_ones() as usize).max(1)
}

fn swizzle_for_mask(sw: [u8; 4], mask: u8) -> String {
    let mut s = String::with_capacity(4);
    for (i, &c) in sw.iter().enumerate() {
        if (mask & (1u8.wrapping_shl(i as u32))) != 0 {
            s.push(CHAN_CHAR[(c as usize).min(3)]);
        }
    }
    if s.is_empty() {
        s.push(CHAN_CHAR[(sw[0] as usize).min(3)]);
    }
    s
}

fn fmt_f32(bits: u32) -> String {
    let f = f32::from_bits(bits);
    if f.is_finite() {
        let s = format!("{f:?}");
        if s.contains('.') || s.contains('e') || s.contains('E') {
            s
        } else {
            format!("{s}.0")
        }
    } else {
        format!("uintBitsToFloat(0x{bits:08x}u)")
    }
}

fn vec_ty(n: usize, prefix: &str) -> &'static str {
    match (prefix, n) {
        ("", 1) => "float",
        ("", 2) => "vec2",
        ("", 3) => "vec3",
        ("", _) => "vec4",
        ("i", 1) => "int",
        ("i", 2) => "ivec2",
        ("i", 3) => "ivec3",
        ("i", _) => "ivec4",
        ("u", 1) => "uint",
        ("u", 2) => "uvec2",
        ("u", 3) => "uvec3",
        ("u", _) => "uvec4",
        ("b", 1) => "bool",
        ("b", 2) => "bvec2",
        ("b", 3) => "bvec3",
        ("b", _) => "bvec4",
        _ => "vec4",
    }
}

struct ShaderEmitCtx {
    stage: ShaderStage,
    inputs: Vec<SignatureElement>,
    outputs: Vec<SignatureElement>,
    num_temps: u32,
    indexable_temps: BTreeMap<u32, u32>,
    cb_decls: BTreeMap<u32, u32>,
    res_decls: BTreeMap<u32, ResourceBindingInfo>,
    samplers: BTreeSet<u32>,
    tex_samplers: BTreeMap<u32, u32>,
    uav_decls: BTreeMap<u32, UavBindingInfo>,
    tgsm_decls: BTreeMap<u32, u32>,
    tgsm_strides: BTreeMap<u32, u32>,
    ps_interp: BTreeMap<u32, u32>,
    in_sv: BTreeMap<u32, u32>,
    out_sv: BTreeMap<u32, u32>,
    decl_inputs: BTreeSet<u32>,
    decl_outputs: BTreeSet<u32>,
    icb_data: Vec<[u32; 4]>,
    thread_group: [u32; 3],
    uses_depth_out: bool,
    uses_vpos_in: bool,
    body: String,
    indent: usize,
}

impl ShaderEmitCtx {
    fn new(
        stage: ShaderStage,
        inputs: Vec<SignatureElement>,
        outputs: Vec<SignatureElement>,
    ) -> Self {
        let mut in_sv = BTreeMap::new();
        let mut out_sv = BTreeMap::new();
        for e in &inputs {
            if e.system_value != 0 {
                in_sv.insert(e.register, e.system_value);
            }
        }
        for e in &outputs {
            if e.system_value != 0 {
                out_sv.insert(e.register, e.system_value);
            }
        }
        Self {
            stage,
            inputs,
            outputs,
            num_temps: 0,
            indexable_temps: BTreeMap::new(),
            cb_decls: BTreeMap::new(),
            res_decls: BTreeMap::new(),
            samplers: BTreeSet::new(),
            tex_samplers: BTreeMap::new(),
            uav_decls: BTreeMap::new(),
            tgsm_decls: BTreeMap::new(),
            tgsm_strides: BTreeMap::new(),
            ps_interp: BTreeMap::new(),
            in_sv,
            out_sv,
            decl_inputs: BTreeSet::new(),
            decl_outputs: BTreeSet::new(),
            icb_data: Vec::new(),
            thread_group: [1, 1, 1],
            uses_depth_out: false,
            uses_vpos_in: false,
            body: String::with_capacity(4096),
            indent: 1,
        }
    }

    fn push_indent(&mut self) {
        for _ in 0..self.indent {
            self.body.push_str("    ");
        }
    }

    fn emit_line(&mut self, line: &str) {
        self.push_indent();
        self.body.push_str(line);
        self.body.push('\n');
    }

    fn index_expr(&self, idx: &OperandIndex) -> String {
        match idx {
            OperandIndex::Imm(v) => format!("{v}"),
            OperandIndex::Reg(op, off) => {
                let reg = self.src_int(op, 0x1);
                if *off == 0 {
                    format!("int({reg})")
                } else {
                    format!("(int({reg}) + {off})")
                }
            }
        }
    }

    fn cb_name(&self, slot: u32) -> String {
        if self.stage == ShaderStage::Pixel {
            format!("ps_cb{slot}")
        } else {
            format!("cb{slot}")
        }
    }

    fn tex_name(&self, slot: u32) -> String {
        if self.stage == ShaderStage::Vertex {
            format!("vs_t{slot}")
        } else {
            format!("t{slot}")
        }
    }

    fn srv_buf_name(&self, slot: u32) -> String {
        if self.stage == ShaderStage::Vertex {
            format!("vs_t_buf{slot}")
        } else {
            format!("t_buf{slot}")
        }
    }

    fn raw_operand_vec4(&self, op: &Operand) -> String {
        match op.op_type {
            0 => format!("r{}", op.first_imm()),
            1 => {
                let reg = op.first_imm();
                let sv = self.in_sv.get(&reg).copied().unwrap_or(0);
                match (self.stage, sv) {
                    (ShaderStage::Pixel, 1) => {
                        "vec4(gl_FragCoord.xyz, 1.0 / max(gl_FragCoord.w, 1e-30))".into()
                    }
                    (ShaderStage::Pixel, 9) => {
                        "vec4(uintBitsToFloat(gl_FrontFacing ? 0xFFFFFFFFu : 0u), 0.0, 0.0, 0.0)"
                            .into()
                    }
                    (ShaderStage::Vertex, 6) => {
                        "vec4(uintBitsToFloat(uint(gl_VertexID)), 0.0, 0.0, 0.0)".into()
                    }
                    (ShaderStage::Vertex, 8) => {
                        "vec4(uintBitsToFloat(uint(gl_InstanceID)), 0.0, 0.0, 0.0)".into()
                    }
                    _ => format!("v_in{reg}"),
                }
            }
            2 => format!("o_reg{}", op.first_imm()),
            3 => {
                let bank = op.first_imm();
                let elem = op
                    .indices
                    .get(1)
                    .map(|i| self.index_expr(i))
                    .unwrap_or_else(|| "0".into());
                format!("x{bank}[{elem}]")
            }
            4 | 5 => format!(
                "vec4({}, {}, {}, {})",
                fmt_f32(op.imm32[0]),
                fmt_f32(op.imm32[1]),
                fmt_f32(op.imm32[2]),
                fmt_f32(op.imm32[3])
            ),
            8 => {
                let slot = op.first_imm();
                let elem = op
                    .indices
                    .get(1)
                    .map(|i| self.index_expr(i))
                    .unwrap_or_else(|| "0".into());
                format!("{}[{elem}]", self.cb_name(slot))
            }
            9 => {
                let elem = op
                    .indices
                    .first()
                    .map(|i| self.index_expr(i))
                    .unwrap_or_else(|| "0".into());
                format!("icb[{elem}]")
            }
            11 => "vec4(uintBitsToFloat(uint(gl_PrimitiveID)), 0.0, 0.0, 0.0)".into(),
            12 => "vec4(o_depth, 0.0, 0.0, 0.0)".into(),
            32 => "vec4(uintBitsToFloat(gl_GlobalInvocationID.x), uintBitsToFloat(gl_GlobalInvocationID.y), uintBitsToFloat(gl_GlobalInvocationID.z), 0.0)".into(),
            33 => "vec4(uintBitsToFloat(gl_WorkGroupID.x), uintBitsToFloat(gl_WorkGroupID.y), uintBitsToFloat(gl_WorkGroupID.z), 0.0)".into(),
            34 => "vec4(uintBitsToFloat(gl_LocalInvocationID.x), uintBitsToFloat(gl_LocalInvocationID.y), uintBitsToFloat(gl_LocalInvocationID.z), 0.0)".into(),
            36 => "vec4(uintBitsToFloat(gl_LocalInvocationIndex), 0.0, 0.0, 0.0)".into(),
            _ => "vec4(0.0)".into(),
        }
    }

    fn src_float(&self, op: &Operand, mask: u8) -> String {
        let base = if op.op_type == 4 {
            let n = mask_count(mask);
            let mut comps = Vec::with_capacity(n);
            for i in 0..4u32 {
                if (mask & (1u8.wrapping_shl(i))) != 0 {
                    let c = op.swizzle[i as usize].min(3) as usize;
                    comps.push(fmt_f32(op.imm32[c]));
                }
            }
            if comps.len() == 1 {
                comps[0].clone()
            } else {
                format!("{}({})", vec_ty(comps.len(), ""), comps.join(", "))
            }
        } else {
            let v = self.raw_operand_vec4(op);
            let sw = swizzle_for_mask(op.swizzle, mask);
            format!("({v}).{sw}")
        };
        let mut expr = base;
        if op.abs {
            expr = format!("abs({expr})");
        }
        if op.negate {
            expr = format!("(-({expr}))");
        }
        expr
    }

    fn src_uint(&self, op: &Operand, mask: u8) -> String {
        if op.op_type == 4 && !op.negate && !op.abs {
            let mut comps = Vec::new();
            for i in 0..4u32 {
                if (mask & (1u8.wrapping_shl(i))) != 0 {
                    let c = op.swizzle[i as usize].min(3) as usize;
                    comps.push(format!("0x{:08x}u", op.imm32[c]));
                }
            }
            if comps.len() == 1 {
                return comps[0].clone();
            }
            return format!("{}({})", vec_ty(comps.len(), "u"), comps.join(", "));
        }
        let v = self.raw_operand_vec4(op);
        let sw = swizzle_for_mask(op.swizzle, mask);
        format!("floatBitsToUint(({v}).{sw})")
    }

    fn src_int(&self, op: &Operand, mask: u8) -> String {
        if op.op_type == 4 && !op.negate && !op.abs {
            let mut comps = Vec::new();
            for i in 0..4u32 {
                if (mask & (1u8.wrapping_shl(i))) != 0 {
                    let c = op.swizzle[i as usize].min(3) as usize;
                    comps.push(format!("{}", op.imm32[c] as i32));
                }
            }
            if comps.len() == 1 {
                return comps[0].clone();
            }
            return format!("{}({})", vec_ty(comps.len(), "i"), comps.join(", "));
        }
        let v = self.raw_operand_vec4(op);
        let sw = swizzle_for_mask(op.swizzle, mask);
        let mut expr = format!("floatBitsToInt(({v}).{sw})");
        if op.abs {
            expr = format!("abs({expr})");
        }
        if op.negate {
            expr = format!("(-({expr}))");
        }
        expr
    }

    fn dst_lhs(&mut self, dst: &Operand) -> Option<(String, u8)> {
        if dst.is_null() {
            return None;
        }
        match dst.op_type {
            0 => {
                let r = dst.first_imm();
                if r + 1 > self.num_temps {
                    self.num_temps = r + 1;
                }
                let m = dst.write_mask & 0xF;
                Some((format!("r{r}.{}", mask_to_str(m)), m))
            }
            2 => {
                let r = dst.first_imm();
                self.decl_outputs.insert(r);
                let m = dst.write_mask & 0xF;
                Some((format!("o_reg{r}.{}", mask_to_str(m)), m))
            }
            3 => {
                let bank = dst.first_imm();
                let elem = dst
                    .indices
                    .get(1)
                    .map(|i| self.index_expr(i))
                    .unwrap_or_else(|| "0".into());
                let m = dst.write_mask & 0xF;
                Some((format!("x{bank}[{elem}].{}", mask_to_str(m)), m))
            }
            12 | 38 | 39 => {
                self.uses_depth_out = true;
                Some(("o_depth".into(), 0x1))
            }
            _ => None,
        }
    }

    fn store_float(&mut self, dst: &Operand, rhs: &str, sat: bool) {
        let Some((lhs, _)) = self.dst_lhs(dst) else {
            return;
        };
        if sat {
            self.emit_line(&format!("{lhs} = clamp({rhs}, 0.0, 1.0);"));
        } else {
            self.emit_line(&format!("{lhs} = {rhs};"));
        }
    }

    fn store_uint(&mut self, dst: &Operand, rhs: &str) {
        let Some((lhs, _)) = self.dst_lhs(dst) else {
            return;
        };
        self.emit_line(&format!("{lhs} = uintBitsToFloat({rhs});"));
    }

    fn store_int(&mut self, dst: &Operand, rhs: &str) {
        let Some((lhs, _)) = self.dst_lhs(dst) else {
            return;
        };
        self.emit_line(&format!("{lhs} = intBitsToFloat({rhs});"));
    }

    fn store_bool_mask(&mut self, dst: &Operand, cond_expr: &str) {
        let Some((lhs, mask)) = self.dst_lhs(dst) else {
            return;
        };
        let n = mask_count(mask);
        if n == 1 {
            self.emit_line(&format!(
                "{lhs} = uintBitsToFloat(({cond_expr}) ? 0xFFFFFFFFu : 0u);"
            ));
        } else {
            let u = vec_ty(n, "u");
            self.emit_line(&format!(
                "{lhs} = uintBitsToFloat(({u}({cond_expr}) * 0xFFFFFFFFu));"
            ));
        }
    }

    fn finalize_glsl(&self) -> String {
        let mut out = String::with_capacity(self.body.len() + 2048);
        out.push_str("#version 430 core\n");

        if self.stage == ShaderStage::Compute {
            let _ = writeln!(
                out,
                "layout(local_size_x = {}, local_size_y = {}, local_size_z = {}) in;",
                self.thread_group[0].max(1),
                self.thread_group[1].max(1),
                self.thread_group[2].max(1),
            );
        }

        let mut all_in_regs: BTreeSet<u32> = self.decl_inputs.clone();
        for e in &self.inputs {
            all_in_regs.insert(e.register);
        }
        for reg in all_in_regs {
            let sv = self.in_sv.get(&reg).copied().unwrap_or(0);
            match self.stage {
                ShaderStage::Vertex => {
                    if sv == 6 || sv == 8 {
                        continue;
                    }
                    let _ = writeln!(out, "layout(location = {reg}) in vec4 v_in{reg};");
                }
                ShaderStage::Pixel => {
                    if sv == 1 || sv == 9 {
                        continue;
                    }
                    let qual = match self.ps_interp.get(&reg).copied().unwrap_or(2) {
                        1 => "flat ",
                        4 | 5 => "noperspective ",
                        _ => "",
                    };
                    let _ = writeln!(out, "layout(location = {reg}) {qual}in vec4 v_in{reg};");
                }
                _ => {}
            }
        }

        let mut all_out_regs: BTreeSet<u32> = self.decl_outputs.clone();
        for e in &self.outputs {
            all_out_regs.insert(e.register);
        }
        for &reg in &all_out_regs {
            let sv = self.out_sv.get(&reg).copied().unwrap_or(0);
            match self.stage {
                ShaderStage::Vertex => {
                    if sv != 1 {
                        let is_int = self.outputs.iter().any(|e| {
                            e.register == reg
                                && matches!(
                                    e.component_type,
                                    ComponentType::Uint32 | ComponentType::Sint32
                                )
                        });
                        let qual = if is_int { "flat " } else { "" };
                        let _ =
                            writeln!(out, "layout(location = {reg}) {qual}out vec4 v_out{reg};");
                    }
                }
                ShaderStage::Pixel => {
                    let _ = writeln!(out, "layout(location = {reg}) out vec4 o_rt{reg};");
                }
                _ => {}
            }
        }

        let cb_base = match self.stage {
            ShaderStage::Vertex => VS_CB_BINDING_BASE,
            ShaderStage::Pixel => PS_CB_BINDING_BASE,
            _ => CS_CB_BINDING_BASE,
        };
        for (&slot, &vec_count) in &self.cb_decls {
            let count = vec_count.clamp(1, 4096);
            let binding = cb_base + slot;
            let (blk, var) = if self.stage == ShaderStage::Pixel {
                (format!("PS_CB_{slot}"), format!("ps_cb{slot}"))
            } else {
                (format!("CB_{slot}"), format!("cb{slot}"))
            };
            let _ = writeln!(
                out,
                "layout(std140, binding = {binding}) uniform {blk} {{ vec4 {var}[{count}]; }};"
            );
        }

        let tex_base = match self.stage {
            ShaderStage::Vertex => VS_TEX_UNIT_BASE,
            ShaderStage::Pixel => PS_TEX_UNIT_BASE,
            _ => CS_TEX_UNIT_BASE,
        };
        for (&slot, info) in &self.res_decls {
            match info.dim {
                ResourceDim::RawBuffer | ResourceDim::StructuredBuffer => {
                    let (blk, var) = if self.stage == ShaderStage::Vertex {
                        (format!("VS_SRV_BUF_{slot}"), format!("vs_t_buf{slot}"))
                    } else {
                        (format!("SRV_BUF_{slot}"), format!("t_buf{slot}"))
                    };
                    let _ = writeln!(
                        out,
                        "layout(std430, binding = {}) readonly buffer {blk} {{ uint {var}[]; }};",
                        slot + 8
                    );
                }
                _ => {
                    let unit = tex_base + slot;
                    let sty = info.dim.glsl_sampler_type();
                    let tname = self.tex_name(slot);
                    let _ = writeln!(out, "layout(binding = {unit}) uniform {sty} {tname};");
                }
            }
        }

        for (&slot, uav) in &self.uav_decls {
            if uav.is_typed {
                let fmt = match uav.return_type {
                    3 => "rgba32i",
                    4 => "rgba32ui",
                    _ => "rgba32f",
                };
                let img_ty = match (uav.dim, uav.return_type) {
                    (ResourceDim::Texture1D, 3) => "iimage1D",
                    (ResourceDim::Texture1D, 4) => "uimage1D",
                    (ResourceDim::Texture1D, _) => "image1D",
                    (ResourceDim::Texture3D, 3) => "iimage3D",
                    (ResourceDim::Texture3D, 4) => "uimage3D",
                    (ResourceDim::Texture3D, _) => "image3D",
                    (_, 3) => "iimage2D",
                    (_, 4) => "uimage2D",
                    _ => "image2D",
                };
                let _ = writeln!(
                    out,
                    "layout(binding = {slot}, {fmt}) uniform {img_ty} uav{slot};"
                );
            } else {
                let _ = writeln!(
                    out,
                    "layout(std430, binding = {slot}) buffer UAV_BUF_{slot} {{ uint uav_buf{slot}[]; }};"
                );
            }
        }

        for (&slot, &dwords) in &self.tgsm_decls {
            let n = dwords.max(1);
            let _ = writeln!(out, "shared uint g{slot}[{n}];");
        }

        if !self.icb_data.is_empty() {
            let _ = writeln!(out, "const vec4 icb[{}] = vec4[](", self.icb_data.len());
            for (i, v) in self.icb_data.iter().enumerate() {
                let comma = if i + 1 < self.icb_data.len() { "," } else { "" };
                let _ = writeln!(
                    out,
                    "    vec4({}, {}, {}, {}){comma}",
                    fmt_f32(v[0]),
                    fmt_f32(v[1]),
                    fmt_f32(v[2]),
                    fmt_f32(v[3])
                );
            }
            out.push_str(");\n");
        }

        out.push_str("void gb_epilogue(");
        let mut ep_params = Vec::new();
        for &reg in &all_out_regs {
            ep_params.push(format!("vec4 o_reg{reg}"));
        }
        if self.uses_depth_out {
            ep_params.push("float o_depth".into());
        }
        out.push_str(&ep_params.join(", "));
        out.push_str(") {\n");
        for &reg in &all_out_regs {
            let sv = self.out_sv.get(&reg).copied().unwrap_or(0);
            match self.stage {
                ShaderStage::Vertex => {
                    if sv == 1 {
                        let _ = writeln!(
                            out,
                            "    gl_Position = vec4(o_reg{reg}.x, -o_reg{reg}.y, o_reg{reg}.z * 2.0 - o_reg{reg}.w, o_reg{reg}.w);"
                        );
                    } else {
                        let _ = writeln!(out, "    v_out{reg} = o_reg{reg};");
                    }
                }
                ShaderStage::Pixel => {
                    let _ = writeln!(out, "    o_rt{reg} = o_reg{reg};");
                }
                _ => {}
            }
        }
        if self.uses_depth_out {
            out.push_str("    gl_FragDepth = o_depth;\n");
        }
        out.push_str("}\n");

        out.push_str("void main() {\n");
        for r in 0..self.num_temps {
            let _ = writeln!(out, "    vec4 r{r} = vec4(0.0);");
        }
        for (&bank, &len) in &self.indexable_temps {
            let _ = writeln!(out, "    vec4 x{bank}[{}];", len.max(1));
        }
        for &reg in &all_out_regs {
            let _ = writeln!(out, "    vec4 o_reg{reg} = vec4(0.0);");
        }
        if self.uses_depth_out {
            out.push_str("    float o_depth = 0.0;\n");
        }

        let mut ep_args = Vec::new();
        for &reg in &all_out_regs {
            ep_args.push(format!("o_reg{reg}"));
        }
        if self.uses_depth_out {
            ep_args.push("o_depth".into());
        }
        let ep_call = format!("gb_epilogue({});", ep_args.join(", "));
        out.push_str(&self.body.replace("__GB_EPILOGUE__;", &ep_call));
        let _ = writeln!(out, "    {ep_call}");
        out.push_str("}\n");
        out
    }
}

/// Compile a raw DXBC binary container (SM 4.0 / 5.0 VS, PS, or CS) into GLSL 4.30 core.
pub fn compile_dxbc_to_glsl(bytes: &[u8]) -> Result<CompiledDxbc, String> {
    let container = parse_dxbc_container(bytes)?;
    let sb = container.shader_bytes;
    if sb.len() < 8 || !sb.len().is_multiple_of(4) {
        return Err("invalid SHDR/SHEX chunk length".into());
    }
    let mut tokens = Vec::with_capacity(sb.len() / 4);
    for chunk in sb.as_chunks::<4>().0 {
        tokens.push(u32::from_le_bytes(*chunk));
    }
    compile_shex_tokens_to_glsl(&tokens, container.inputs, container.outputs, container.rdef)
}

/// Compile a raw SM 4.0 / 5.0 `SHDR`/`SHEX` token stream (as passed directly to WDDM
/// `CreateVertexShader` / `CreatePixelShader` / `CreateComputeShader` by `d3d11.dll`)
/// into GLSL 4.30 core.
pub fn compile_shex_tokens_to_glsl(
    tokens: &[u32],
    inputs: Vec<SignatureElement>,
    outputs: Vec<SignatureElement>,
    rdef: Option<RdefInfo>,
) -> Result<CompiledDxbc, String> {
    if tokens.len() < 2 {
        return Err("SHDR/SHEX token stream too small".into());
    }

    let ver = tokens[0];
    let minor = (ver & 0xF) as u8;
    let major = ((ver >> 4) & 0xF) as u8;
    let stage = match (ver >> 16) & 0xFFFF {
        0 => ShaderStage::Pixel,
        1 => ShaderStage::Vertex,
        2 => ShaderStage::Geometry,
        3 => ShaderStage::Hull,
        4 => ShaderStage::Domain,
        5 => ShaderStage::Compute,
        other => return Err(format!("unsupported DXBC program type: {other}")),
    };
    let declared_len = (tokens[1] as usize).min(tokens.len());
    let mut ctx = ShaderEmitCtx::new(stage, inputs, outputs);

    let mut pc = 2usize;
    while pc < declared_len {
        let op_tok = tokens[pc];
        let opcode = op_tok & 0x7FF;
        let sat = (op_tok & (1u32.wrapping_shl(13))) != 0;
        let test_nonzero = ((op_tok >> 18) & 1) != 0;

        if opcode == 0x35 {
            let custom_class = (op_tok >> 11) & 0x1FFF;
            if pc + 2 > declared_len {
                break;
            }
            let clen = (tokens[pc + 1] as usize).max(2);
            let next_pc = (pc + clen).min(declared_len);
            if custom_class == 3 {
                let payload = &tokens[pc + 2..next_pc];
                for &quad in payload.as_chunks::<4>().0 {
                    ctx.icb_data.push(quad);
                }
            }
            pc = next_pc;
            continue;
        }

        let inst_len = ((op_tok >> 24) & 0x7F) as usize;
        if inst_len == 0 || pc + inst_len > declared_len {
            break;
        }
        let next_pc = pc + inst_len;
        let mut cur = pc + 1;

        let mut ext = (op_tok & 0x8000_0000) != 0;
        let mut sample_offset: Option<[i32; 3]> = None;
        while ext && cur < next_pc {
            let et = tokens[cur];
            cur += 1;
            ext = (et & 0x8000_0000) != 0;
            if (et & 0x3F) == 1 {
                let sext4 = |v: u32| -> i32 {
                    let x = (v & 0xF) as i32;
                    if x >= 8 { x - 16 } else { x }
                };
                sample_offset = Some([sext4(et >> 9), sext4(et >> 13), sext4(et >> 17)]);
            }
        }

        match opcode {
            // ---------------- Declarations ----------------
            0x68 => {
                if cur < next_pc {
                    ctx.num_temps = ctx.num_temps.max(tokens[cur]);
                }
            }
            0x69 => {
                if cur + 2 <= next_pc {
                    ctx.indexable_temps.insert(tokens[cur], tokens[cur + 1]);
                }
            }
            0x59 => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    let size = op.second_imm().unwrap_or(1024).max(1);
                    ctx.cb_decls.insert(slot, size);
                }
            }
            0x58 => {
                let dim = ResourceDim::from_sb((op_tok >> 11) & 0x1F);
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    let ret_ty = if cur < next_pc { tokens[cur] & 0xF } else { 5 };
                    ctx.res_decls.insert(
                        slot,
                        ResourceBindingInfo {
                            slot,
                            dim,
                            return_type: ret_ty,
                            stride: 0,
                        },
                    );
                }
            }
            0x5A => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    ctx.samplers.insert(op.first_imm());
                }
            }
            0x5F..=0x64 => {
                let interp = (op_tok >> 11) & 0xF;
                if let Ok(op) = decode_operand(tokens, &mut cur)
                    && op.op_type == 1
                {
                    let reg = op.first_imm();
                    ctx.decl_inputs.insert(reg);
                    if matches!(opcode, 0x62..=0x64) {
                        ctx.ps_interp.insert(reg, interp);
                    }
                    if matches!(opcode, 0x60 | 0x61 | 0x63 | 0x64) && cur < next_pc {
                        let sv = tokens[cur];
                        ctx.in_sv.insert(reg, sv);
                        if sv == 1 && ctx.stage == ShaderStage::Pixel {
                            ctx.uses_vpos_in = true;
                        }
                    }
                }
            }
            0x65..=0x67 => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    if op.op_type == 2 {
                        let reg = op.first_imm();
                        ctx.decl_outputs.insert(reg);
                        if matches!(opcode, 0x66 | 0x67) && cur < next_pc {
                            ctx.out_sv.insert(reg, tokens[cur]);
                        }
                    } else if matches!(op.op_type, 12 | 38 | 39) {
                        ctx.uses_depth_out = true;
                    }
                }
            }
            0x6A | 0x5B | 0x5C | 0x5D | 0x5E => {}
            0x9B => {
                if cur + 3 <= next_pc {
                    ctx.thread_group = [tokens[cur], tokens[cur + 1], tokens[cur + 2]];
                }
            }
            0x9C => {
                let dim = ResourceDim::from_sb((op_tok >> 11) & 0x1F);
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    let ret_ty = if cur < next_pc { tokens[cur] & 0xF } else { 5 };
                    ctx.uav_decls.insert(
                        slot,
                        UavBindingInfo {
                            slot,
                            dim,
                            return_type: ret_ty,
                            stride: 0,
                            is_typed: true,
                        },
                    );
                }
            }
            0x9D => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    ctx.uav_decls.insert(
                        slot,
                        UavBindingInfo {
                            slot,
                            dim: ResourceDim::RawBuffer,
                            return_type: 4,
                            stride: 4,
                            is_typed: false,
                        },
                    );
                }
            }
            0x9E => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    let stride = if cur < next_pc { tokens[cur] } else { 4 };
                    ctx.uav_decls.insert(
                        slot,
                        UavBindingInfo {
                            slot,
                            dim: ResourceDim::StructuredBuffer,
                            return_type: 4,
                            stride,
                            is_typed: false,
                        },
                    );
                }
            }
            0x9F => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    let bytes = if cur < next_pc { tokens[cur] } else { 4 };
                    ctx.tgsm_decls.insert(slot, bytes.div_ceil(4));
                    ctx.tgsm_strides.insert(slot, 4);
                }
            }
            0xA0 => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    let stride = if cur < next_pc { tokens[cur] } else { 4 };
                    let count = if cur + 1 < next_pc {
                        tokens[cur + 1]
                    } else {
                        1
                    };
                    ctx.tgsm_decls
                        .insert(slot, stride.saturating_mul(count).div_ceil(4));
                    ctx.tgsm_strides.insert(slot, stride.max(4));
                }
            }
            0xA1 => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    ctx.res_decls.insert(
                        slot,
                        ResourceBindingInfo {
                            slot,
                            dim: ResourceDim::RawBuffer,
                            return_type: 4,
                            stride: 4,
                        },
                    );
                }
            }
            0xA2 => {
                if let Ok(op) = decode_operand(tokens, &mut cur) {
                    let slot = op.first_imm();
                    let stride = if cur < next_pc { tokens[cur] } else { 4 };
                    ctx.res_decls.insert(
                        slot,
                        ResourceBindingInfo {
                            slot,
                            dim: ResourceDim::StructuredBuffer,
                            return_type: 4,
                            stride,
                        },
                    );
                }
            }

            // ---------------- Floating-point ALU ----------------
            0x36 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let src = decode_operand(tokens, &mut cur)?;
                let rhs = ctx.src_float(&src, dst.write_mask);
                ctx.store_float(&dst, &rhs, sat);
            }
            0x37 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let cond = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let n = mask_count(m);
                let c_u = ctx.src_uint(&cond, m);
                let va = ctx.src_float(&a, m);
                let vb = ctx.src_float(&b, m);
                let rhs = if n == 1 {
                    format!("(({c_u} != 0u) ? ({va}) : ({vb}))")
                } else {
                    let u = vec_ty(n, "u");
                    format!("mix({vb}, {va}, notEqual({c_u}, {u}(0u)))")
                };
                ctx.store_float(&dst, &rhs, sat);
            }
            0x00 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!("({} + {})", ctx.src_float(&a, m), ctx.src_float(&b, m));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x38 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!("({} * {})", ctx.src_float(&a, m), ctx.src_float(&b, m));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x32 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let c = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!(
                    "({} * {} + {})",
                    ctx.src_float(&a, m),
                    ctx.src_float(&b, m),
                    ctx.src_float(&c, m)
                );
                ctx.store_float(&dst, &rhs, sat);
            }
            0x0E => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!("({} / {})", ctx.src_float(&a, m), ctx.src_float(&b, m));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x0F..=0x11 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let dot_mask = match opcode {
                    0x0F => 0x3,
                    0x10 => 0x7,
                    _ => 0xF,
                };
                let d = format!(
                    "dot({}, {})",
                    ctx.src_float(&a, dot_mask),
                    ctx.src_float(&b, dot_mask)
                );
                let n = mask_count(dst.write_mask);
                let rhs = if n == 1 {
                    d
                } else {
                    format!("{}({d})", vec_ty(n, ""))
                };
                ctx.store_float(&dst, &rhs, sat);
            }
            0x44 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("inversesqrt({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x4B => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("sqrt({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x81 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("(1.0 / ({}))", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x33 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!("min({}, {})", ctx.src_float(&a, m), ctx.src_float(&b, m));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x34 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!("max({}, {})", ctx.src_float(&a, m), ctx.src_float(&b, m));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x19 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("exp2({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x2F => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("log2({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x1A => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("fract({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x40 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("roundEven({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x41 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("floor({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x42 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("ceil({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x43 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("trunc({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x4D => {
                let dst_sin = decode_operand(tokens, &mut cur)?;
                let dst_cos = decode_operand(tokens, &mut cur)?;
                let src = decode_operand(tokens, &mut cur)?;
                if !dst_sin.is_null() {
                    let rhs = format!("sin({})", ctx.src_float(&src, dst_sin.write_mask));
                    ctx.store_float(&dst_sin, &rhs, sat);
                }
                if !dst_cos.is_null() {
                    let rhs = format!("cos({})", ctx.src_float(&src, dst_cos.write_mask));
                    ctx.store_float(&dst_cos, &rhs, sat);
                }
            }
            0x0B | 0x7A | 0x7B => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("dFdx({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x0C | 0x7C | 0x7D => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("dFdy({})", ctx.src_float(&a, dst.write_mask));
                ctx.store_float(&dst, &rhs, sat);
            }

            // ---------------- Float Comparisons ----------------
            0x31 | 0x1D | 0x18 | 0x39 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let n = mask_count(m);
                let va = ctx.src_float(&a, m);
                let vb = ctx.src_float(&b, m);
                let cond = if n == 1 {
                    let op_s = match opcode {
                        0x31 => "<",
                        0x1D => ">=",
                        0x18 => "==",
                        _ => "!=",
                    };
                    format!("({va} {op_s} {vb})")
                } else {
                    let fn_s = match opcode {
                        0x31 => "lessThan",
                        0x1D => "greaterThanEqual",
                        0x18 => "equal",
                        _ => "notEqual",
                    };
                    format!("{fn_s}({va}, {vb})")
                };
                ctx.store_bool_mask(&dst, &cond);
            }

            // ---------------- Bitwise & Integer ALU ----------------
            0x01 | 0x3C | 0x57 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let op_s = match opcode {
                    0x01 => "&",
                    0x3C => "|",
                    _ => "^",
                };
                let rhs = format!("({} {op_s} {})", ctx.src_uint(&a, m), ctx.src_uint(&b, m));
                ctx.store_uint(&dst, &rhs);
            }
            0x3B => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("(~({}))", ctx.src_uint(&a, dst.write_mask));
                ctx.store_uint(&dst, &rhs);
            }
            0x29 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!(
                    "({} {SHL_OP} ({} & 31u))",
                    ctx.src_int(&a, m),
                    ctx.src_uint(&b, m)
                );
                ctx.store_int(&dst, &rhs);
            }
            0x2A => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!(
                    "({} >> ({} & 31u))",
                    ctx.src_int(&a, m),
                    ctx.src_uint(&b, m)
                );
                ctx.store_int(&dst, &rhs);
            }
            0x55 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!(
                    "({} >> ({} & 31u))",
                    ctx.src_uint(&a, m),
                    ctx.src_uint(&b, m)
                );
                ctx.store_uint(&dst, &rhs);
            }
            0x1E => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!("({} + {})", ctx.src_int(&a, m), ctx.src_int(&b, m));
                ctx.store_int(&dst, &rhs);
            }
            0x28 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("(-({}))", ctx.src_int(&a, dst.write_mask));
                ctx.store_int(&dst, &rhs);
            }
            0x23 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let c = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!(
                    "({} * {} + {})",
                    ctx.src_int(&a, m),
                    ctx.src_int(&b, m),
                    ctx.src_int(&c, m)
                );
                ctx.store_int(&dst, &rhs);
            }
            0x52 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let c = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let rhs = format!(
                    "({} * {} + {})",
                    ctx.src_uint(&a, m),
                    ctx.src_uint(&b, m),
                    ctx.src_uint(&c, m)
                );
                ctx.store_uint(&dst, &rhs);
            }
            0x26 => {
                let dst_hi = decode_operand(tokens, &mut cur)?;
                let dst_lo = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                if let Some((lhs_hi, m)) = ctx.dst_lhs(&dst_hi) {
                    let ity = vec_ty(mask_count(m), "i");
                    ctx.emit_line(&format!(
                        "{{ {ity} _gb_hi; {ity} _gb_lo; imulExtended({}, {}, _gb_hi, _gb_lo); {lhs_hi} = intBitsToFloat(_gb_hi); }}",
                        ctx.src_int(&a, m),
                        ctx.src_int(&b, m)
                    ));
                }
                if !dst_lo.is_null() {
                    let m = dst_lo.write_mask;
                    let rhs = format!("({} * {})", ctx.src_int(&a, m), ctx.src_int(&b, m));
                    ctx.store_int(&dst_lo, &rhs);
                }
            }
            0x51 => {
                let dst_hi = decode_operand(tokens, &mut cur)?;
                let dst_lo = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                if let Some((lhs_hi, m)) = ctx.dst_lhs(&dst_hi) {
                    let uty = vec_ty(mask_count(m), "u");
                    ctx.emit_line(&format!(
                        "{{ {uty} _gb_hi; {uty} _gb_lo; umulExtended({}, {}, _gb_hi, _gb_lo); {lhs_hi} = uintBitsToFloat(_gb_hi); }}",
                        ctx.src_uint(&a, m),
                        ctx.src_uint(&b, m)
                    ));
                }
                if !dst_lo.is_null() {
                    let m = dst_lo.write_mask;
                    let rhs = format!("({} * {})", ctx.src_uint(&a, m), ctx.src_uint(&b, m));
                    ctx.store_uint(&dst_lo, &rhs);
                }
            }
            0x4E => {
                let dst_q = decode_operand(tokens, &mut cur)?;
                let dst_r = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                if !dst_q.is_null() {
                    let m = dst_q.write_mask;
                    let rhs = format!("({} / {})", ctx.src_uint(&a, m), ctx.src_uint(&b, m));
                    ctx.store_uint(&dst_q, &rhs);
                }
                if !dst_r.is_null() {
                    let m = dst_r.write_mask;
                    let rhs = format!("({} % {})", ctx.src_uint(&a, m), ctx.src_uint(&b, m));
                    ctx.store_uint(&dst_r, &rhs);
                }
            }
            0x24 | 0x25 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let f = if opcode == 0x24 { "max" } else { "min" };
                let rhs = format!("{f}({}, {})", ctx.src_int(&a, m), ctx.src_int(&b, m));
                ctx.store_int(&dst, &rhs);
            }
            0x53 | 0x54 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let f = if opcode == 0x53 { "max" } else { "min" };
                let rhs = format!("{f}({}, {})", ctx.src_uint(&a, m), ctx.src_uint(&b, m));
                ctx.store_uint(&dst, &rhs);
            }
            0x20 | 0x27 | 0x21 | 0x22 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let n = mask_count(m);
                let va = ctx.src_int(&a, m);
                let vb = ctx.src_int(&b, m);
                let cond = if n == 1 {
                    let op_s = match opcode {
                        0x20 => "==",
                        0x27 => "!=",
                        0x21 => ">=",
                        _ => "<",
                    };
                    format!("({va} {op_s} {vb})")
                } else {
                    let fn_s = match opcode {
                        0x20 => "equal",
                        0x27 => "notEqual",
                        0x21 => "greaterThanEqual",
                        _ => "lessThan",
                    };
                    format!("{fn_s}({va}, {vb})")
                };
                ctx.store_bool_mask(&dst, &cond);
            }
            0x4F | 0x50 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let n = mask_count(m);
                let va = ctx.src_uint(&a, m);
                let vb = ctx.src_uint(&b, m);
                let cond = if n == 1 {
                    let op_s = if opcode == 0x4F { "<" } else { ">=" };
                    format!("({va} {op_s} {vb})")
                } else {
                    let fn_s = if opcode == 0x4F {
                        "lessThan"
                    } else {
                        "greaterThanEqual"
                    };
                    format!("{fn_s}({va}, {vb})")
                };
                ctx.store_bool_mask(&dst, &cond);
            }
            0x1B => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let ity = vec_ty(mask_count(m), "i");
                let rhs = format!("{ity}({})", ctx.src_float(&a, m));
                ctx.store_int(&dst, &rhs);
            }
            0x1C => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let uty = vec_ty(mask_count(m), "u");
                let rhs = format!("{uty}({})", ctx.src_float(&a, m));
                ctx.store_uint(&dst, &rhs);
            }
            0x2B => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let fty = vec_ty(mask_count(m), "");
                let rhs = format!("{fty}({})", ctx.src_int(&a, m));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x56 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let fty = vec_ty(mask_count(m), "");
                let rhs = format!("{fty}({})", ctx.src_uint(&a, m));
                ctx.store_float(&dst, &rhs, sat);
            }
            0x86 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("bitCount({})", ctx.src_uint(&a, dst.write_mask));
                ctx.store_int(&dst, &rhs);
            }
            0x87 | 0x89 => {
                // firstbit_hi (unsigned) / firstbit_shi (signed): bit offset from MSB, or -1 if 0 (or -1 for signed)
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                if let Some((lhs, m)) = ctx.dst_lhs(&dst) {
                    let n = mask_count(m);
                    let src_e = if opcode == 0x87 {
                        ctx.src_uint(&a, m)
                    } else {
                        ctx.src_int(&a, m)
                    };
                    let ity = vec_ty(n, "i");
                    if n == 1 {
                        ctx.emit_line(&format!(
                            "{{ int _gb_msb = findMSB({src_e}); {lhs} = intBitsToFloat((_gb_msb < 0) ? -1 : (31 - _gb_msb)); }}"
                        ));
                    } else {
                        ctx.emit_line(&format!(
                            "{{ {ity} _gb_msb = findMSB({src_e}); {ity} _gb_neg = {ity}(lessThan(_gb_msb, {ity}(0))); {lhs} = intBitsToFloat((_gb_neg * {ity}(-1)) + (({ity}(1) - _gb_neg) * ({ity}(31) - _gb_msb))); }}"
                        ));
                    }
                }
            }
            0x88 => {
                // firstbit_lo
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("findLSB({})", ctx.src_uint(&a, dst.write_mask));
                ctx.store_int(&dst, &rhs);
            }
            0x8A | 0x8B => {
                // ibfe / ubfe: dst, width, offset, value
                let dst = decode_operand(tokens, &mut cur)?;
                let width = decode_operand(tokens, &mut cur)?;
                let offset = decode_operand(tokens, &mut cur)?;
                let val = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let signed = opcode == 0x8A;
                let mut comps = Vec::new();
                for c in 0..4u32 {
                    let bit = 1u8.wrapping_shl(c);
                    if (m & bit) != 0 {
                        let v_c = if signed {
                            ctx.src_int(&val, bit)
                        } else {
                            ctx.src_uint(&val, bit)
                        };
                        let o_c = ctx.src_uint(&offset, bit);
                        let w_c = ctx.src_uint(&width, bit);
                        comps.push(format!(
                            "bitfieldExtract({v_c}, int({o_c} & 31u), int({w_c} & 31u))"
                        ));
                    }
                }
                if signed {
                    let rhs = if comps.len() == 1 {
                        comps[0].clone()
                    } else {
                        format!("{}({})", vec_ty(comps.len(), "i"), comps.join(", "))
                    };
                    ctx.store_int(&dst, &rhs);
                } else {
                    let rhs = if comps.len() == 1 {
                        comps[0].clone()
                    } else {
                        format!("{}({})", vec_ty(comps.len(), "u"), comps.join(", "))
                    };
                    ctx.store_uint(&dst, &rhs);
                }
            }
            0x8C => {
                // bfi: dst, width, offset, insert, base
                let dst = decode_operand(tokens, &mut cur)?;
                let width = decode_operand(tokens, &mut cur)?;
                let offset = decode_operand(tokens, &mut cur)?;
                let ins = decode_operand(tokens, &mut cur)?;
                let base = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let mut comps = Vec::new();
                for c in 0..4u32 {
                    let bit = 1u8.wrapping_shl(c);
                    if (m & bit) != 0 {
                        let b_c = ctx.src_uint(&base, bit);
                        let i_c = ctx.src_uint(&ins, bit);
                        let o_c = ctx.src_uint(&offset, bit);
                        let w_c = ctx.src_uint(&width, bit);
                        comps.push(format!(
                            "bitfieldInsert({b_c}, {i_c}, int({o_c} & 31u), int({w_c} & 31u))"
                        ));
                    }
                }
                let rhs = if comps.len() == 1 {
                    comps[0].clone()
                } else {
                    format!("{}({})", vec_ty(comps.len(), "u"), comps.join(", "))
                };
                ctx.store_uint(&dst, &rhs);
            }
            0x8D => {
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let rhs = format!("bitfieldReverse({})", ctx.src_uint(&a, dst.write_mask));
                ctx.store_uint(&dst, &rhs);
            }
            0x8E => {
                // swapc: dst0, dst1, cond, a, b
                let dst0 = decode_operand(tokens, &mut cur)?;
                let dst1 = decode_operand(tokens, &mut cur)?;
                let cond = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let b = decode_operand(tokens, &mut cur)?;
                let m = if !dst0.is_null() {
                    dst0.write_mask
                } else {
                    dst1.write_mask
                };
                let n = mask_count(m);
                let fty = vec_ty(n, "");
                let uty = vec_ty(n, "u");
                let c_u = ctx.src_uint(&cond, m);
                let va = ctx.src_float(&a, m);
                let vb = ctx.src_float(&b, m);
                let lhs0 = ctx.dst_lhs(&dst0).map(|(l, _)| l);
                let lhs1 = ctx.dst_lhs(&dst1).map(|(l, _)| l);
                let (e0, e1) = if n == 1 {
                    (
                        "((_gb_sc != 0u) ? _gb_sb : _gb_sa)".to_string(),
                        "((_gb_sc != 0u) ? _gb_sa : _gb_sb)".to_string(),
                    )
                } else {
                    (
                        format!("mix(_gb_sa, _gb_sb, notEqual(_gb_sc, {uty}(0u)))"),
                        format!("mix(_gb_sb, _gb_sa, notEqual(_gb_sc, {uty}(0u)))"),
                    )
                };
                let mut stmt =
                    format!("{{ {uty} _gb_sc = {c_u}; {fty} _gb_sa = {va}; {fty} _gb_sb = {vb}; ");
                if let Some(l0) = lhs0 {
                    let _ = write!(stmt, "{l0} = {e0}; ");
                }
                if let Some(l1) = lhs1 {
                    let _ = write!(stmt, "{l1} = {e1}; ");
                }
                stmt.push('}');
                ctx.emit_line(&stmt);
            }
            0x82 | 0xCB => {
                // f32tof16
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let mut comps = Vec::new();
                for c in 0..4u32 {
                    let bit = 1u8.wrapping_shl(c);
                    if (m & bit) != 0 {
                        comps.push(format!(
                            "packHalf2x16(vec2({}, 0.0))",
                            ctx.src_float(&a, bit)
                        ));
                    }
                }
                let rhs = if comps.len() == 1 {
                    comps[0].clone()
                } else {
                    format!("{}({})", vec_ty(comps.len(), "u"), comps.join(", "))
                };
                ctx.store_uint(&dst, &rhs);
            }
            0x83 | 0xCC => {
                // f16tof32
                let dst = decode_operand(tokens, &mut cur)?;
                let a = decode_operand(tokens, &mut cur)?;
                let m = dst.write_mask;
                let mut comps = Vec::new();
                for c in 0..4u32 {
                    let bit = 1u8.wrapping_shl(c);
                    if (m & bit) != 0 {
                        comps.push(format!("unpackHalf2x16({}).x", ctx.src_uint(&a, bit)));
                    }
                }
                let rhs = if comps.len() == 1 {
                    comps[0].clone()
                } else {
                    format!("{}({})", vec_ty(comps.len(), ""), comps.join(", "))
                };
                ctx.store_float(&dst, &rhs, sat);
            }

            // ---------------- Texture Sampling & Loads ----------------
            0x45..=0x4A => {
                let dst = decode_operand(tokens, &mut cur)?;
                let coord = decode_operand(tokens, &mut cur)?;
                let res = decode_operand(tokens, &mut cur)?;
                let samp = decode_operand(tokens, &mut cur)?;
                let slot = res.first_imm();
                ctx.tex_samplers.entry(slot).or_insert(samp.first_imm());
                let tname = ctx.tex_name(slot);
                let dim = ctx
                    .res_decls
                    .get(&slot)
                    .map(|r| r.dim)
                    .unwrap_or(ResourceDim::Texture2D);
                let coord_mask = match dim.coord_components() {
                    1 => 0x1,
                    2 => 0x3,
                    3 => 0x7,
                    _ => 0xF,
                };
                let c_expr = ctx.src_float(&coord, coord_mask);
                let off_str = sample_offset.map(|off| match dim.coord_components() {
                    1 => format!("{}", off[0]),
                    2 => format!("ivec2({}, {})", off[0], off[1]),
                    _ => format!("ivec3({}, {}, {})", off[0], off[1], off[2]),
                });
                let sample_call = match opcode {
                    0x45 => {
                        if let Some(off_s) = off_str {
                            format!("textureOffset({tname}, {c_expr}, {off_s})")
                        } else {
                            format!("texture({tname}, {c_expr})")
                        }
                    }
                    0x46 => {
                        // sample_c
                        let ref_op = decode_operand(tokens, &mut cur)?;
                        let ref_v = ctx.src_float(&ref_op, 0x1);
                        let raw = if let Some(off_s) = off_str {
                            format!("textureOffset({tname}, {c_expr}, {off_s}).x")
                        } else {
                            format!("texture({tname}, {c_expr}).x")
                        };
                        format!("vec4(float(({ref_v}) <= ({raw})))")
                    }
                    0x47 => {
                        // sample_c_lz
                        let ref_op = decode_operand(tokens, &mut cur)?;
                        let ref_v = ctx.src_float(&ref_op, 0x1);
                        let raw = if let Some(off_s) = off_str {
                            format!("textureLodOffset({tname}, {c_expr}, 0.0, {off_s}).x")
                        } else {
                            format!("textureLod({tname}, {c_expr}, 0.0).x")
                        };
                        format!("vec4(float(({ref_v}) <= ({raw})))")
                    }
                    0x48 => {
                        let lod = decode_operand(tokens, &mut cur)?;
                        let lod_s = ctx.src_float(&lod, 0x1);
                        if let Some(off_s) = off_str {
                            format!("textureLodOffset({tname}, {c_expr}, {lod_s}, {off_s})")
                        } else {
                            format!("textureLod({tname}, {c_expr}, {lod_s})")
                        }
                    }
                    0x4A => {
                        let bias = decode_operand(tokens, &mut cur)?;
                        let bias_s = ctx.src_float(&bias, 0x1);
                        if let Some(off_s) = off_str {
                            format!("textureOffset({tname}, {c_expr}, {off_s}, {bias_s})")
                        } else {
                            format!("texture({tname}, {c_expr}, {bias_s})")
                        }
                    }
                    _ => {
                        let ddx = decode_operand(tokens, &mut cur)?;
                        let ddy = decode_operand(tokens, &mut cur)?;
                        let dx_s = ctx.src_float(&ddx, coord_mask);
                        let dy_s = ctx.src_float(&ddy, coord_mask);
                        if let Some(off_s) = off_str {
                            format!("textureGradOffset({tname}, {c_expr}, {dx_s}, {dy_s}, {off_s})")
                        } else {
                            format!("textureGrad({tname}, {c_expr}, {dx_s}, {dy_s})")
                        }
                    }
                };
                let sw = swizzle_for_mask(res.swizzle, dst.write_mask);
                let rhs = format!("({sample_call}).{sw}");
                ctx.store_float(&dst, &rhs, sat);
            }
            0x6D | 0x7E | 0x7F | 0x80 => {
                // gather4 / gather4_c / gather4_po / gather4_po_c
                let dst = decode_operand(tokens, &mut cur)?;
                let coord = decode_operand(tokens, &mut cur)?;
                let prog_off = if matches!(opcode, 0x7F | 0x80) {
                    Some(decode_operand(tokens, &mut cur)?)
                } else {
                    None
                };
                let res = decode_operand(tokens, &mut cur)?;
                let samp = decode_operand(tokens, &mut cur)?;
                let ref_op = if matches!(opcode, 0x7E | 0x80) {
                    Some(decode_operand(tokens, &mut cur)?)
                } else {
                    None
                };
                let slot = res.first_imm();
                ctx.tex_samplers.entry(slot).or_insert(samp.first_imm());
                let tname = ctx.tex_name(slot);
                let dim = ctx
                    .res_decls
                    .get(&slot)
                    .map(|r| r.dim)
                    .unwrap_or(ResourceDim::Texture2D);
                let coord_mask = match dim.coord_components() {
                    3 => 0x7,
                    4 => 0xF,
                    _ => 0x3,
                };
                let c_expr = ctx.src_float(&coord, coord_mask);
                let comp = res.swizzle[0].min(3);
                let gathered = if let Some(po) = prog_off {
                    format!(
                        "textureGatherOffset({tname}, {c_expr}, {}, {comp})",
                        ctx.src_int(&po, 0x3)
                    )
                } else if let Some(off) = sample_offset {
                    format!(
                        "textureGatherOffset({tname}, {c_expr}, ivec2({}, {}), {comp})",
                        off[0], off[1]
                    )
                } else {
                    format!("textureGather({tname}, {c_expr}, {comp})")
                };
                let final_v4 = if let Some(ref_v) = ref_op {
                    format!(
                        "vec4(lessThanEqual(vec4({}), {gathered}))",
                        ctx.src_float(&ref_v, 0x1)
                    )
                } else {
                    gathered
                };
                let sw = swizzle_for_mask([0, 1, 2, 3], dst.write_mask);
                ctx.store_float(&dst, &format!("({final_v4}).{sw}"), sat);
            }
            0x2D => {
                let dst = decode_operand(tokens, &mut cur)?;
                let addr = decode_operand(tokens, &mut cur)?;
                let res = decode_operand(tokens, &mut cur)?;
                let slot = res.first_imm();
                let tname = ctx.tex_name(slot);
                let dim = ctx
                    .res_decls
                    .get(&slot)
                    .map(|r| r.dim)
                    .unwrap_or(ResourceDim::Texture2D);
                let fetch = match dim {
                    ResourceDim::Buffer => {
                        format!("texelFetch({tname}, {})", ctx.src_int(&addr, 0x1))
                    }
                    ResourceDim::Texture1D => format!(
                        "texelFetch({tname}, {}, {})",
                        ctx.src_int(&addr, 0x1),
                        ctx.src_int(&addr, 0x8)
                    ),
                    ResourceDim::Texture3D | ResourceDim::Texture2DArray => format!(
                        "texelFetch({tname}, {}, {})",
                        ctx.src_int(&addr, 0x7),
                        ctx.src_int(&addr, 0x8)
                    ),
                    _ => format!(
                        "texelFetch({tname}, {}, {})",
                        ctx.src_int(&addr, 0x3),
                        ctx.src_int(&addr, 0x8)
                    ),
                };
                let sw = swizzle_for_mask(res.swizzle, dst.write_mask);
                let rhs = format!("({fetch}).{sw}");
                ctx.store_float(&dst, &rhs, sat);
            }
            0x2E => {
                // ld_ms dst, coord, res, sampleIdx
                let dst = decode_operand(tokens, &mut cur)?;
                let addr = decode_operand(tokens, &mut cur)?;
                let res = decode_operand(tokens, &mut cur)?;
                let samp_idx = decode_operand(tokens, &mut cur)?;
                let slot = res.first_imm();
                let tname = ctx.tex_name(slot);
                let dim = ctx
                    .res_decls
                    .get(&slot)
                    .map(|r| r.dim)
                    .unwrap_or(ResourceDim::Texture2DMS);
                let coord = if dim == ResourceDim::Texture2DMSArray {
                    ctx.src_int(&addr, 0x7)
                } else {
                    ctx.src_int(&addr, 0x3)
                };
                let fetch = format!(
                    "texelFetch({tname}, {coord}, {})",
                    ctx.src_int(&samp_idx, 0x1)
                );
                let sw = swizzle_for_mask(res.swizzle, dst.write_mask);
                ctx.store_float(&dst, &format!("({fetch}).{sw}"), sat);
            }
            0xA3 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let addr = decode_operand(tokens, &mut cur)?;
                let uav = decode_operand(tokens, &mut cur)?;
                let slot = uav.first_imm();
                let info = ctx.uav_decls.get(&slot).cloned();
                let dim = info
                    .as_ref()
                    .map(|u| u.dim)
                    .unwrap_or(ResourceDim::Texture2D);
                let ret_ty = info.as_ref().map(|u| u.return_type).unwrap_or(5);
                let coord = match dim {
                    ResourceDim::Texture1D => ctx.src_int(&addr, 0x1),
                    ResourceDim::Texture3D => ctx.src_int(&addr, 0x7),
                    _ => ctx.src_int(&addr, 0x3),
                };
                let sw = swizzle_for_mask(uav.swizzle, dst.write_mask);
                match ret_ty {
                    3 => ctx.store_int(&dst, &format!("(imageLoad(uav{slot}, {coord})).{sw}")),
                    4 => ctx.store_uint(&dst, &format!("(imageLoad(uav{slot}, {coord})).{sw}")),
                    _ => {
                        ctx.store_float(&dst, &format!("(imageLoad(uav{slot}, {coord})).{sw}"), sat)
                    }
                }
            }
            0xA4 => {
                let uav = decode_operand(tokens, &mut cur)?;
                let addr = decode_operand(tokens, &mut cur)?;
                let val = decode_operand(tokens, &mut cur)?;
                let slot = uav.first_imm();
                let info = ctx.uav_decls.get(&slot).cloned();
                let dim = info
                    .as_ref()
                    .map(|u| u.dim)
                    .unwrap_or(ResourceDim::Texture2D);
                let ret_ty = info.as_ref().map(|u| u.return_type).unwrap_or(5);
                let coord = match dim {
                    ResourceDim::Texture1D => ctx.src_int(&addr, 0x1),
                    ResourceDim::Texture3D => ctx.src_int(&addr, 0x7),
                    _ => ctx.src_int(&addr, 0x3),
                };
                let data_expr = match ret_ty {
                    3 => ctx.src_int(&val, 0xF),
                    4 => ctx.src_uint(&val, 0xF),
                    _ => ctx.src_float(&val, 0xF),
                };
                ctx.emit_line(&format!("imageStore(uav{slot}, {coord}, {data_expr});"));
            }
            0xA6 => {
                let uav = decode_operand(tokens, &mut cur)?;
                let byte_off = decode_operand(tokens, &mut cur)?;
                let val = decode_operand(tokens, &mut cur)?;
                let slot = uav.first_imm();
                let buf_name = if uav.op_type == 31 {
                    format!("g{slot}")
                } else {
                    format!("uav_buf{slot}")
                };
                let base_idx = format!("({} >> 2u)", ctx.src_uint(&byte_off, 0x1));
                for c in 0..4u32 {
                    let bit = 1u8.wrapping_shl(c);
                    if (uav.write_mask & bit) != 0 {
                        let v_c = ctx.src_uint(&val, bit);
                        ctx.emit_line(&format!("{buf_name}[{base_idx} + {c}u] = {v_c};"));
                    }
                }
            }
            0xA5 => {
                let dst = decode_operand(tokens, &mut cur)?;
                let byte_off = decode_operand(tokens, &mut cur)?;
                let src = decode_operand(tokens, &mut cur)?;
                let slot = src.first_imm();
                let buf_name = match src.op_type {
                    30 => format!("uav_buf{slot}"),
                    31 => format!("g{slot}"),
                    _ => ctx.srv_buf_name(slot),
                };
                let base_idx = format!("({} >> 2u)", ctx.src_uint(&byte_off, 0x1));
                let mut comps = Vec::new();
                for c in 0..4u32 {
                    if (dst.write_mask & (1u8.wrapping_shl(c))) != 0 {
                        let sw = src.swizzle[c as usize].min(3);
                        comps.push(format!("{buf_name}[{base_idx} + {sw}u]"));
                    }
                }
                let rhs = if comps.len() == 1 {
                    comps[0].clone()
                } else {
                    format!("{}({})", vec_ty(comps.len(), "u"), comps.join(", "))
                };
                ctx.store_uint(&dst, &rhs);
            }
            0xA7 => {
                // ld_structured dst, structIdx, byteOff, src
                let dst = decode_operand(tokens, &mut cur)?;
                let struct_idx = decode_operand(tokens, &mut cur)?;
                let byte_off = decode_operand(tokens, &mut cur)?;
                let src = decode_operand(tokens, &mut cur)?;
                let slot = src.first_imm();
                let (buf_name, stride) = match src.op_type {
                    30 => (
                        format!("uav_buf{slot}"),
                        ctx.uav_decls
                            .get(&slot)
                            .map(|u| u.stride)
                            .unwrap_or(4)
                            .max(4),
                    ),
                    31 => (
                        format!("g{slot}"),
                        ctx.tgsm_strides.get(&slot).copied().unwrap_or(4).max(4),
                    ),
                    _ => (
                        ctx.srv_buf_name(slot),
                        ctx.res_decls
                            .get(&slot)
                            .map(|r| r.stride)
                            .unwrap_or(4)
                            .max(4),
                    ),
                };
                let base_idx = format!(
                    "(({} * {stride}u + {}) >> 2u)",
                    ctx.src_uint(&struct_idx, 0x1),
                    ctx.src_uint(&byte_off, 0x1)
                );
                let mut comps = Vec::new();
                for c in 0..4u32 {
                    if (dst.write_mask & (1u8.wrapping_shl(c))) != 0 {
                        let sw = src.swizzle[c as usize].min(3);
                        comps.push(format!("{buf_name}[{base_idx} + {sw}u]"));
                    }
                }
                let rhs = if comps.len() == 1 {
                    comps[0].clone()
                } else {
                    format!("{}({})", vec_ty(comps.len(), "u"), comps.join(", "))
                };
                ctx.store_uint(&dst, &rhs);
            }
            0xA8 => {
                // store_structured dst, structIdx, byteOff, val
                let dst = decode_operand(tokens, &mut cur)?;
                let struct_idx = decode_operand(tokens, &mut cur)?;
                let byte_off = decode_operand(tokens, &mut cur)?;
                let val = decode_operand(tokens, &mut cur)?;
                let slot = dst.first_imm();
                let (buf_name, stride) = if dst.op_type == 31 {
                    (
                        format!("g{slot}"),
                        ctx.tgsm_strides.get(&slot).copied().unwrap_or(4).max(4),
                    )
                } else {
                    (
                        format!("uav_buf{slot}"),
                        ctx.uav_decls
                            .get(&slot)
                            .map(|u| u.stride)
                            .unwrap_or(4)
                            .max(4),
                    )
                };
                let base_idx = format!(
                    "(({} * {stride}u + {}) >> 2u)",
                    ctx.src_uint(&struct_idx, 0x1),
                    ctx.src_uint(&byte_off, 0x1)
                );
                for c in 0..4u32 {
                    let bit = 1u8.wrapping_shl(c);
                    if (dst.write_mask & bit) != 0 {
                        let v_c = ctx.src_uint(&val, bit);
                        ctx.emit_line(&format!("{buf_name}[{base_idx} + {c}u] = {v_c};"));
                    }
                }
            }
            0xA9..=0xB1 => {
                // atomic_and/or/xor/cmp_store/iadd/imax/imin/umax/umin
                let dst = decode_operand(tokens, &mut cur)?;
                let addr = decode_operand(tokens, &mut cur)?;
                let val0 = decode_operand(tokens, &mut cur)?;
                let val1 = if opcode == 0xAC {
                    Some(decode_operand(tokens, &mut cur)?)
                } else {
                    None
                };
                let slot = dst.first_imm();
                let (buf_name, stride) = if dst.op_type == 31 {
                    (
                        format!("g{slot}"),
                        ctx.tgsm_strides.get(&slot).copied().unwrap_or(4),
                    )
                } else {
                    (
                        format!("uav_buf{slot}"),
                        ctx.uav_decls.get(&slot).map(|u| u.stride).unwrap_or(4),
                    )
                };
                let idx = if stride > 4 {
                    format!(
                        "(({} * {stride}u + {}) >> 2u)",
                        ctx.src_uint(&addr, 0x1),
                        ctx.src_uint(&addr, 0x2)
                    )
                } else {
                    format!("({} >> 2u)", ctx.src_uint(&addr, 0x1))
                };
                let v0 = ctx.src_uint(&val0, 0x1);
                let call = match opcode {
                    0xA9 => format!("atomicAnd({buf_name}[{idx}], {v0});"),
                    0xAA => format!("atomicOr({buf_name}[{idx}], {v0});"),
                    0xAB => format!("atomicXor({buf_name}[{idx}], {v0});"),
                    0xAC => format!(
                        "atomicCompSwap({buf_name}[{idx}], {v0}, {});",
                        ctx.src_uint(val1.as_ref().unwrap(), 0x1)
                    ),
                    0xAD => format!("atomicAdd({buf_name}[{idx}], {v0});"),
                    0xAE | 0xB0 => format!("atomicMax({buf_name}[{idx}], {v0});"),
                    _ => format!("atomicMin({buf_name}[{idx}], {v0});"),
                };
                ctx.emit_line(&call);
            }
            0xB2 | 0xB3 => {
                // imm_atomic_alloc / imm_atomic_consume
                let ret_dst = decode_operand(tokens, &mut cur)?;
                let _uav = decode_operand(tokens, &mut cur)?;
                ctx.store_uint(&ret_dst, "0u");
            }
            0xB4..=0xBC => {
                // imm_atomic_iadd/and/or/xor/exch/cmp_exch/imax/imin/umax/umin
                let ret_dst = decode_operand(tokens, &mut cur)?;
                let dst = decode_operand(tokens, &mut cur)?;
                let addr = decode_operand(tokens, &mut cur)?;
                let val0 = decode_operand(tokens, &mut cur)?;
                let val1 = if opcode == 0xB9 {
                    Some(decode_operand(tokens, &mut cur)?)
                } else {
                    None
                };
                let slot = dst.first_imm();
                let (buf_name, stride) = if dst.op_type == 31 {
                    (
                        format!("g{slot}"),
                        ctx.tgsm_strides.get(&slot).copied().unwrap_or(4),
                    )
                } else {
                    (
                        format!("uav_buf{slot}"),
                        ctx.uav_decls.get(&slot).map(|u| u.stride).unwrap_or(4),
                    )
                };
                let idx = if stride > 4 {
                    format!(
                        "(({} * {stride}u + {}) >> 2u)",
                        ctx.src_uint(&addr, 0x1),
                        ctx.src_uint(&addr, 0x2)
                    )
                } else {
                    format!("({} >> 2u)", ctx.src_uint(&addr, 0x1))
                };
                let v0 = ctx.src_uint(&val0, 0x1);
                let expr = match opcode {
                    0xB4 => format!("atomicAdd({buf_name}[{idx}], {v0})"),
                    0xB5 => format!("atomicAnd({buf_name}[{idx}], {v0})"),
                    0xB6 => format!("atomicOr({buf_name}[{idx}], {v0})"),
                    0xB7 => format!("atomicXor({buf_name}[{idx}], {v0})"),
                    0xB8 => format!("atomicExchange({buf_name}[{idx}], {v0})"),
                    0xB9 => format!(
                        "atomicCompSwap({buf_name}[{idx}], {v0}, {})",
                        ctx.src_uint(val1.as_ref().unwrap(), 0x1)
                    ),
                    0xBA | 0xBC => format!("atomicMax({buf_name}[{idx}], {v0})"),
                    _ => format!("atomicMin({buf_name}[{idx}], {v0})"),
                };
                if ret_dst.is_null() {
                    ctx.emit_line(&format!("{expr};"));
                } else {
                    ctx.store_uint(&ret_dst, &expr);
                }
            }
            0x3D => {
                let dst = decode_operand(tokens, &mut cur)?;
                let mip = decode_operand(tokens, &mut cur)?;
                let res = decode_operand(tokens, &mut cur)?;
                let ret_mod = (op_tok >> 11) & 0x3; // 0=float, 1=rcpFloat, 2=uint
                let slot = res.first_imm();
                let tname = ctx.tex_name(slot);
                let dim = ctx
                    .res_decls
                    .get(&slot)
                    .map(|r| r.dim)
                    .unwrap_or(ResourceDim::Texture2D);
                let mip_i = ctx.src_int(&mip, 0x1);
                let sw = swizzle_for_mask(res.swizzle, dst.write_mask);
                if ret_mod == 2 {
                    let sz_u4 = match dim {
                        ResourceDim::Texture1D => format!(
                            "uvec4(uint(textureSize({tname}, {mip_i})), 0u, 0u, uint(textureQueryLevels({tname})))"
                        ),
                        ResourceDim::Texture3D | ResourceDim::Texture2DArray => format!(
                            "uvec4(uvec3(textureSize({tname}, {mip_i})), uint(textureQueryLevels({tname})))"
                        ),
                        _ => format!(
                            "uvec4(uvec2(textureSize({tname}, {mip_i})), 0u, uint(textureQueryLevels({tname})))"
                        ),
                    };
                    ctx.store_uint(&dst, &format!("({sz_u4}).{sw}"));
                } else {
                    let sz_v4 = match dim {
                        ResourceDim::Texture1D => format!(
                            "vec4(float(textureSize({tname}, {mip_i})), 0.0, 0.0, float(textureQueryLevels({tname})))"
                        ),
                        ResourceDim::Texture3D | ResourceDim::Texture2DArray => format!(
                            "vec4(vec3(textureSize({tname}, {mip_i})), float(textureQueryLevels({tname})))"
                        ),
                        _ => format!(
                            "vec4(vec2(textureSize({tname}, {mip_i})), 0.0, float(textureQueryLevels({tname})))"
                        ),
                    };
                    if ret_mod == 1 {
                        ctx.store_float(
                            &dst,
                            &format!("(1.0 / max(({sz_v4}).{sw}, 1e-30))"),
                            false,
                        );
                    } else {
                        ctx.store_float(&dst, &format!("({sz_v4}).{sw}"), false);
                    }
                }
            }
            0xCF => {
                // bufinfo dst, src
                let dst = decode_operand(tokens, &mut cur)?;
                let src = decode_operand(tokens, &mut cur)?;
                let slot = src.first_imm();
                let (buf_name, stride) = if src.op_type == 30 {
                    (
                        format!("uav_buf{slot}"),
                        ctx.uav_decls
                            .get(&slot)
                            .map(|u| u.stride)
                            .unwrap_or(4)
                            .max(4),
                    )
                } else {
                    (
                        ctx.srv_buf_name(slot),
                        ctx.res_decls
                            .get(&slot)
                            .map(|r| r.stride)
                            .unwrap_or(4)
                            .max(4),
                    )
                };
                let sd = (stride / 4).max(1);
                let info_u4 =
                    format!("uvec4(uint({buf_name}.length()) / {sd}u, {stride}u, 0u, 0u)");
                let sw = swizzle_for_mask(src.swizzle, dst.write_mask);
                ctx.store_uint(&dst, &format!("({info_u4}).{sw}"));
            }

            // ---------------- Control Flow ----------------
            0x1F => {
                let cond = decode_operand(tokens, &mut cur)?;
                let c_u = ctx.src_uint(&cond, 0x1);
                let cmp = if test_nonzero { "!= 0u" } else { "== 0u" };
                ctx.emit_line(&format!("if ({c_u} {cmp}) {{"));
                ctx.indent += 1;
            }
            0x12 => {
                ctx.indent = ctx.indent.saturating_sub(1);
                ctx.emit_line("} else {");
                ctx.indent += 1;
            }
            0x15 => {
                ctx.indent = ctx.indent.saturating_sub(1);
                ctx.emit_line("}");
            }
            0x30 => {
                ctx.emit_line("for (;;) {");
                ctx.indent += 1;
            }
            0x16 => {
                ctx.indent = ctx.indent.saturating_sub(1);
                ctx.emit_line("}");
            }
            0x02 => {
                ctx.emit_line("break;");
            }
            0x03 => {
                let cond = decode_operand(tokens, &mut cur)?;
                let c_u = ctx.src_uint(&cond, 0x1);
                let cmp = if test_nonzero { "!= 0u" } else { "== 0u" };
                ctx.emit_line(&format!("if ({c_u} {cmp}) {{ break; }}"));
            }
            0x07 => {
                ctx.emit_line("continue;");
            }
            0x08 => {
                let cond = decode_operand(tokens, &mut cur)?;
                let c_u = ctx.src_uint(&cond, 0x1);
                let cmp = if test_nonzero { "!= 0u" } else { "== 0u" };
                ctx.emit_line(&format!("if ({c_u} {cmp}) {{ continue; }}"));
            }
            0x4C => {
                let sel = decode_operand(tokens, &mut cur)?;
                let s_i = ctx.src_int(&sel, 0x1);
                ctx.emit_line(&format!("switch ({s_i}) {{"));
                ctx.indent += 1;
            }
            0x06 => {
                let val = decode_operand(tokens, &mut cur)?;
                ctx.emit_line(&format!("case {}:", ctx.src_int(&val, 0x1)));
            }
            0x0A => {
                ctx.emit_line("default:");
            }
            0x17 => {
                ctx.indent = ctx.indent.saturating_sub(1);
                ctx.emit_line("}");
            }
            0x0D => {
                let cond = decode_operand(tokens, &mut cur)?;
                let c_u = ctx.src_uint(&cond, 0x1);
                let cmp = if test_nonzero { "!= 0u" } else { "== 0u" };
                ctx.emit_line(&format!("if ({c_u} {cmp}) {{ discard; }}"));
            }
            0x3E => {
                ctx.emit_line("__GB_EPILOGUE__;");
                ctx.emit_line("return;");
            }
            0x3F => {
                let cond = decode_operand(tokens, &mut cur)?;
                let c_u = ctx.src_uint(&cond, 0x1);
                let cmp = if test_nonzero { "!= 0u" } else { "== 0u" };
                ctx.emit_line(&format!("if ({c_u} {cmp}) {{ __GB_EPILOGUE__; return; }}"));
            }
            0xBE => {
                if (op_tok & (1u32.wrapping_shl(12))) != 0 {
                    ctx.emit_line("groupMemoryBarrier();");
                }
                if (op_tok & (1u32.wrapping_shl(11))) != 0 {
                    ctx.emit_line("barrier();");
                }
                ctx.emit_line("memoryBarrier();");
            }
            0x3A => {}
            other => {
                log_unknown_opcode_once(other);
                ctx.emit_line(&format!("// unhandled DXBC opcode 0x{other:02x}"));
            }
        }

        pc = next_pc;
    }

    let glsl = ctx.finalize_glsl();
    Ok(CompiledDxbc {
        stage,
        major,
        minor,
        glsl,
        inputs: ctx.inputs,
        outputs: ctx.outputs,
        cb_slots: ctx.cb_decls.into_iter().collect(),
        resources: ctx.res_decls.into_values().collect(),
        samplers: ctx.samplers.into_iter().collect(),
        tex_samplers: ctx.tex_samplers,
        uavs: ctx.uav_decls.into_values().collect(),
        thread_group: ctx.thread_group,
        rdef,
    })
}

/// Helper to read a 16-bit LE integer for callers inspecting DXBC headers if needed.
#[allow(dead_code)]
pub fn dxbc_version_tag(bytes: &[u8]) -> Option<(u16, u8, u8)> {
    let c = parse_dxbc_container(bytes).ok()?;
    let v = read_u32_le(c.shader_bytes, 0)?;
    let _ = read_u16_le(c.shader_bytes, 0);
    Some(((v >> 16) as u16, ((v >> 4) & 0xF) as u8, (v & 0xF) as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sig_chunk(elems: &[(&str, u32, u32, u32, u32, u8)]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(elems.len() as u32).to_le_bytes());
        buf.extend_from_slice(&8u32.to_le_bytes());
        let str_base = 8 + elems.len() * 24;
        let mut str_blob = Vec::new();
        for &(name, sem_idx, sv, comp_ty, reg, mask) in elems {
            let name_off = (str_base + str_blob.len()) as u32;
            str_blob.extend_from_slice(name.as_bytes());
            str_blob.push(0);
            buf.extend_from_slice(&name_off.to_le_bytes());
            buf.extend_from_slice(&sem_idx.to_le_bytes());
            buf.extend_from_slice(&sv.to_le_bytes());
            buf.extend_from_slice(&comp_ty.to_le_bytes());
            buf.extend_from_slice(&reg.to_le_bytes());
            buf.push(mask);
            buf.push(mask);
            buf.extend_from_slice(&0u16.to_le_bytes());
        }
        buf.extend_from_slice(&str_blob);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
        buf
    }

    fn build_dxbc(chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let header_sz = 32 + chunks.len() * 4;
        let mut offsets = Vec::with_capacity(chunks.len());
        let mut cur = header_sz;
        for &(_, data) in chunks {
            offsets.push(cur as u32);
            cur += 8 + data.len();
        }
        let mut out = Vec::with_capacity(cur);
        out.extend_from_slice(b"DXBC");
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(cur as u32).to_le_bytes());
        out.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
        for off in offsets {
            out.extend_from_slice(&off.to_le_bytes());
        }
        for &(fourcc, data) in chunks {
            out.extend_from_slice(fourcc);
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn tokens_to_bytes(toks: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(toks.len() * 4);
        for &t in toks {
            out.extend_from_slice(&t.to_le_bytes());
        }
        out
    }

    fn op_hdr(opcode: u32, len: u32, controls: u32) -> u32 {
        (opcode & 0x7FF) | (controls & 0x1FFF).wrapping_shl(11) | (len & 0x7F).wrapping_shl(24)
    }

    fn op_dst(op_type: u32, mask: u32) -> u32 {
        2 | (mask & 0xF).wrapping_shl(4) | (op_type & 0xFF).wrapping_shl(12) | 1u32.wrapping_shl(20)
    }

    fn op_src_swz(op_type: u32, sw: [u32; 4], idx_dim: u32) -> u32 {
        2 | 1u32.wrapping_shl(2)
            | (sw[0] & 3).wrapping_shl(4)
            | (sw[1] & 3).wrapping_shl(6)
            | (sw[2] & 3).wrapping_shl(8)
            | (sw[3] & 3).wrapping_shl(10)
            | (op_type & 0xFF).wrapping_shl(12)
            | (idx_dim & 3).wrapping_shl(20)
    }

    fn op_imm32_4() -> u32 {
        2 | 1u32.wrapping_shl(2)
            | 1u32.wrapping_shl(6)
            | 2u32.wrapping_shl(8)
            | 3u32.wrapping_shl(10)
            | 4u32.wrapping_shl(12)
    }

    #[test]
    fn compiles_sm5_vertex_shader_with_cbuffer_and_dp4() {
        let isgn = build_sig_chunk(&[("POSITION", 0, 0, 3, 0, 0xF), ("COLOR", 0, 0, 3, 1, 0xF)]);
        let osgn = build_sig_chunk(&[("SV_Position", 0, 1, 3, 0, 0xF), ("COLOR", 0, 0, 3, 1, 0xF)]);

        let mut sh = vec![
            1u32.wrapping_shl(16) | 5u32.wrapping_shl(4), // vs_5_0
            0,
            op_hdr(0x68, 2, 0),
            2,
            op_hdr(0x59, 4, 0),
            op_src_swz(8, [0, 1, 2, 3], 2),
            0,
            4,
            op_hdr(0x5F, 3, 0),
            op_dst(1, 0xF),
            0,
            op_hdr(0x5F, 3, 0),
            op_dst(1, 0xF),
            1,
            op_hdr(0x67, 4, 0),
            op_dst(2, 0xF),
            0,
            1,
            op_hdr(0x65, 3, 0),
            op_dst(2, 0xF),
            1,
            // dp4 o0.x, v0, cb0[0]
            op_hdr(0x11, 8, 0),
            op_dst(2, 0x1),
            0,
            op_src_swz(1, [0, 1, 2, 3], 1),
            0,
            op_src_swz(8, [0, 1, 2, 3], 2),
            0,
            0,
            // dp4 o0.y, v0, cb0[1]
            op_hdr(0x11, 8, 0),
            op_dst(2, 0x2),
            0,
            op_src_swz(1, [0, 1, 2, 3], 1),
            0,
            op_src_swz(8, [0, 1, 2, 3], 2),
            0,
            1,
            // dp4 o0.z, v0, cb0[2]
            op_hdr(0x11, 8, 0),
            op_dst(2, 0x4),
            0,
            op_src_swz(1, [0, 1, 2, 3], 1),
            0,
            op_src_swz(8, [0, 1, 2, 3], 2),
            0,
            2,
            // dp4 o0.w, v0, cb0[3]
            op_hdr(0x11, 8, 0),
            op_dst(2, 0x8),
            0,
            op_src_swz(1, [0, 1, 2, 3], 1),
            0,
            op_src_swz(8, [0, 1, 2, 3], 2),
            0,
            3,
            // mov o1.xyzw, v1.xyzw
            op_hdr(0x36, 5, 0),
            op_dst(2, 0xF),
            1,
            op_src_swz(1, [0, 1, 2, 3], 1),
            1,
            op_hdr(0x3E, 1, 0),
        ];
        sh[1] = sh.len() as u32;
        let sh_bytes = tokens_to_bytes(&sh);
        let dxbc = build_dxbc(&[(b"ISGN", &isgn), (b"OSGN", &osgn), (b"SHEX", &sh_bytes)]);

        let compiled = compile_dxbc_to_glsl(&dxbc).expect("VS compilation should succeed");
        assert_eq!(compiled.stage, ShaderStage::Vertex);
        assert_eq!((compiled.major, compiled.minor), (5, 0));
        assert_eq!(compiled.cb_slots, vec![(0, 4)]);
        assert!(compiled.glsl.contains("#version 430 core"));
        assert!(
            compiled
                .glsl
                .contains("layout(std140, binding = 0) uniform CB_0")
        );
        assert!(compiled.glsl.contains("dot((v_in0).xyzw, (cb0[0]).xyzw)"));
        assert!(compiled.glsl.contains(
            "gl_Position = vec4(o_reg0.x, -o_reg0.y, o_reg0.z * 2.0 - o_reg0.w, o_reg0.w);"
        ));
        assert!(compiled.glsl.contains("v_out1 = o_reg1;"));
    }

    #[test]
    fn compiles_sm5_pixel_shader_with_sample_branch_discard_and_alu() {
        let isgn = build_sig_chunk(&[
            ("SV_Position", 0, 1, 3, 0, 0xF),
            ("TEXCOORD", 0, 0, 3, 1, 0x3),
        ]);
        let osgn = build_sig_chunk(&[("SV_Target", 0, 64, 3, 0, 0xF)]);

        let half_bits = 0.5f32.to_bits();
        let mut sh = vec![
            5u32.wrapping_shl(4), // ps_5_0
            0,
            op_hdr(0x68, 2, 0),
            2,
            op_hdr(0x58, 4, 3),
            op_dst(7, 0xF),
            0,
            0x5555,
            op_hdr(0x5A, 3, 0),
            op_dst(6, 0xF),
            0,
            op_hdr(0x62, 3, 2),
            op_dst(1, 0x3),
            1,
            op_hdr(0x65, 3, 0),
            op_dst(2, 0xF),
            0,
            // sample r0.xyzw, v1.xyxx, t0.xyzw, s0
            op_hdr(0x45, 9, 0),
            op_dst(0, 0xF),
            0,
            op_src_swz(1, [0, 1, 0, 0], 1),
            1,
            op_src_swz(7, [0, 1, 2, 3], 1),
            0,
            op_src_swz(6, [0, 1, 2, 3], 1),
            0,
            // lt r1.x, r0.w, l(0.5)
            op_hdr(0x31, 10, 0),
            op_dst(0, 0x1),
            1,
            op_src_swz(0, [3, 3, 3, 3], 1),
            0,
            op_imm32_4(),
            half_bits,
            half_bits,
            half_bits,
            half_bits,
            // discard_nz r1.x
            op_hdr(0x0D, 3, 128),
            op_src_swz(0, [0, 0, 0, 0], 1),
            1,
            // if_nz r1.x
            op_hdr(0x1F, 3, 128),
            op_src_swz(0, [0, 0, 0, 0], 1),
            1,
            // mov_sat o0.xyzw, r0.xyzw
            op_hdr(0x36, 5, 4),
            op_dst(2, 0xF),
            0,
            op_src_swz(0, [0, 1, 2, 3], 1),
            0,
            op_hdr(0x12, 1, 0),
            op_hdr(0x36, 5, 0),
            op_dst(2, 0xF),
            0,
            op_src_swz(0, [0, 1, 2, 3], 1),
            0,
            op_hdr(0x15, 1, 0),
            op_hdr(0x3E, 1, 0),
        ];
        sh[1] = sh.len() as u32;
        let sh_bytes = tokens_to_bytes(&sh);
        let dxbc = build_dxbc(&[(b"ISGN", &isgn), (b"OSGN", &osgn), (b"SHEX", &sh_bytes)]);

        let compiled = compile_dxbc_to_glsl(&dxbc).expect("PS compilation should succeed");
        assert_eq!(compiled.stage, ShaderStage::Pixel);
        assert_eq!(compiled.resources.len(), 1);
        assert_eq!(compiled.samplers, vec![0]);
        assert!(
            compiled
                .glsl
                .contains("layout(binding = 0) uniform sampler2D t0;")
        );
        assert!(compiled.glsl.contains("texture(t0, (v_in1).xy)"));
        assert!(compiled.glsl.contains("discard;"));
        assert!(compiled.glsl.contains("clamp((r0).xyzw, 0.0, 1.0)"));
        assert!(compiled.glsl.contains("o_rt0 = o_reg0;"));
    }

    #[test]
    fn compiles_sm5_compute_shader_with_loop_uav_and_int_ops() {
        let mut sh = vec![
            5u32.wrapping_shl(16) | 5u32.wrapping_shl(4), // cs_5_0
            0,
            op_hdr(0x68, 2, 0),
            2,
            op_hdr(0x9B, 4, 0),
            8,
            8,
            1,
            op_hdr(0x9C, 4, 3),
            op_dst(30, 0xF),
            0,
            0x5555,
            // iadd r0.x, vThreadID.x, l(1)
            op_hdr(0x1E, 9, 0),
            op_dst(0, 0x1),
            0,
            op_src_swz(32, [0, 0, 0, 0], 0),
            op_imm32_4(),
            1,
            1,
            1,
            1,
            // itof r1.xyzw, r0.xxxx
            op_hdr(0x2B, 5, 0),
            op_dst(0, 0xF),
            1,
            op_src_swz(0, [0, 0, 0, 0], 1),
            0,
            // loop / breakc_nz r0.x / endloop
            op_hdr(0x30, 1, 0),
            op_hdr(0x03, 3, 128),
            op_src_swz(0, [0, 0, 0, 0], 1),
            0,
            op_hdr(0x16, 1, 0),
            // store_uav_typed u0.xyzw, vThreadID.xy, r1.xyzw
            op_hdr(0xA4, 6, 0),
            op_dst(30, 0xF),
            0,
            op_src_swz(32, [0, 1, 2, 3], 0),
            op_src_swz(0, [0, 1, 2, 3], 1),
            1,
            op_hdr(0x3E, 1, 0),
        ];
        sh[1] = sh.len() as u32;
        let sh_bytes = tokens_to_bytes(&sh);
        let dxbc = build_dxbc(&[(b"SHEX", &sh_bytes)]);

        let compiled = compile_dxbc_to_glsl(&dxbc).expect("CS compilation should succeed");
        assert_eq!(compiled.stage, ShaderStage::Compute);
        assert_eq!(compiled.thread_group, [8, 8, 1]);
        assert_eq!(compiled.uavs.len(), 1);
        assert!(
            compiled
                .glsl
                .contains("layout(local_size_x = 8, local_size_y = 8, local_size_z = 1) in;")
        );
        assert!(
            compiled
                .glsl
                .contains("layout(binding = 0, rgba32f) uniform image2D uav0;")
        );
        assert!(compiled.glsl.contains("gl_GlobalInvocationID"));
        assert!(compiled.glsl.contains("for (;;) {"));
        assert!(compiled.glsl.contains("imageStore(uav0,"));
    }

    #[test]
    fn compiles_sm5_structured_atomics_bitops_and_unknown_opcode_safely() {
        let mut toks = vec![5u32.wrapping_shl(16) | 5u32.wrapping_shl(4), 0];
        let push_inst = |out: &mut Vec<u32>, op: u32, ctrls: u32, payload: &[u32]| {
            out.push(op_hdr(op, (payload.len() + 1) as u32, ctrls));
            out.extend_from_slice(payload);
        };
        push_inst(&mut toks, 0x9B, 0, &[64, 1, 1]);
        push_inst(&mut toks, 0x68, 0, &[4]);
        push_inst(&mut toks, 0xA2, 0, &[op_dst(7, 0xF), 0, 16]);
        push_inst(&mut toks, 0x9E, 0, &[op_dst(30, 0xF), 0, 16]);
        push_inst(&mut toks, 0xA0, 0, &[op_dst(31, 0xF), 0, 8, 64]);
        push_inst(
            &mut toks,
            0xA7,
            0,
            &[
                op_dst(0, 0x3),
                0,
                op_src_swz(32, [0, 0, 0, 0], 0),
                op_imm32_4(),
                0,
                0,
                0,
                0,
                op_src_swz(7, [0, 1, 2, 3], 1),
                0,
            ],
        );
        push_inst(
            &mut toks,
            0x88,
            0,
            &[op_dst(0, 0x1), 1, op_src_swz(0, [0, 0, 0, 0], 1), 0],
        );
        push_inst(
            &mut toks,
            0x87,
            0,
            &[op_dst(0, 0x2), 1, op_src_swz(0, [0, 0, 0, 0], 1), 0],
        );
        push_inst(
            &mut toks,
            0xA8,
            0,
            &[
                op_dst(30, 0x3),
                0,
                op_src_swz(32, [0, 0, 0, 0], 0),
                op_imm32_4(),
                0,
                0,
                0,
                0,
                op_src_swz(0, [0, 1, 2, 3], 1),
                1,
            ],
        );
        push_inst(
            &mut toks,
            0xAD,
            0,
            &[
                op_dst(30, 0x1),
                0,
                op_src_swz(32, [0, 1, 0, 0], 0),
                op_src_swz(0, [0, 0, 0, 0], 1),
                1,
            ],
        );
        push_inst(
            &mut toks,
            0xCF,
            0,
            &[op_dst(0, 0x3), 2, op_src_swz(7, [0, 1, 2, 3], 1), 0],
        );
        push_inst(&mut toks, 0x3FF, 0, &[]);
        push_inst(&mut toks, 0x3E, 0, &[]);
        toks[1] = toks.len() as u32;
        let sh_bytes = tokens_to_bytes(&toks);
        let dxbc = build_dxbc(&[(b"SHEX", &sh_bytes)]);

        let compiled = compile_dxbc_to_glsl(&dxbc).expect("AAA CS compilation should succeed");
        assert!(compiled.glsl.contains("t_buf0["));
        assert!(compiled.glsl.contains("uav_buf0["));
        assert!(compiled.glsl.contains("shared uint g0[128];"));
        assert!(compiled.glsl.contains("findLSB("));
        assert!(compiled.glsl.contains("findMSB("));
        assert!(compiled.glsl.contains("atomicAdd(uav_buf0["));
        assert!(compiled.glsl.contains("t_buf0.length()"));
        assert!(compiled.glsl.contains("// unhandled DXBC opcode 0x3ff"));
    }

    #[test]
    fn rejects_invalid_dxbc_containers() {
        assert!(compile_dxbc_to_glsl(b"NOPE").is_err());
        let empty = build_dxbc(&[]);
        assert!(compile_dxbc_to_glsl(&empty).is_err());
    }
}
