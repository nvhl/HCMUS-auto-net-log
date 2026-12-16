use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env != "msvc" {
        return;
    }

    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:app.manifest");
    println!("cargo:rustc-link-arg-bins=/DELAYLOAD:winhttp.dll");
    println!("cargo:rustc-link-arg-bins=/DELAYLOAD:comctl32.dll");
    println!("cargo:rustc-link-arg-bins=delayimp.lib");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let ico_path = out_dir.join("autolognet.ico");
    let rc_path = out_dir.join("resources.rc");
    let res_path = out_dir.join("resources.res");

    let ico_bytes = build_multi_size_ico(&[16, 32, 48]);
    fs::write(&ico_path, ico_bytes).expect("failed to write autolognet.ico");

    let ico_rc_path = ico_path.display().to_string().replace('\\', "/");
    let rc_content = format!(
        r#"1 ICON "{ico_rc_path}"

1 VERSIONINFO
FILEVERSION 1,0,1,0
PRODUCTVERSION 1,0,1,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "HCMUS Open Source Community\0"
            VALUE "FileDescription", "AutoLogNet - Tu dong dang nhap Wi-Fi HCMUS\0"
            VALUE "FileVersion", "1.0.1.0\0"
            VALUE "InternalName", "AutoLogNet\0"
            VALUE "LegalCopyright", "MIT License\0"
            VALUE "OriginalFilename", "AutoLogNet.exe\0"
            VALUE "ProductName", "AutoLogNet\0"
            VALUE "ProductVersion", "1.0.1\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    );
    fs::write(&rc_path, rc_content).expect("failed to write resources.rc");

    if let Some(rc_exe) = find_rc_exe() {
        let status = Command::new(&rc_exe)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res_path)
            .arg(&rc_path)
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bins={}", res_path.display());
            }
            Ok(s) => {
                panic!("rc.exe exited with status {s}");
            }
            Err(e) => {
                panic!("failed to launch rc.exe ({}): {e}", rc_exe.display());
            }
        }
    } else {
        println!("cargo:warning=rc.exe not found; skipping icon and version info resource");
    }
}

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for dir in versions.into_iter().rev() {
        let candidate = dir.join("x64").join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn build_multi_size_ico(sizes: &[u32]) -> Vec<u8> {
    let frames: Vec<(u32, Vec<u8>)> = sizes.iter().map(|&s| (s, render_dib_frame(s))).collect();

    let count = frames.len() as u16;
    let mut out = Vec::new();
    // ICONDIR
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + (frames.len() as u32) * 16u32;
    for (size, data) in &frames {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0); // color count
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bpp
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }

    for (_, data) in frames {
        out.extend_from_slice(&data);
    }
    out
}

/// Renders an uncompressed 32-bit BGRA bottom-up DIB + 1-bit AND mask for an ICO entry.
fn render_dib_frame(size: u32) -> Vec<u8> {
    let w = size as usize;
    let h = size as usize;
    let mask_stride = w.div_ceil(32) * 4;
    let xor_len = w * h * 4;
    let and_len = mask_stride * h;
    let image_size = (xor_len + and_len) as u32;

    let mut buf = Vec::with_capacity(40 + xor_len + and_len);
    // BITMAPINFOHEADER (40 bytes); biHeight MUST be 2 * height for ICO format
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(size as i32).to_le_bytes());
    buf.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes()); // planes
    buf.extend_from_slice(&32u16.to_le_bytes()); // bit count
    buf.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    buf.extend_from_slice(&image_size.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    let scale = size as f32 / 32.0;
    let cx = 15.5 * scale;
    let cy = 15.5 * scale;
    let radius = 14.3 * scale;
    let wx = 15.5 * scale;
    let wy = 22.8 * scale;

    // HCMUS royal blue badge (#0056B3 -> #003F88 vertical gradient) with crisp white Wi-Fi arcs
    let mut and_mask = vec![0u8; and_len];

    // Bottom-up row order for ICO DIB
    for row in 0..h {
        let y = (h - 1 - row) as f32;
        let grad_t = (y / (size as f32)).clamp(0.0, 1.0);
        let base_r = 0.0_f32;
        let base_g = 112.0 * (1.0 - grad_t) + 63.0 * grad_t;
        let base_b = 204.0 * (1.0 - grad_t) + 136.0 * grad_t;

        for x_i in 0..w {
            let x = x_i as f32;
            let dx = x - cx;
            let dy = y - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let alpha_f = (radius + 0.65 * scale - dist).clamp(0.0, 1.0);

            if alpha_f <= 0.0 {
                buf.extend_from_slice(&[0, 0, 0, 0]);
                and_mask[row * mask_stride + (x_i / 8)] |= 1 << (7 - (x_i % 8));
                continue;
            }

            let rim = if dist > radius - 1.2 * scale {
                0.84
            } else {
                1.0
            };
            let mut pr = base_r * rim;
            let mut pg = base_g * rim;
            let mut pb = base_b * rim;

            let wdx = x - wx;
            let wdy = y - wy;
            let wdist = (wdx * wdx + wdy * wdy).sqrt();
            let in_cone = wdy < 0.0 && wdx.abs() <= (-wdy) * 1.05;

            let dot_cov = (2.35 * scale - wdist).clamp(0.0, 1.0);
            let arc1_cov = if in_cone {
                (1.4 * scale - (wdist - 6.2 * scale).abs()).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let arc2_cov = if in_cone {
                (1.4 * scale - (wdist - 10.6 * scale).abs()).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let glyph = dot_cov.max(arc1_cov).max(arc2_cov);

            if glyph > 0.0 {
                pr = pr * (1.0 - glyph) + 255.0 * glyph;
                pg = pg * (1.0 - glyph) + 255.0 * glyph;
                pb = pb * (1.0 - glyph) + 255.0 * glyph;
            }

            let a = (alpha_f * 255.0).round().clamp(0.0, 255.0) as u8;
            buf.push(pb.round().clamp(0.0, 255.0) as u8);
            buf.push(pg.round().clamp(0.0, 255.0) as u8);
            buf.push(pr.round().clamp(0.0, 255.0) as u8);
            buf.push(a);
        }
    }

    buf.extend_from_slice(&and_mask);
    buf
}
