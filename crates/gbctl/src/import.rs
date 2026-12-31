//! Takes Windows from the user's own installation medium.
//!
//! The whole image goes into a folder, as Windows Setup lays it onto drive C:. What Setup would do from outside is done here: the
//! attributes of files, the drive in the registry, and the answers to its questions. Windows does the rest at its first start.

use crate::answers;
use crate::attributes;
use crate::drive;
use crate::hives;
use crate::wim::{Image, Wim};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// What people mean by Windows, when the medium has several and nobody says which
const USUAL_EDITION: &str = "Professional";
/// Windows unpacks more on its first start, and something has to be left for programs.
const SPARE_ROOM: u64 = 10 << 30;
const GIB: u64 = 1 << 30;

/// Where the image is on a medium
const IMAGES: [&str; 4] = [
    "sources/install.wim",
    "sources/install.esd",
    "SOURCES/INSTALL.WIM",
    "SOURCES/INSTALL.ESD",
];

#[derive(Debug, Default, PartialEq)]
struct Options<'a> {
    edition: Option<&'a str>,
    user: Option<&'a str>,
}

fn options(args: &[String]) -> Result<Options<'_>, String> {
    let mut found = Options::default();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let place = match arg {
            "--edition" => &mut found.edition,
            "--user" => &mut found.user,
            _ => return Err(format!("unknown option '{arg}'")),
        };
        let value = args.next().filter(|value| !value.starts_with("--"));
        *place = Some(value.ok_or_else(|| format!("{arg} needs a name"))?);
    }
    Ok(found)
}

/// By its number or by a name: "6", "Professional", "Windows 11 Pro" and "pro" are the same one.
fn choose<'a>(images: &'a [Image], wanted: Option<&str>) -> Result<&'a Image, String> {
    let named = |name: &str| {
        images.iter().find(|image| {
            image.number.to_string() == name
                || image.edition.eq_ignore_ascii_case(name)
                || image.name.eq_ignore_ascii_case(name)
                || image
                    .name
                    .strip_prefix("Windows ")
                    .and_then(|rest| rest.split_once(' '))
                    .is_some_and(|(_, rest)| rest.eq_ignore_ascii_case(name))
        })
    };
    match wanted {
        Some(name) => named(name).ok_or_else(|| {
            let all: Vec<_> = images.iter().map(|image| image.name.as_str()).collect();
            format!("there is no edition '{name}', only: {}", all.join(", "))
        }),
        None => named(USUAL_EDITION)
            .or(images.first())
            .ok_or_else(|| "the image file is empty".into()),
    }
}

/// Runs `work` with the image file, which can be on an installation medium.
fn with_wim<T>(source: &Path, work: impl FnOnce(&Wim) -> Result<T, String>) -> Result<T, String> {
    if !source.is_file() {
        return Err(format!("there is no {}", source.display()));
    }
    let is_iso = source
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("iso"));
    if !is_iso {
        return work(&Wim::open(source)?);
    }
    let folder = PathBuf::from(format!("/tmp/gb-iso-{}", std::process::id()));
    fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    let mounted = Command::new("mount")
        .args(["-o", "loop,ro"])
        .arg(source)
        .arg(&folder)
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("mount: {e}"));
    let result = match mounted {
        Ok(status) if status.success() => {
            let result = IMAGES
                .iter()
                .map(|name| folder.join(name))
                .find(|place| place.exists())
                .ok_or_else(|| format!("{} has no install.wim", source.display()))
                .and_then(|place| work(&Wim::open(&place)?));
            let _ = Command::new("umount").arg(&folder).status();
            result
        }
        Ok(_) => Err("the ISO cannot be mounted (run as root)".into()),
        Err(e) => Err(e),
    };
    let _ = fs::remove_dir(&folder);
    result
}

/// `gbctl editions`
pub fn list(source: &str) -> Result<(), String> {
    with_wim(Path::new(source), |wim| {
        for image in wim.images()? {
            println!("{:3}  {} ({})", image.number, image.name, image.language);
        }
        Ok(())
    })
}

fn check_room(folder: &Path, image: &Image) -> Result<(), String> {
    let free = drive::free_room(folder)?;
    let needed = image.bytes + SPARE_ROOM;
    if free >= needed {
        return Ok(());
    }
    Err(format!(
        "{} needs {} GB, and there are only {} GB free in {}",
        image.name,
        needed.div_ceil(GIB),
        free / GIB,
        folder.display()
    ))
}

/// Shows how far it is. What `wimapply` says about attributes that it leaves out is of no use to anybody: they are added afterwards.
fn unpack(wim: &Path, number: u32, folder: &Path) -> Result<(), String> {
    let out = Command::new("wimapply")
        .arg(wim)
        .arg(number.to_string())
        .arg(folder)
        .arg("--no-acls")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .output()
        .map_err(|e| format!("wimapply does not start (install wimlib): {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let errors = String::from_utf8_lossy(&out.stderr);
    Err(format!("wimapply ended: {}\n{}", out.status, errors.trim()))
}

/// `gbctl import-iso`
pub fn import(source: &str, folder: &str, args: &[String]) -> Result<(), String> {
    let options = options(args)?;
    let folder = Path::new(folder);
    let windows = folder.join("Windows");
    if windows.join("System32/config/SYSTEM").exists() {
        return Err(format!(
            "there is a Windows in {} already",
            folder.display()
        ));
    }
    fs::create_dir_all(folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    with_wim(Path::new(source), |wim| {
        let images = wim.images()?;
        let image = choose(&images, options.edition)?;
        let caller = env::var("SUDO_USER").or_else(|_| env::var("USER")).ok();
        // Before the long part, so that a wrong name is found at once
        let answers = answers::of_linux(caller.as_deref(), options.user, &image.language)?;
        check_room(folder, image)?;
        println!(
            "{} ({}): {}",
            image.name,
            image.language,
            answers.describe()
        );
        unpack(wim.path(), image.number, folder)?;
        attributes::apply(wim, image.number, folder)?;
        hives::set_system_drive(&windows)?;
        answers.write(&windows)
    })?;
    println!(
        "Windows is in {}, and sets itself up at its first start",
        folder.display()
    );
    Ok(())
}

/// `gbctl import-attributes`: those of the files in an image that somebody has unpacked in another way. The module must not run yet.
pub fn import_attributes(source: &str, folder: &str, args: &[String]) -> Result<(), String> {
    let options = options(args)?;
    let found = with_wim(Path::new(source), |wim| {
        let images = wim.images()?;
        let image = choose(&images, options.edition)?;
        attributes::apply(wim, image.number, Path::new(folder))
    })?;
    println!("{found} files and folders have their attributes");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(number: u32, name: &str, edition: &str) -> Image {
        Image {
            number,
            name: name.into(),
            edition: edition.into(),
            language: "en-US".into(),
            bytes: 0,
        }
    }

    #[test]
    fn editions_have_numbers_and_names() {
        let images = [
            image(1, "Windows 11 Home", "Core"),
            image(6, "Windows 11 Pro", "Professional"),
            image(7, "Windows 11 Pro N", "ProfessionalN"),
        ];
        let number = |wanted| choose(&images, wanted).map(|image| image.number);
        assert_eq!(number(None), Ok(6));
        assert_eq!(number(Some("1")), Ok(1));
        assert_eq!(number(Some("pro")), Ok(6));
        assert_eq!(number(Some("Pro N")), Ok(7));
        assert_eq!(number(Some("windows 11 home")), Ok(1));
        assert_eq!(number(Some("professionaln")), Ok(7));
        assert!(
            number(Some("Server"))
                .unwrap_err()
                .contains("Windows 11 Home")
        );
        assert_eq!(choose(&images[..1], None).map(|image| image.number), Ok(1));
    }

    #[test]
    fn options_need_their_names() {
        let args = ["--edition", "Home", "--user", "tom"].map(String::from);
        let found = options(&args).unwrap();
        assert_eq!((found.edition, found.user), (Some("Home"), Some("tom")));
        assert!(options(&["--user".to_string()]).is_err());
        assert!(options(&["--full".to_string()]).is_err());
    }
}
