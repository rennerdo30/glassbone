//! Where a program is that somebody only names, as in a console of Windows: `gbexec notepad.exe`, `gbexec git status`.
//! First the folders of `Path`, then the programs that registered themselves (App Paths), as for the Run window.

use super::creation::{PendingHandle, by_name, path_of_program};

const WINDOWS_FOLDERS: &str = r"C:\Windows\System32;C:\Windows";
const USUAL_ENDINGS: &str = ".COM;.EXE;.BAT;.CMD";
const APP_PATHS: &str = r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

/// A name without any folder, so it has to be looked for
pub fn is_bare_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\\', ':'])
}

/// The value of a variable in a block of `NAME=value` texts that end with 0
fn variable(block: &[u16], name: &str) -> Option<String> {
    block
        .split(|&unit| unit == 0)
        .take_while(|text| !text.is_empty())
        .map(String::from_utf16_lossy)
        .find_map(|text| {
            let (found, value) = text.split_once('=')?;
            found.eq_ignore_ascii_case(name).then(|| value.to_string())
        })
}

/// The names that the program can have: as it is when it has an ending, then with the usual ones
fn with_endings(name: &str, endings: &str) -> Vec<String> {
    let known = endings
        .split(';')
        .filter(|ending| ending.len() > 1 && ending.starts_with('.'));
    let mut names: Vec<String> = known
        .map(|ending| format!("{name}{}", ending.to_ascii_lowercase()))
        .collect();
    if name.trim_start_matches('.').contains('.') {
        names.insert(0, name.to_string());
    }
    names
}

fn folders(path: &str) -> impl Iterator<Item = &str> {
    path.split(';')
        .map(|folder| folder.trim_matches('"').trim_end_matches('\\'))
        .filter(|folder| super::is_windows_path(&format!("{folder}\\")))
}

/// A registered program: the default value of its key
fn registered(name: &str) -> Option<String> {
    const KEY_QUERY_VALUE: u64 = 1;
    const KEY_VALUE_PARTIAL: u64 = 2;
    const TEXT_AT: usize = 12;
    let key = by_name(&format!(r"{APP_PATHS}\{name}"), |attributes| {
        PendingHandle::open("NtOpenKey", &mut [0, KEY_QUERY_VALUE, attributes])
    })
    .ok()?;
    let empty = glassbone_uapi::UnicodeString::default();
    let mut answer = [0u8; 1024];
    let mut length = 0u32;
    super::creation::call(
        "NtQueryValueKey",
        &[
            key.0,
            &empty as *const _ as u64,
            KEY_VALUE_PARTIAL,
            answer.as_mut_ptr() as u64,
            answer.len() as u64,
            &mut length as *mut u32 as u64,
        ],
    )
    .ok()?;
    let text: Vec<u16> = answer[TEXT_AT..(length as usize).clamp(TEXT_AT, answer.len())]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&unit| unit != 0)
        .collect();
    let path = String::from_utf16_lossy(&text);
    Some(path.trim_matches('"').to_string())
}

/// Where Linux has the program. `environment` is that of the user's programs.
pub fn find(name: &str, environment: Option<&[u16]>) -> Option<String> {
    let of_user = |variable_name| environment.and_then(|block| variable(block, variable_name));
    let path = of_user("Path").unwrap_or_else(|| WINDOWS_FOLDERS.to_string());
    let endings = of_user("PATHEXT").unwrap_or_else(|| USUAL_ENDINGS.to_string());
    let names = with_endings(name, &endings);
    let is_file = |path: &String| std::path::Path::new(path).is_file();
    folders(&path)
        .flat_map(|folder| names.iter().map(move |name| format!("{folder}\\{name}")))
        .find_map(|candidate| path_of_program(&candidate).filter(is_file))
        .or_else(|| {
            names
                .iter()
                .find_map(|name| path_of_program(&registered(name)?).filter(is_file))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(texts: &[&str]) -> Vec<u16> {
        let mut units: Vec<u16> = texts
            .iter()
            .flat_map(|text| text.encode_utf16().chain([0]))
            .collect();
        units.push(0);
        units
    }

    #[test]
    fn only_a_name_without_a_folder_is_looked_for() {
        assert!(is_bare_name("notepad.exe") && is_bare_name("git"));
        assert!(!is_bare_name("./app.exe") && !is_bare_name(r"dir\app.exe"));
        assert!(!is_bare_name(r"C:app.exe") && !is_bare_name(""));
    }

    #[test]
    fn variables_have_names_in_any_case() {
        let block = block(&["=C:=C:\\", "PATH=C:\\a;D:\\b", "X=1=2"]);
        assert_eq!(variable(&block, "Path").as_deref(), Some("C:\\a;D:\\b"));
        assert_eq!(variable(&block, "x").as_deref(), Some("1=2"));
        assert_eq!(variable(&block, "y"), None);
    }

    #[test]
    fn a_name_gets_the_usual_endings() {
        assert_eq!(with_endings("git", ".COM;.EXE"), ["git.com", "git.exe"]);
        assert_eq!(with_endings("a.exe", ".EXE;x;."), ["a.exe", "a.exe.exe"]);
    }

    #[test]
    fn folders_that_are_no_place_are_left_out() {
        let found: Vec<&str> = folders("C:\\a\\;;\"D:\\b c\";%Y%\\d;rel").collect();
        assert_eq!(found, ["C:\\a", "D:\\b c"]);
    }
}
