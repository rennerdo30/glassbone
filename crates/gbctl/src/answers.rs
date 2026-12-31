//! The answers for Windows Setup.
//!
//! On its first start Windows asks for the country, the keyboard, the time zone, a user and more. Linux knows all of that, so it is
//! written into the answer file that Setup looks for (`Windows\Panther\unattend.xml`). There is a user without a password who is
//! signed in at once: whoever can open the window is signed in to Linux already.
//!
//! Setup's welcome pages are left out. They are an app like those from the Store, which does not run here.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

pub const PLACE: &str = "Panther/unattend.xml";

/// From Unicode CLDR: the name in Windows, and all that Linux has for the same zone
const TIME_ZONES: &str = include_str!("time_zones.txt");
/// The keyboard layouts of X11 and Wayland, and the ones of Windows for them. The last four digits are the language.
const KEYBOARDS: [(&str, &str); 48] = [
    ("ara", "00000401"),
    ("at", "00000407"),
    ("be", "00000813"),
    ("bg", "00030402"),
    ("br", "00000416"),
    ("by", "00000423"),
    ("ca", "00001009"),
    ("ch", "00000807"),
    ("cn", "00000804"),
    ("cz", "00000405"),
    ("de", "00000407"),
    ("dk", "00000406"),
    ("ee", "00000425"),
    ("es", "0000040a"),
    ("fi", "0000040b"),
    ("fr", "0000040c"),
    ("gb", "00000809"),
    ("ge", "00010437"),
    ("gr", "00000408"),
    ("hr", "0000041a"),
    ("hu", "0000040e"),
    ("ie", "00001809"),
    ("il", "0002040d"),
    ("in", "00004009"),
    ("ir", "00000429"),
    ("is", "0000040f"),
    ("it", "00000410"),
    ("jp", "00000411"),
    ("kr", "00000412"),
    ("kz", "0000043f"),
    ("latam", "0000080a"),
    ("lt", "00010427"),
    ("lv", "00020426"),
    ("mk", "0001042f"),
    ("nl", "00000413"),
    ("no", "00000414"),
    ("pl", "00000415"),
    ("pt", "00000816"),
    ("ro", "00010418"),
    ("rs", "00000c1a"),
    ("ru", "00000419"),
    ("se", "0000041d"),
    ("si", "00000424"),
    ("sk", "0000041b"),
    ("th", "0000041e"),
    ("tr", "0000041f"),
    ("ua", "00020422"),
    ("us", "00000409"),
];
/// Where the console's keyboard has another name than the one of X11
const CONSOLE_KEYBOARDS: [(&str, &str); 12] = [
    ("cf", "ca"),
    ("croat", "hr"),
    ("de_CH", "ch"),
    ("et", "ee"),
    ("jp106", "jp"),
    ("la", "latam"),
    ("sg", "ch"),
    ("slovene", "si"),
    ("sv", "se"),
    ("trq", "tr"),
    ("ua", "ua"),
    ("uk", "gb"),
];

const LONGEST_USER_NAME: usize = 20;
const LONGEST_COMPUTER_NAME: usize = 15;
const NOT_IN_USER_NAMES: &str = "\"/\\[]:;|=,+*?<>@%";
/// Accounts that every Windows has, or that would be mixed up with them
const TAKEN: [&str; 6] = [
    "Administrator",
    "DefaultAccount",
    "Guest",
    "None",
    "System",
    "WDAGUtilityAccount",
];
const DEFAULT_USER: &str = "User";
const ROOT: &str = "root";

#[derive(Debug, PartialEq)]
pub struct Answers {
    pub user: String,
    /// What people see
    pub full_name: String,
    /// Windows makes a name up when there is none.
    computer: Option<String>,
    /// That of the image: it has no other
    ui_language: String,
    /// How dates and numbers are written
    region: String,
    keyboard: Option<String>,
    time_zone: Option<String>,
}

/// The value of `NAME=value` in a file of settings
fn setting(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let value = line.trim().strip_prefix(name)?.strip_prefix('=')?;
        let value = value.trim().trim_matches(['"', '\'']);
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// `de_DE.UTF-8` is `de-DE` for Windows.
fn region_of(locale: &str) -> Option<String> {
    let (name, script) = locale.split_once('@').unwrap_or((locale, ""));
    let (language, country) = name.split('.').next()?.split_once('_')?;
    let letters = |text: &str, from: usize, to: usize| {
        (from..=to).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphabetic())
    };
    if !letters(language, 2, 3) || !letters(country, 2, 2) {
        return None;
    }
    let script = match script {
        "latin" => "Latn-",
        "cyrillic" => "Cyrl-",
        _ => "",
    };
    Some(format!(
        "{}-{script}{}",
        language.to_ascii_lowercase(),
        country.to_ascii_uppercase()
    ))
}

/// As Setup wants it: the language and the layout
fn keyboard_of(layout: &str) -> Option<String> {
    let layout = layout.split(',').next()?.trim();
    let (_, number) = KEYBOARDS.iter().find(|(name, _)| *name == layout)?;
    Some(format!("{}:{number}", &number[4..]))
}

/// The console says `de-latin1` or `fr_CH-latin1`.
fn console_keyboard(keymap: &str) -> Option<String> {
    let name = keymap.split(['-', '.']).next()?;
    let other = CONSOLE_KEYBOARDS.iter().find(|(from, _)| *from == name);
    keyboard_of(other.map_or(name, |(_, to)| *to))
}

/// The layout in a file of the X server: `Option "XkbLayout" "de"`
fn x_keyboard(text: &str) -> Option<&str> {
    let line = text.lines().find(|line| line.contains("XkbLayout"))?;
    line.split('"').nth(3)
}

fn time_zone_of(linux: &str) -> Option<String> {
    TIME_ZONES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .find(|(_, names)| names.split(' ').any(|name| name == linux))
        .map(|(windows, _)| windows.to_string())
}

/// `/etc/localtime` is a link to `…/zoneinfo/Europe/Berlin`.
fn zone_in(link: &Path) -> Option<&str> {
    link.to_str()?.split_once("zoneinfo/").map(|(_, zone)| zone)
}

fn user_name(wanted: &str) -> Result<String, String> {
    let name = wanted.trim().trim_end_matches('.');
    if name.is_empty() || name.chars().count() > LONGEST_USER_NAME {
        return Err(format!(
            "a name in Windows has 1 to {LONGEST_USER_NAME} characters, '{wanted}' does not"
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || NOT_IN_USER_NAMES.contains(c))
    {
        return Err(format!(
            "a name in Windows has none of {NOT_IN_USER_NAMES} in it, '{wanted}' has"
        ));
    }
    if TAKEN.iter().any(|taken| taken.eq_ignore_ascii_case(name)) {
        return Err(format!("Windows has a user {name} already"));
    }
    Ok(name.to_string())
}

/// A computer cannot have the name of its user.
fn computer_name(host: &str, user: &str) -> Option<String> {
    let host = host.trim().split('.').next()?;
    let mut name: String = host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(LONGEST_COMPUTER_NAME)
        .collect();
    if name.eq_ignore_ascii_case(user) {
        name.truncate(LONGEST_COMPUTER_NAME - 3);
        name.push_str("-PC");
    }
    let good = !name.starts_with('-') && !name.ends_with('-');
    (good && name.bytes().any(|b| b.is_ascii_alphabetic())).then(|| name.to_ascii_uppercase())
}

/// The full name of a user of Linux, if there is one
fn full_name(accounts: &str, user: &str) -> Option<String> {
    let line = accounts
        .lines()
        .find(|line| line.split(':').next() == Some(user))?;
    let name = line.split(':').nth(4)?.split(',').next()?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

fn read(path: &str) -> Result<String, String> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("{path}: {e}")),
        text => Ok(text.unwrap_or_default()),
    }
}

/// What this Linux says about its user and its place. `wanted`: another name for the user of Windows
pub fn of_linux(
    linux_user: Option<&str>,
    wanted: Option<&str>,
    ui_language: &str,
) -> Result<Answers, String> {
    let linux_user = linux_user.filter(|user| *user != ROOT);
    let user = match (wanted, linux_user) {
        (Some(name), _) => user_name(name)?,
        (None, Some(name)) => user_name(name).unwrap_or_else(|_| DEFAULT_USER.into()),
        (None, None) => DEFAULT_USER.into(),
    };
    let full_name = linux_user
        .filter(|_| wanted.is_none())
        .map(|name| Ok::<_, String>(full_name(&read("/etc/passwd")?, name)))
        .transpose()?
        .flatten()
        .unwrap_or_else(|| user.clone());
    let locale = setting(&read("/etc/locale.conf")?, "LANG")
        .or(setting(&read("/etc/default/locale")?, "LANG"))
        .or(std::env::var("LANG").ok());
    let console = read("/etc/vconsole.conf")?;
    let keyboard = x_keyboard(&read("/etc/X11/xorg.conf.d/00-keyboard.conf")?)
        .and_then(keyboard_of)
        .or_else(|| keyboard_of(&setting(&console, "XKBLAYOUT")?))
        .or(setting(&read("/etc/default/keyboard")?, "XKBLAYOUT")
            .and_then(|layout| keyboard_of(&layout)))
        .or_else(|| console_keyboard(&setting(&console, "KEYMAP")?));
    let link = fs::read_link("/etc/localtime").unwrap_or_default();
    let zone = zone_in(&link).map_or_else(|| read("/etc/timezone"), |zone| Ok(zone.into()))?;
    Ok(Answers {
        computer: computer_name(&read("/etc/hostname")?, &user),
        region: locale
            .and_then(|locale| region_of(&locale))
            .unwrap_or_else(|| ui_language.to_string()),
        ui_language: ui_language.to_string(),
        keyboard,
        time_zone: time_zone_of(zone.trim()),
        user,
        full_name,
    })
}

/// What Settings > Gaming > Game Bar switches off, for every new user: their registry begins as a copy of this file
const NO_GAME_BAR: &str = r#"cmd.exe /c reg.exe load HKU\NewUser C:\Users\Default\NTUSER.DAT &amp;&amp; reg.exe add HKU\NewUser\Software\Microsoft\GameBar /v ShowStartupPanel /t REG_DWORD /d 0 /f &amp; reg.exe unload HKU\NewUser"#;

impl Answers {
    pub fn describe(&self) -> String {
        format!(
            "user {}, computer {}, region {}, keyboard {}, time zone {}",
            self.user,
            self.computer
                .as_deref()
                .unwrap_or("with a name of Windows' choice"),
            self.region,
            self.keyboard.as_deref().unwrap_or("of the region"),
            self.time_zone.as_deref().unwrap_or("of Windows' choice"),
        )
    }

    fn xml(&self) -> String {
        const COMPONENT: &str = r#"processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS""#;
        let user = escaped(&self.user);
        let computer = escaped(self.computer.as_deref().unwrap_or("*"));
        let time_zone = self.time_zone.as_ref().map_or_else(String::new, |zone| {
            format!("\n      <TimeZone>{}</TimeZone>", escaped(zone))
        });
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" {COMPONENT}>
      <ComputerName>{computer}</ComputerName>{time_zone}
    </component>
    <component name="Microsoft-Windows-Deployment" {COMPONENT}>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add">
          <Order>1</Order>
          <Description>Game Bar is an app from the Store and cannot start: no message about it with each game</Description>
          <Path>{NO_GAME_BAR}</Path>
        </RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" {COMPONENT}>
      <InputLocale>{keyboard}</InputLocale>
      <SystemLocale>{region}</SystemLocale>
      <UILanguage>{language}</UILanguage>
      <UserLocale>{region}</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" {COMPONENT}>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
        <SkipMachineOOBE>true</SkipMachineOOBE>
        <SkipUserOOBE>true</SkipUserOOBE>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>{user}</Name>
            <DisplayName>{full_name}</DisplayName>
            <Group>Administrators</Group>
            <Password><Value></Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <Username>{user}</Username>
        <LogonCount>9999999</LogonCount>
        <Password><Value></Value><PlainText>true</PlainText></Password>
      </AutoLogon>
    </component>
  </settings>
</unattend>
"#,
            keyboard = self.keyboard.as_deref().unwrap_or(&self.region),
            region = self.region,
            language = escaped(&self.ui_language),
            full_name = escaped(&self.full_name),
        )
    }

    /// Puts them where Setup looks, into the Windows folder of an image that was not started yet.
    pub fn write(&self, windows: &Path) -> Result<(), String> {
        let place = windows.join(PLACE);
        let folder = place.parent().unwrap_or(windows);
        fs::create_dir_all(folder)
            .and_then(|()| fs::write(&place, self.xml()))
            .map_err(|e| format!("{}: {e}", place.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regions_have_the_names_of_windows() {
        assert_eq!(region_of("de_DE.UTF-8").as_deref(), Some("de-DE"));
        assert_eq!(region_of("sr_RS@latin").as_deref(), Some("sr-Latn-RS"));
        assert_eq!(region_of("ca_ES.UTF-8@euro").as_deref(), Some("ca-ES"));
        assert_eq!(region_of("C.UTF-8"), None);
        assert_eq!(region_of("POSIX"), None);
    }

    #[test]
    fn keyboards_come_from_x_or_from_the_console() {
        assert_eq!(keyboard_of("de,us").as_deref(), Some("0407:00000407"));
        assert_eq!(keyboard_of("ro").as_deref(), Some("0418:00010418"));
        assert_eq!(keyboard_of("nothing"), None);
        assert_eq!(console_keyboard("de-latin1"), keyboard_of("de"));
        assert_eq!(console_keyboard("de_CH-latin1"), keyboard_of("ch"));
        assert_eq!(console_keyboard("uk"), keyboard_of("gb"));
        let x = "Section \"InputClass\"\n  Option \"XkbLayout\" \"fr\"\nEndSection\n";
        assert_eq!(x_keyboard(x), Some("fr"));
    }

    #[test]
    fn time_zones_have_the_names_of_windows() {
        let zone = |name| time_zone_of(name).unwrap_or_default();
        assert_eq!(zone("Europe/Berlin"), "W. Europe Standard Time");
        assert_eq!(zone("Asia/Kolkata"), "India Standard Time");
        assert_eq!(zone("UTC"), "UTC");
        assert_eq!(zone("Mars/Base"), "");
        let link = Path::new("../usr/share/zoneinfo/America/New_York");
        assert_eq!(zone_in(link), Some("America/New_York"));
    }

    #[test]
    fn names_follow_the_rules_of_windows() {
        assert_eq!(user_name("tom").as_deref(), Ok("tom"));
        assert!(user_name("a/b").is_err());
        assert!(user_name("guest").is_err());
        assert!(user_name("a name that is much too long").is_err());
        assert_eq!(
            computer_name("my-pc.lan\n", "tom").as_deref(),
            Some("MY-PC")
        );
        assert_eq!(computer_name("tom", "Tom").as_deref(), Some("TOM-PC"));
        assert_eq!(computer_name("12345", "tom"), None);
        let accounts = "root:x:0:0::/root:/bin/sh\ntom:x:1000:1000:Tom M.,,,:/home/tom:/bin/sh\n";
        assert_eq!(full_name(accounts, "tom").as_deref(), Some("Tom M."));
        assert_eq!(full_name(accounts, "root"), None);
    }

    #[test]
    fn the_file_says_it_all() {
        let mut answers = Answers {
            user: "tom".into(),
            full_name: "Tom & Co".into(),
            computer: None,
            ui_language: "en-US".into(),
            region: "de-DE".into(),
            keyboard: keyboard_of("de"),
            time_zone: time_zone_of("Europe/Berlin"),
        };
        let xml = answers.xml();
        for part in [
            "<Name>tom</Name>",
            "<DisplayName>Tom &amp; Co</DisplayName>",
            "<ComputerName>*</ComputerName>",
            "<InputLocale>0407:00000407</InputLocale>",
            "<UILanguage>en-US</UILanguage>",
            "<UserLocale>de-DE</UserLocale>",
            "<TimeZone>W. Europe Standard Time</TimeZone>",
        ] {
            assert!(xml.contains(part), "{part}");
        }
        answers.time_zone = None;
        answers.keyboard = None;
        assert!(!answers.xml().contains("TimeZone"));
        assert!(answers.xml().contains("<InputLocale>de-DE</InputLocale>"));
    }
}
