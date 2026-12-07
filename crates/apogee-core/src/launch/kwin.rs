//! Keeping the applications' overlays above the game under KWin, and each application in a taskbar
//! entry of its own.
//!
//! An application started beside the game (ACT, say) draws each overlay in a topmost, borderless
//! window titled with the overlay's own name, which the user picks. KWin keeps a focused full-screen
//! window above every ordinary "keep above" window, so without help the overlays sink under the game
//! the moment it is focused. A window rule forcing them into KWin's overlay layer fixes that. Every
//! window in the game's session shares one class, and overlay titles are free text, so the rule
//! matches that class and excludes the windows that must stay ordinary by title: the game's, each
//! application's main window, and those of a program that runs inside the game's own process and
//! titles every window it opens with its name. An application's own dialogs float above the game
//! too, which is harmless.
//!
//! One more rule per application gives it a taskbar entry of its own. A taskbar groups windows by
//! their desktop file, and with one class for the whole session the application would otherwise sit
//! inside the game's entry, so that clicking the game's entry could bring it up. The rule names the
//! application's own desktop file for the windows whose title starts with its main window's.
//!
//! The rules are merged into the user's rules file as groups of their own, leaving every rule of
//! theirs as it was. Only the rules for the applications that are on are kept: switching one off
//! takes its rule away, and with none on the overlay rule goes too.

use std::path::Path;

use crate::program::DesktopApp;

/// The overlay rule's group, which is also its entry in `[General] rules`.
fn overlays() -> &'static str {
    "apogee-overlays"
}

/// Every group this launcher may have written: the overlay rule and one per application. Groups of
/// an application no longer known are still ours to take away.
fn owned(group: &str) -> bool {
    group == overlays() || DesktopApp::all().any(|(_, app)| app.identity == group)
}

/// `text` with every character a PCRE pattern gives a meaning escaped.
fn literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\.^$|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Each rule's group and its body, for windows of `class`, with `apps` on and `game_titles` the
/// titles of the windows that belong to the game. No rule at all with no application on.
fn rules(class: &str, apps: &[DesktopApp], game_titles: &[&str]) -> Vec<(String, String)> {
    if apps.is_empty() {
        return Vec::new();
    }
    let ordinary: String = std::iter::once("(?!FINAL FANTASY XIV$)".to_owned())
        .chain(
            apps.iter()
                .map(|app| format!("(?!{})", literal(app.window_title))),
        )
        .chain(
            game_titles
                .iter()
                .map(|title| format!("(?!{})", literal(title))),
        )
        .collect();
    let mut out = vec![(
        overlays().to_owned(),
        format!(
            "Description=Apogee: overlays above the game\n\
             wmclass={class}\nwmclassmatch=1\n\
             title=^{ordinary}.+$\ntitlematch=3\n\
             layer=overlay\nlayerrule=2\n"
        ),
    )];
    out.extend(apps.iter().map(|app| {
        (
            app.identity.to_owned(),
            format!(
                "Description=Apogee: {} in a taskbar entry of its own\n\
                 wmclass={class}\nwmclassmatch=1\n\
                 title=^{}\ntitlematch=3\n\
                 desktopfile={}\ndesktopfilerule=2\n",
                app.name,
                literal(app.window_title),
                app.identity
            ),
        )
    }));
    out
}

/// Make `kwinrulesrc` under `config_home` hold exactly the rules for `apps` on windows of `class`,
/// with `game_titles` kept with the game, and return whether it changed (so the caller asks KWin to
/// reload only then). A file that holds none of ours, with no application on, is not touched.
///
/// # Errors
/// Whatever reading or writing the rules file raised.
pub(crate) fn sync(
    config_home: &Path,
    class: &str,
    apps: &[DesktopApp],
    game_titles: &[&str],
) -> std::io::Result<bool> {
    rewrite(config_home, |current| {
        merged(current, &rules(class, apps, game_titles), owned)
    })
}

/// Take `app`'s rule out of `kwinrulesrc` under `config_home`, and the overlay rule too when
/// `last` (no application is on anywhere any more). Returns whether the file changed.
///
/// # Errors
/// As [`sync`].
pub(crate) fn remove(config_home: &Path, app: &DesktopApp, last: bool) -> std::io::Result<bool> {
    rewrite(config_home, |current| {
        merged(current, &[], |group| {
            group == app.identity || (last && group == overlays())
        })
    })
}

fn rewrite(config_home: &Path, next: impl FnOnce(&str) -> String) -> std::io::Result<bool> {
    let path = config_home.join("kwinrulesrc");
    let current = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    let next = next(&current);
    if next == current {
        return Ok(false);
    }
    std::fs::create_dir_all(config_home)?;
    let staged = path.with_extension("apogee-new");
    std::fs::write(&staged, &next)?;
    std::fs::rename(&staged, &path)?;
    Ok(true)
}

/// `current` with every group `drop` names taken out and `ours` put in: each group replaced or
/// appended, and listed once in `[General] rules` with `count` matching the list. A file holding no
/// group `drop` names, with nothing to put in, comes back as it was.
fn merged(current: &str, ours: &[(String, String)], drop: impl Fn(&str) -> bool) -> String {
    let mut sections: Vec<(String, Vec<String>)> = vec![(String::new(), Vec::new())];
    for line in current.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            sections.push((trimmed[1..trimmed.len() - 1].to_owned(), Vec::new()));
        } else if let Some((_, lines)) = sections.last_mut() {
            lines.push(line.to_owned());
        }
    }
    let gone = |name: &str| drop(name) || ours.iter().any(|(group, _)| name == group);
    if ours.is_empty() && !sections.iter().any(|(name, _)| gone(name)) {
        return current.to_owned();
    }
    sections.retain(|(name, _)| !gone(name));
    let at = if let Some(at) = sections.iter().position(|(name, _)| name == "General") {
        at
    } else {
        sections.insert(1, ("General".to_owned(), Vec::new()));
        1
    };
    let general = &mut sections[at].1;
    let mut listed: Vec<String> = general
        .iter()
        .find_map(|line| line.trim().strip_prefix("rules="))
        .map(|list| {
            list.split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty() && !gone(id))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    listed.extend(ours.iter().map(|(group, _)| group.clone()));
    general.retain(|line| {
        let key = line.trim();
        !key.starts_with("rules=") && !key.starts_with("count=")
    });
    general.retain(|line| !line.trim().is_empty());
    general.insert(0, format!("count={}", listed.len()));
    general.insert(1, format!("rules={}", listed.join(",")));
    for (group, body) in ours {
        sections.push((group.clone(), body.lines().map(str::to_owned).collect()));
    }

    let mut out = String::new();
    for (name, lines) in &sections {
        let body: Vec<&String> = lines.iter().filter(|l| !l.trim().is_empty()).collect();
        if name.is_empty() {
            for line in body {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push('[');
        out.push_str(name);
        out.push_str("]\n");
        for line in body {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Ask a running KWin to reload its rules. Best effort: with no KWin on the session bus the rule is
/// simply picked up the next time KWin starts.
pub(crate) fn reload() {
    let tried = [
        (
            "busctl",
            &[
                "--user",
                "call",
                "org.kde.KWin",
                "/KWin",
                "org.kde.KWin",
                "reconfigure",
            ][..],
        ),
        ("qdbus", &["org.kde.KWin", "/KWin", "reconfigure"][..]),
    ];
    for (program, args) in tried {
        if std::process::Command::new(program)
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
        {
            return;
        }
    }
    tracing::info!(
        "KWin did not take a reload request; the overlay rule applies when it next starts"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn users() -> &'static str {
        "[General]\ncount=1\nrules=act-overlays-on-top\n\n[act-overlays-on-top]\n\
                         Description=mine\nwmclass=steam_app_0\nlayer=overlay\nlayerrule=2\n"
    }

    fn act() -> DesktopApp {
        crate::ProgramName::Act.desktop_app().unwrap()
    }

    /// A second application, standing in for the next one the table gains.
    fn other() -> DesktopApp {
        DesktopApp {
            identity: "apogee-other",
            name: "Other (Tool)",
            comment: "c",
            exe: "Apogee/Other/other.exe",
            window_title: "Other (Tool)",
        }
    }

    fn with(current: &str, class: &str, apps: &[DesktopApp]) -> String {
        merged(current, &rules(class, apps, &["XivAlexander"]), |group| {
            owned(group) || apps.iter().any(|app| app.identity == group)
        })
    }

    #[test]
    fn the_rules_join_the_users_rules_and_leave_theirs_alone() {
        let out = with(users(), "steam_app_apogee", &[act()]);
        assert!(
            out.contains("count=3\nrules=act-overlays-on-top,apogee-overlays,apogee-act\n"),
            "{out}"
        );
        assert!(out.contains("[act-overlays-on-top]\nDescription=mine\nwmclass=steam_app_0\n"));
        assert!(out.contains(
            "title=^(?!FINAL FANTASY XIV$)(?!Advanced Combat Tracker)(?!XivAlexander).+$\n"
        ));
        // ACT's taskbar rule gathers its main window, by title, under its own desktop file.
        assert!(
            out.contains("title=^Advanced Combat Tracker\ntitlematch=3\ndesktopfile=apogee-act\n")
        );
        // A second pass changes nothing, so KWin is not asked to reload every launch.
        assert_eq!(with(&out, "steam_app_apogee", &[act()]), out);
    }

    /// Two applications each get a taskbar rule, both main windows stay out of the overlay layer,
    /// and a title's pattern characters are matched literally.
    #[test]
    fn each_application_gets_its_own_rule() {
        let out = with("", "steam_app_apogee", &[act(), other()]);
        assert!(
            out.starts_with("[General]\ncount=3\nrules=apogee-overlays,apogee-act,apogee-other\n"),
            "{out}"
        );
        assert!(out.contains("(?!Advanced Combat Tracker)(?!Other \\(Tool\\))(?!XivAlexander)"));
        assert!(out.contains("title=^Other \\(Tool\\)\ntitlematch=3\ndesktopfile=apogee-other\n"));

        // Switching one off takes its rule away and keeps the other's.
        let fewer = with(&out, "steam_app_apogee", &[other()]);
        assert!(!fewer.contains("[apogee-act]"), "{fewer}");
        assert!(fewer.contains("[apogee-other]") && fewer.contains("count=2\n"));
    }

    #[test]
    fn a_stale_rule_is_replaced_not_duplicated_and_a_missing_file_is_created() {
        let old = with(users(), "steam_app_0", &[act()]);
        let out = with(&old, "steam_app_apogee", &[act()]);
        assert_eq!(out.matches("[apogee-overlays]").count(), 1);
        assert_eq!(out.matches("[apogee-act]").count(), 1);
        assert!(
            out.contains("wmclass=steam_app_apogee\n")
                && !out.contains("wmclass=steam_app_0\nwmclassmatch")
        );
        assert!(out.contains("count=3\n"));

        let fresh = with("", "steam_app_apogee", &[act()]);
        assert!(
            fresh.starts_with("[General]\ncount=2\nrules=apogee-overlays,apogee-act\n"),
            "{fresh}"
        );
    }

    /// With nothing on, our rules leave and the user's stay; a file with none of ours is untouched.
    #[test]
    fn no_application_on_leaves_only_the_users_rules() {
        let ours = with(users(), "steam_app_apogee", &[act()]);
        let none = with(&ours, "steam_app_apogee", &[]);
        assert!(!none.contains("apogee-"), "{none}");
        assert!(
            none.contains("count=1\nrules=act-overlays-on-top\n"),
            "{none}"
        );
        assert!(none.contains("[act-overlays-on-top]\nDescription=mine\n"));
        let odd = "# a comment\n[General]\nrules=x\n\n\n[x]\nk=v\n";
        assert_eq!(with(odd, "steam_app_apogee", &[]), odd);
    }

    #[test]
    fn syncing_and_removing_write_the_file_only_when_it_changes() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("kwinrulesrc");
        assert!(!sync(home.path(), "steam_app_apogee", &[], &[]).unwrap());
        assert!(!path.exists(), "nothing on writes no file");
        assert!(sync(home.path(), "steam_app_apogee", &[act()], &[]).unwrap());
        assert!(!sync(home.path(), "steam_app_apogee", &[act()], &[]).unwrap());

        // Removing an application that others still use keeps the overlay rule; the last one takes
        // it too.
        assert!(remove(home.path(), &act(), false).unwrap());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("[apogee-act]") && text.contains("[apogee-overlays]"));
        assert!(remove(home.path(), &act(), true).unwrap());
        assert!(!std::fs::read_to_string(&path).unwrap().contains("apogee-"));
        assert!(!remove(home.path(), &act(), true).unwrap());
    }
}
