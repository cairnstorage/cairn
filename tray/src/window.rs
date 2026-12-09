//! The tray's window in a process of its own: `cairn-tray --window TAB`, the same program, which the tray
//! starts when the window is asked for and which ends when the window closes. A web engine brings
//! processes of its own, WebKit's three on macOS (the page, its drawing and its loading), WebView2's on
//! Windows, WebKitGTK's on Linux, and some of them stay for as long as the process that made a webview
//! runs: so the tray's own process never makes one, and they all go with the window's.
//!
//! The two talk in JSON lines, a [`Line`] each: the tray on the window's standard input, the window on
//! its standard output. The tray tells it which tab to show and to come forward, what the menu has
//! said a person should read, and each root's open conflicts as the tray's hub asks for them; the
//! window tells the tray what it asked for and was told, which the menu shows too. When the tray ends,
//! the window's standard input closes, and the window ends with it.

use crate::gui::{self, hub};
use cairn_protocol::local::{DeletedItem, OpenConflict, Secs};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tauri::{AppHandle, Manager};

/// What the tray and its window tell each other, a JSON line each. One that does not read, from a
/// later version say, is passed over.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Line {
    /// To the window: show this tab, and come forward.
    Show(String),
    /// To the window: something a person should read, which the tray had to say.
    Notice(String),
    /// Either way: a root's open conflicts as a daemon last listed them, and when. The tray's, as its
    /// hub asks; the window's, when it asked.
    Conflicts {
        root_id: String,
        at: Secs,
        list: Result<Vec<OpenConflict>, String>,
    },
    /// To the tray: what the window was told was deleted in the days the menu shows.
    Deleted {
        root_id: String,
        list: Result<Vec<DeletedItem>, String>,
    },
    /// To the tray: the window brought something back, so Recently deleted is asked for again.
    Undeleted(String),
    /// Either way: when Check for updates was last clicked, which the window shows as checking until a
    /// run ends after it, closed and opened again meanwhile or not.
    UpdateAsked(Secs),
    /// To the tray: the window changed the tray's settings, which it reads again.
    Settings,
    /// To the tray: the window has closed, and its process is ending; a window asked for now is a new
    /// one.
    Closed,
}

impl Line {
    fn write(&self, to: &mut impl Write) -> std::io::Result<()> {
        let mut bytes = serde_json::to_vec(self).map_err(std::io::Error::other)?;
        bytes.push(b'\n');
        to.write_all(&bytes)?;
        to.flush()
    }
}

/// What the tray has passed on to a window, so that each is passed on once.
#[derive(Debug, Default)]
struct Sent {
    notice: u64,
    conflicts: Vec<(String, crate::hub::Listed<OpenConflict>)>,
    asked: Option<Secs>,
}

impl Sent {
    /// What the tray has to tell a window that has been told `self`: the newest notice, each root's
    /// conflicts that changed, and when Check for updates was clicked.
    fn due(&mut self, s: &crate::hub::State, asked: Option<Secs>) -> Vec<Line> {
        let mut lines = Vec::new();
        if s.notice.0 > self.notice {
            self.notice = s.notice.0;
            if !s.notice.1.is_empty() {
                lines.push(Line::Notice(s.notice.1.clone()));
            }
        }
        for r in &s.roots {
            let Some(listed) = &r.conflicts else { continue };
            if self.passed(&r.entry.root_id, listed) {
                continue;
            }
            self.conflicts_told(&r.entry.root_id, listed.clone());
            lines.push(Line::Conflicts {
                root_id: r.entry.root_id.clone(),
                at: listed.0,
                list: listed.1.clone(),
            });
        }
        if asked.is_some() && asked != self.asked {
            self.asked = asked;
            lines.extend(asked.map(Line::UpdateAsked));
        }
        lines
    }

    fn passed(&self, root_id: &str, listed: &crate::hub::Listed<OpenConflict>) -> bool {
        self.conflicts
            .iter()
            .any(|(id, l)| id == root_id && l == listed)
    }

    /// The window has them: it was sent them, or told the tray of them.
    fn conflicts_told(&mut self, root_id: &str, listed: crate::hub::Listed<OpenConflict>) {
        self.conflicts.retain(|(id, _)| id != root_id);
        self.conflicts.push((root_id.to_string(), listed));
    }
}

/// The window's process, as the tray knows it.
struct Window {
    /// Which of the tray's windows: a later one is another.
    id: u64,
    pid: u32,
    input: ChildStdin,
    sent: Sent,
    /// Set once its process has ended and been waited for.
    ended: Arc<AtomicBool>,
}

static WINDOW: Mutex<Option<Window>> = Mutex::new(None);
static NEXT: AtomicU64 = AtomicU64::new(1);

fn window() -> MutexGuard<'static, Option<Window>> {
    WINDOW.lock().unwrap_or_else(|e| e.into_inner())
}

/// In the tray: shows the window at `tab`, starting its process if none runs. Off the event loop, as
/// it may wait on a window busy reading.
pub fn show(tab: &str) {
    let mut w = window();
    if let Some(open) = w.as_mut() {
        allow_forward(open.pid);
        if Line::Show(tab.to_string()).write(&mut open.input).is_ok() {
            return;
        }
        // It ended unannounced: its reader, seeing its output close, says why.
        *w = None;
    }
    match start(tab) {
        Ok(open) => {
            let id = open.id;
            *w = Some(open);
            drop(w);
            std::thread::spawn(move || pass_on(id));
        }
        Err(e) => crate::log(&format!("cannot open the window: {e}")),
    }
}

/// In the tray, before it starts again: closes the window and waits a moment for its process to go,
/// so that none is left behind, unwaited for, by a tray that runs on in the same process.
pub fn end() {
    let Some(open) = window().take() else { return };
    drop(open.input);
    let start = std::time::Instant::now();
    while !open.ended.load(Ordering::SeqCst) && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start(tab: &str) -> std::io::Result<Window> {
    let program = crate::update::program().ok_or_else(|| {
        std::io::Error::other("cannot tell where the tray is, to start its window")
    })?;
    let mut command = Command::new(&program);
    command
        .args(["--window", tab])
        .env_remove(crate::update::RESTARTED)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // A tray built as a console program, as a debug build is, would give it a console of its own.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn()?;
    let pid = child.id();
    allow_forward(pid);
    let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill();
        return Err(std::io::Error::other(
            "the window's process came without its pipes",
        ));
    };
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let ended = Arc::new(AtomicBool::new(false));
    let e = ended.clone();
    std::thread::spawn(move || listen(id, child, output, e));
    Ok(Window {
        id,
        pid,
        input,
        sent: Sent::default(),
        ended,
    })
}

/// In the tray: passes on to window `id` what it has not been told, each time the hub changes, until
/// it is no longer the window.
fn pass_on(id: u64) {
    let mut version = 0;
    loop {
        {
            let mut w = window();
            let Some(open) = w.as_mut().filter(|o| o.id == id) else {
                return;
            };
            let lines = open.sent.due(&hub().lock(), gui::asked());
            for line in lines {
                if line.write(&mut open.input).is_err() {
                    *w = None;
                    return;
                }
            }
        }
        version = hub().wait_past(version, Duration::from_secs(2));
    }
}

/// In the tray: what window `id` says, until it ends; then waits for its process.
fn listen(id: u64, mut child: std::process::Child, output: ChildStdout, ended: Arc<AtomicBool>) {
    let mut said_else = false;
    for line in BufReader::new(output).lines() {
        let Ok(line) = line else { break };
        let parsed = serde_json::from_str::<Line>(&line);
        let mut w = window();
        let current = w.as_mut().filter(|o| o.id == id);
        match parsed {
            Ok(Line::Conflicts { root_id, at, list }) => {
                if let Some(open) = current {
                    open.sent.conflicts_told(&root_id, (at, list.clone()));
                }
                drop(w);
                hub().set_conflicts(&root_id, (at, list));
            }
            Ok(Line::Deleted { root_id, list }) => {
                drop(w);
                hub().keep_deleted(&root_id, list);
            }
            Ok(Line::Undeleted(root_id)) => {
                drop(w);
                hub().deleted_changed(&root_id);
            }
            Ok(Line::UpdateAsked(at)) => {
                if let Some(open) = current {
                    open.sent.asked = Some(at);
                }
                drop(w);
                gui::set_asked(at);
            }
            Ok(Line::Settings) => {
                drop(w);
                if let Some(e) = crate::settings::load() {
                    crate::log(&format!(
                        "{e}: using the defaults until a setting is changed"
                    ));
                }
            }
            Ok(Line::Closed) => {
                if current.is_some() {
                    *w = None;
                }
            }
            Ok(Line::Show(_) | Line::Notice(_)) => {}
            // Something else wrote to its output, a library say: said once, the rest let be.
            Err(_) if !said_else => {
                said_else = true;
                crate::log(&format!(
                    "the window wrote what is not for the tray: {}",
                    crate::model::clip_middle(&line, 200)
                ));
            }
            Err(_) => {}
        }
    }
    let status = child.wait();
    {
        let mut w = window();
        if w.as_ref().is_some_and(|o| o.id == id) {
            *w = None;
        }
    }
    ended.store(true, Ordering::SeqCst);
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => crate::log(&format!("the window's process ended: {s}")),
        Err(e) => crate::log(&format!("cannot tell how the window's process ended: {e}")),
    }
}

/// On Windows a process may bring its window forward only while the one a person is using lets it:
/// the tray, which the click was on, lets its window.
#[cfg(windows)]
fn allow_forward(pid: u32) {
    // SAFETY: a plain call with a process ID.
    unsafe {
        windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(pid);
    }
}

#[cfg(not(windows))]
fn allow_forward(_pid: u32) {}

/// In the window's process: what the tray says, on a thread of its own, until its standard input
/// closes, when the window ends too.
pub fn listen_to_tray(app: AppHandle) {
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            match serde_json::from_str::<Line>(&line) {
                Ok(Line::Show(tab)) => {
                    hub().ask_tab(&tab);
                    forward(&app);
                }
                Ok(Line::Notice(text)) => hub().notice(text),
                Ok(Line::Conflicts { root_id, at, list }) => {
                    hub().set_conflicts(&root_id, (at, list))
                }
                Ok(Line::UpdateAsked(at)) => gui::set_asked(at),
                Ok(_) => {}
                Err(e) => crate::log(&format!("the tray said what the window does not read: {e}")),
            }
        }
        // Once the window has closed, the tray lets go of it, which is what ended its input then.
        if !CLOSED.load(Ordering::SeqCst) {
            crate::log("the tray has ended, and its window with it");
        }
        app.exit(0);
        // Should the event loop not end, the process does.
        std::thread::sleep(Duration::from_secs(5));
        std::process::exit(0);
    });
}

/// In the window's process: the window has closed, and the process is ending.
static CLOSED: AtomicBool = AtomicBool::new(false);

/// In the window's process, once its window has closed: tells the tray, once.
pub fn closed() {
    if !CLOSED.swap(true, Ordering::SeqCst) {
        tell(&Line::Closed);
    }
}

/// In the window's process: tells the tray, on standard output.
pub fn tell(line: &Line) {
    static OUT: Mutex<()> = Mutex::new(());
    let _one = OUT.lock().unwrap_or_else(|e| e.into_inner());
    // A tray that has ended reads none of it, and the window is ending too.
    let _ = line.write(&mut std::io::stdout().lock());
}

/// In the window's process: brings the window forward.
pub fn forward(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::{Link, RootView, State};
    use cairn_protocol::local::RootEntry;

    fn root(id: &str, conflicts: Option<crate::hub::Listed<OpenConflict>>) -> RootView {
        let entry = RootEntry {
            path: format!("/nowhere/{id}").into(),
            root_id: id.into(),
            server: String::new(),
            added: 0,
        };
        let mut r = RootView::detached(entry, Link::Connecting, None);
        r.conflicts = conflicts;
        r
    }

    fn open(seq: u64) -> OpenConflict {
        OpenConflict {
            seq,
            time: 0,
            device_name: "b".into(),
            copy: None,
            original: None,
            copy_display: "a (conflict).txt".into(),
            original_display: Some("a.txt".into()),
        }
    }

    #[test]
    fn a_new_window_is_told_the_last_notice_and_each_roots_conflicts_once() {
        let mut s = State {
            roots: vec![root("a", Some((5, Ok(vec![open(1)])))), root("b", None)],
            notice: (3, "The daemon did not take that".into()),
            ..State::default()
        };
        let mut sent = Sent::default();
        assert_eq!(
            sent.due(&s, Some(40)),
            vec![
                Line::Notice("The daemon did not take that".into()),
                Line::Conflicts {
                    root_id: "a".into(),
                    at: 5,
                    list: Ok(vec![open(1)])
                },
                Line::UpdateAsked(40),
            ]
        );
        assert_eq!(sent.due(&s, Some(40)), vec![], "each once");
        // Asked again within the same second, with another answer: passed on.
        s.roots[0].conflicts = Some((5, Ok(Vec::new())));
        s.roots[1].conflicts = Some((6, Err("no answer".into())));
        assert_eq!(sent.due(&s, Some(40)).len(), 2);
        // What the window told the tray is not told back to it.
        sent.conflicts_told("a", (9, Ok(vec![open(2)])));
        s.roots[0].conflicts = Some((9, Ok(vec![open(2)])));
        assert_eq!(sent.due(&s, Some(40)), vec![]);
    }

    #[test]
    fn each_line_is_one_line_of_json() {
        let line = Line::Conflicts {
            root_id: "r".into(),
            at: 7,
            list: Err("cannot list them:\nthe server is away".into()),
        };
        let mut out = Vec::new();
        line.write(&mut out).unwrap();
        assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 1);
        assert!(out.ends_with(b"\n"));
        let back: Line = serde_json::from_slice(&out).unwrap();
        assert_eq!(back, line);
        for line in [
            Line::Show("conflicts".into()),
            Line::Closed,
            Line::Settings,
            Line::Undeleted("r".into()),
        ] {
            let text = serde_json::to_string(&line).unwrap();
            assert_eq!(serde_json::from_str::<Line>(&text).unwrap(), line);
        }
    }
}
