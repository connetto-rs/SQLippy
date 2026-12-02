//! SQLippy web app. Lints PostgreSQL and SQLite schemas and the statements
//! applications send to them, entirely client-side in WebAssembly.

mod analysis;
mod catalog;
mod examples;
mod get_started;
mod mascot;
mod proposal;
mod route;
mod rule_icons;
mod rules_tab;
mod settings;

use dioxus::html::FileData;
use dioxus::prelude::*;
use dioxus_code::{CodeTheme, Theme};
use dioxus_code_editor::{CodeEditor, Language};
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::fa_brands_icons::FaGithub;
use dioxus_free_icons::icons::fa_solid_icons::{
    FaBook, FaCircleCheck, FaCode, FaDatabase, FaDownload, FaFeather, FaFolderOpen, FaGripVertical,
    FaHeart, FaMagnifyingGlass, FaRocket, FaShieldHalved, FaSliders, FaTable,
    FaTriangleExclamation, FaUpload, FaWrench, FaXmark,
};
use sqlippy::prelude::{Basis, Level, LintGroup};

use crate::analysis::{DialectChoice, Finding, Report, analyze};
use crate::examples::{EXAMPLES, ExampleIcon};
use crate::get_started::GetStarted;
use crate::mascot::Mascot;
use crate::proposal::{ProposeLint, proposal_url};
use crate::route::{Route, use_route};
use crate::rule_icons::RuleIcon;
use crate::rules_tab::RulesTab;

const REPO_URL: &str = "https://github.com/connetto-rs/SQLippy";
const SPONSOR_URL: &str = "https://github.com/sponsors/LucaCappelletti94";
const CLIPPY_URL: &str = "https://doc.rust-lang.org/clippy/";

/// Saves the JSON it receives as a file, since a page can only download
/// through a link.
const DOWNLOAD_SCRIPT: &str = r#"
const json = await dioxus.recv();
const link = document.createElement("a");
link.href = URL.createObjectURL(new Blob([json], { type: "application/json" }));
link.download = "sqlippy-findings.json";
link.click();
setTimeout(() => URL.revokeObjectURL(link.href), 1000);
"#;

fn main() {
    dioxus::launch(App);
}

/// The input the rules read and what they last reported on it.
#[derive(Clone, Copy)]
struct Check {
    sql: Signal<String>,
    pedantic: Signal<bool>,
    dialect: Signal<DialectChoice>,
    report: Signal<Option<Report>>,
    error: Signal<Option<String>>,
}

impl Check {
    /// Runs the rules over the current editor contents. Never blanks the
    /// findings on error: the last good report stays and the failure shows in
    /// the input pane.
    fn run(mut self) {
        if self.sql.peek().trim().is_empty() {
            self.report.set(None);
            self.error.set(None);
            return;
        }
        let checked = settings::playground(*self.pedantic.peek())
            .map_err(|failure| failure.to_string())
            .and_then(|constrainer| {
                analyze(&self.sql.peek(), *self.dialect.peek(), &constrainer)
                    .map_err(|failure| failure.to_string())
            });
        match checked {
            Ok(checked) => {
                self.report.set(Some(checked));
                self.error.set(None);
            }
            Err(failure) => self.error.set(Some(failure)),
        }
    }
}

/// Reads uploaded files in filename order, or relative-path order for a
/// folder, into the editor and checks them.
fn load_files(
    mut uploaded: Vec<FileData>,
    by_path: bool,
    check: Check,
    mut files: Signal<Vec<(String, String)>>,
) {
    if by_path {
        uploaded.sort_by_key(FileData::path);
    } else {
        uploaded.sort_by_key(FileData::name);
    }
    let mut sql = check.sql;
    spawn(async move {
        let mut collected: Vec<(String, String)> = Vec::new();
        for file in &uploaded {
            if let Ok(text) = file.read_string().await {
                collected.push((file.name(), text));
            }
        }
        if !collected.is_empty() {
            sql.set(concat_files(&collected));
            files.set(collected);
            check.run();
        }
    });
}

/// Concatenates uploaded file contents in list order.
fn concat_files(files: &[(String, String)]) -> String {
    files
        .iter()
        .map(|(_, content)| content.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Saves `report` as `sqlippy-findings.json`.
fn download(report: &Report) {
    let json = report.to_json();
    spawn(async move {
        let saving = document::eval(DOWNLOAD_SCRIPT);
        if saving.send(json).is_ok() {
            let _ = saving.await;
        }
    });
}

/// Syntax theme following the OS light or dark preference.
pub(crate) fn code_theme() -> CodeTheme {
    CodeTheme::system(Theme::GITHUB_LIGHT, Theme::GITHUB_DARK)
}

/// How a finding or rule is colored: red when denied, violet for the opt-in
/// pedantic and restriction groups, amber for every other warning.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    Deny,
    Warn,
    Pedantic,
}

impl Tone {
    pub(crate) fn of(level: Level, group: LintGroup) -> Self {
        match (level, group) {
            (Level::Deny, _) => Self::Deny,
            (_, LintGroup::Pedantic | LintGroup::Restriction) => Self::Pedantic,
            _ => Self::Warn,
        }
    }

    pub(crate) fn class(self) -> &'static str {
        match self {
            Self::Deny => "tone-deny",
            Self::Warn => "tone-warn",
            Self::Pedantic => "tone-pedantic",
        }
    }
}

/// Font Awesome glyph for an example pill.
fn example_icon(icon: ExampleIcon) -> Element {
    match icon {
        ExampleIcon::Schema => rsx! { Icon { width: 12, height: 12, icon: FaTable } },
        ExampleIcon::Security => rsx! { Icon { width: 12, height: 12, icon: FaShieldHalved } },
        ExampleIcon::Queries => rsx! { Icon { width: 12, height: 12, icon: FaMagnifyingGlass } },
        ExampleIcon::Sqlite => rsx! { Icon { width: 12, height: 12, icon: FaFeather } },
    }
}

#[component]
fn App() -> Element {
    let check = Check {
        sql: use_signal(|| EXAMPLES[0].sql.to_string()),
        pedantic: use_signal(|| false),
        dialect: use_signal(|| EXAMPLES[0].dialect),
        report: use_signal(|| None),
        error: use_signal(|| None),
    };
    let Check {
        mut sql,
        mut pedantic,
        mut dialect,
        report,
        error,
    } = check;
    let mut files = use_signal::<Vec<(String, String)>>(Vec::new);
    let mut drag_from = use_signal::<Option<usize>>(|| None);
    let mut active_example = use_signal::<Option<usize>>(|| Some(0));
    let mut settings_open = use_signal(|| false);
    let route = use_route();

    // `peek` inside keeps this from re-subscribing, so it runs once on mount.
    use_effect(move || check.run());

    rsx! {
        main { class: "app",
            header { class: "topbar",
                div { class: "brand",
                    Mascot {}
                    h1 { "SQLippy" }
                }
                p { class: "tagline",
                    a { href: CLIPPY_URL, target: "_blank", rel: "noopener", "Clippy" }
                    "-style lints for PostgreSQL and SQLite schemas and queries."
                }
                nav { class: "topbar-actions", aria_label: "Project resources",
                    button {
                        r#type: "button",
                        class: "icon-link",
                        title: "Settings",
                        "aria-label": "Settings",
                        "aria-expanded": settings_open().to_string(),
                        "aria-controls": "settings",
                        onclick: move |_| settings_open.toggle(),
                        Icon { width: 15, height: 15, icon: FaSliders }
                    }
                    a {
                        class: "icon-link",
                        href: REPO_URL,
                        target: "_blank",
                        rel: "noopener",
                        title: "GitHub repository. Opens in a new tab.",
                        "aria-label": "GitHub repository. Opens in a new tab.",
                        Icon { width: 15, height: 15, icon: FaGithub }
                    }
                    a {
                        class: if report.read().is_some() { "icon-link heartbtn heart-attention" } else { "icon-link heartbtn" },
                        href: SPONSOR_URL,
                        target: "_blank",
                        rel: "noopener",
                        title: "Support this project. Opens in a new tab.",
                        "aria-label": "Support this project. Opens in a new tab.",
                        Icon { width: 15, height: 15, icon: FaHeart }
                    }
                }
            }
            if settings_open() {
                div { class: "backdrop", onclick: move |_| settings_open.set(false) }
            }
            aside {
                id: "settings",
                class: if settings_open() { "sidebar open" } else { "sidebar" },
                aria_label: "Settings",
                onkeydown: move |event| {
                    if event.key() == Key::Escape {
                        settings_open.set(false);
                    }
                },
                div { class: "sidebar-head",
                    h2 { "Settings" }
                    button {
                        r#type: "button",
                        class: "icon-link",
                        title: "Close the settings",
                        "aria-label": "Close the settings",
                        onclick: move |_| settings_open.set(false),
                        Icon { width: 14, height: 14, icon: FaXmark }
                    }
                }
                label { class: "choice",
                    span { class: "choice-title",
                        Icon { width: 12, height: 12, icon: FaDatabase }
                        "Dialect"
                    }
                    select {
                        onchange: move |event| {
                            let picked = event.value();
                            if let Some(chosen) = DialectChoice::ALL.into_iter().find(|candidate| candidate.name() == picked) {
                                dialect.set(chosen);
                                if active_example().is_some_and(|i| EXAMPLES[i].dialect != chosen) {
                                    active_example.set(None);
                                }
                                check.run();
                            }
                        },
                        for candidate in DialectChoice::ALL {
                            option { value: candidate.name(), selected: candidate == dialect(), "{candidate.name()}" }
                        }
                    }
                }
                if let (DialectChoice::Automatic, Some(read)) = (dialect(), report.read().as_ref()) {
                    p { class: "choice-note", "Read as {read.dialect}, the first of PostgreSQL, SQLite and Generic that parses it." }
                }
                label { class: "toggle",
                    input {
                        r#type: "checkbox",
                        checked: pedantic(),
                        onchange: move |event| {
                            pedantic.set(event.checked());
                            check.run();
                        },
                    }
                    "Also run the pedantic and restriction rules"
                }
                p { class: "field-help",
                    "Rules run at their group's default level. The row-level security rules assume an API connecting as "
                    code { "{settings::ANONYMOUS_ROLE}" }
                    " or "
                    code { "{settings::APP_ROLE}" }
                    " that names the caller with "
                    code { "{settings::CREDENTIAL}" }
                    "."
                }
            }
            nav { class: "tabs", aria_label: "Sections",
                a {
                    class: if *route.read() == Route::Playground { "tab active" } else { "tab" },
                    href: Route::Playground.href(),
                    Icon { width: 14, height: 14, icon: FaCode }
                    "Playground"
                }
                a {
                    class: if matches!(*route.read(), Route::Rules(_)) { "tab active" } else { "tab" },
                    href: Route::Rules(None).href(),
                    Icon { width: 14, height: 14, icon: FaBook }
                    "Rules"
                }
                a {
                    class: if *route.read() == Route::GetStarted { "tab active" } else { "tab" },
                    href: Route::GetStarted.href(),
                    Icon { width: 14, height: 14, icon: FaRocket }
                    "Get started"
                }
            }
            if let Route::Rules(selected) = &*route.read() {
                RulesTab { selected: selected.clone() }
            } else if *route.read() == Route::GetStarted {
                GetStarted {}
            } else {
            div { class: "layout",
                InputPane {
                    sql,
                    error: error.read().clone(),
                    files: files.read().clone(),
                    active_example: active_example(),
                    on_pick_example: move |i: usize| {
                        sql.set(EXAMPLES[i].sql.to_string());
                        dialect.set(EXAMPLES[i].dialect);
                        files.set(Vec::new());
                        active_example.set(Some(i));
                        check.run();
                    },
                    on_upload: move |uploaded: Vec<FileData>| {
                        active_example.set(None);
                        load_files(uploaded, false, check, files);
                    },
                    on_upload_folder: move |uploaded: Vec<FileData>| {
                        active_example.set(None);
                        load_files(uploaded, true, check, files);
                    },
                    on_edit: move |value: String| {
                        active_example.set(None);
                        sql.set(value);
                        check.run();
                    },
                    on_drag_start: move |i: usize| drag_from.set(Some(i)),
                    on_drop: move |i: usize| {
                        if let Some(from) = drag_from.take()
                            && from != i
                            && from < files.read().len()
                        {
                            let mut list = files.write();
                            let item = list.remove(from);
                            let at = i.min(list.len());
                            list.insert(at, item);
                        }
                        sql.set(concat_files(&files.read()));
                        check.run();
                    },
                    on_remove: move |i: usize| {
                        files.write().remove(i);
                        sql.set(concat_files(&files.read()));
                        check.run();
                    },
                }
                FindingsPane {
                    report: report.read().clone(),
                    stale: error.read().is_some(),
                    proposal: proposal_url(Some(&sql.read())),
                }
            }
            }
        }
    }
}

#[component]
fn InputPane(
    sql: Signal<String>,
    error: Option<String>,
    files: Vec<(String, String)>,
    active_example: Option<usize>,
    on_pick_example: EventHandler<usize>,
    on_upload: EventHandler<Vec<FileData>>,
    on_upload_folder: EventHandler<Vec<FileData>>,
    on_edit: EventHandler<String>,
    on_drag_start: EventHandler<usize>,
    on_drop: EventHandler<usize>,
    on_remove: EventHandler<usize>,
) -> Element {
    rsx! {
        section { class: "pane", aria_label: "SQL input",
            div { class: "pane-bar",
                div { class: "pills",
                    for (i, example) in EXAMPLES.iter().enumerate() {
                        button {
                            class: if active_example == Some(i) { "pill active" } else { "pill" },
                            title: "{example.description}",
                            aria_label: "Load the {example.label} example",
                            "aria-pressed": (active_example == Some(i)).to_string(),
                            onclick: move |_| on_pick_example.call(i),
                            {example_icon(example.icon)}
                            "{example.label}"
                        }
                    }
                }
                div { class: "actions",
                    label { class: "icon-link", title: "Upload one or more .sql files, sorted by filename and concatenated in that order",
                        Icon { width: 16, height: 16, icon: FaUpload }
                        input {
                            class: "file-input",
                            r#type: "file",
                            accept: ".sql",
                            multiple: true,
                            aria_label: "Upload one or more .sql files, ordered by filename",
                            onchange: move |evt| on_upload.call(evt.files()),
                        }
                    }
                    label { class: "icon-link", title: "Upload a folder of migrations, sorted by relative path and concatenated in that order",
                        Icon { width: 16, height: 16, icon: FaFolderOpen }
                        input {
                            class: "file-input",
                            r#type: "file",
                            directory: true,
                            aria_label: "Upload a folder of .sql migrations, ordered by relative path",
                            onchange: move |evt| on_upload_folder.call(evt.files()),
                        }
                    }
                }
            }

            if !files.is_empty() {
                div { class: "pane-section",
                    span { class: "field-label", "Ordered input files (drag to reorder)" }
                    ul { class: "file-list",
                        for (i, (name, _)) in files.iter().enumerate() {
                            li {
                                key: "{name}-{i}",
                                draggable: true,
                                ondragstart: move |_| on_drag_start.call(i),
                                ondragover: move |e| e.prevent_default(),
                                ondrop: move |e| { e.prevent_default(); on_drop.call(i); },
                                Icon { width: 12, height: 12, icon: FaGripVertical, class: "drag-handle".to_string() }
                                span { class: "file-order", "{i + 1}." }
                                span { "{name}" }
                                button {
                                    class: "file-remove",
                                    title: "Remove this file from the input",
                                    aria_label: "Remove {name} from the input",
                                    onclick: move |_| on_remove.call(i),
                                    Icon { width: 12, height: 12, icon: FaXmark }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "editor-box",
                CodeEditor {
                    value: sql(),
                    language: Language::Sql,
                    theme: code_theme(),
                    line_numbers: true,
                    spellcheck: false,
                    placeholder: "Paste DDL, policies and the queries your application sends".to_string(),
                    aria_label: "SQL input".to_string(),
                    class: "editor".to_string(),
                    oninput: move |value| on_edit.call(value),
                }
            }

            if let Some(failure) = error {
                div { class: "parse-error",
                    Icon { width: 14, height: 14, icon: FaTriangleExclamation }
                    span { "{failure}" }
                }
            }
        }
    }
}

/// `stale` marks a report of the last SQL that parsed, kept while the editor
/// holds SQL that does not. `proposal` opens a lint proposal for the SQL.
#[component]
fn FindingsPane(report: Option<Report>, stale: bool, proposal: String) -> Element {
    let Some(report) = report else {
        return rsx! {
            section { class: "pane", aria_label: "Findings",
                p { class: "output-empty", "Paste or upload a schema, or pick an example, to see what SQLippy reports." }
            }
        };
    };

    let count = |tone: Tone| {
        report
            .findings
            .iter()
            .filter(|finding| Tone::of(finding.level, finding.group) == tone)
            .count()
    };
    let (denied, warned, pedantic) = (count(Tone::Deny), count(Tone::Warn), count(Tone::Pedantic));

    rsx! {
        section { class: "pane", aria_label: "Findings",
            div { class: "pane-bar",
                div { class: "summary",
                    if !stale && report.findings.is_empty() && report.lookups.is_empty() {
                        span { class: "chip tone-ok",
                            Icon { width: 12, height: 12, icon: FaCircleCheck }
                            "Nothing to report"
                        }
                    }
                    if denied > 0 {
                        span { class: "chip tone-deny", "{denied} deny" }
                    }
                    if warned > 0 {
                        span { class: "chip tone-warn", "{warned} warn" }
                    }
                    if pedantic > 0 {
                        span { class: "chip tone-pedantic", "{pedantic} pedantic" }
                    }
                }
                div { class: "actions",
                    ProposeLint { label: "Propose a lint", href: proposal }
                    button {
                        r#type: "button",
                        class: "icon-link",
                        title: "Download the findings as JSON",
                        "aria-label": "Download the findings as JSON",
                        onclick: {
                            let report = report.clone();
                            move |_| download(&report)
                        },
                        Icon { width: 15, height: 15, icon: FaDownload }
                    }
                }
            }
            if stale {
                div { class: "stale-banner",
                    Icon { width: 14, height: 14, icon: FaTriangleExclamation }
                    span { "These findings are for the last SQL that parsed, not the SQL in the editor." }
                }
            }
            if !report.lookups.is_empty() {
                div { class: "pane-section",
                    span { class: "field-label", "Lookups that failed" }
                    ul { class: "lookup-list",
                        for lookup in report.lookups.iter() {
                            li { "{lookup}" }
                        }
                    }
                }
            }
            div { class: "finding-list",
                for (i, finding) in report.findings.iter().enumerate() {
                    FindingCard { key: "{i}", finding: finding.clone() }
                }
            }
        }
    }
}

#[component]
fn FindingCard(finding: Finding) -> Element {
    let tone = Tone::of(finding.level, finding.group).class();
    let href = Route::Rules(Some(finding.rule.to_owned())).href();
    rsx! {
        article { class: "finding {tone}",
            div { class: "finding-head",
                a {
                    class: "finding-rule",
                    href: "{href}",
                    title: "{finding.rationale}",
                    RuleIcon { rule: finding.rule, size: 12 }
                    "{finding.rule}"
                }
                if finding.basis == Basis::Names {
                    span {
                        class: "heuristic",
                        title: "This rule guesses what the object holds from words in its name, so the finding can be wrong.",
                        "heuristic"
                    }
                }
                span { class: "finding-object", "{finding.object}" }
                span {
                    class: "chip {tone}",
                    title: "Raised at {finding.level} by a rule of the {finding.group} group",
                    "{finding.level} · {finding.group}"
                }
            }
            p { class: "finding-message", "{finding.message}" }
            p { class: "finding-fix",
                Icon { width: 11, height: 11, icon: FaWrench }
                span { "{finding.resolution}" }
            }
            if !finding.sites.is_empty() {
                ul { class: "finding-sites",
                    for site in finding.sites.iter() {
                        li { "{site}" }
                    }
                }
            }
        }
    }
}
