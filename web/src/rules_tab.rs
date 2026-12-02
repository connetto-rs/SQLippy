//! The Rules tab, a searchable list of every rule and one page per rule with
//! its reported and corrected example, both checked live.

use std::cmp::Reverse;
use std::rc::Rc;

use dioxus::prelude::*;
use dioxus_code::{Code, SourceCode};
use dioxus_code_editor::{CodeEditor, Language};
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::fa_solid_icons::{
    FaBan, FaBook, FaBug, FaCircleCheck, FaDiagramProject, FaEye, FaGaugeHigh, FaGlasses,
    FaLayerGroup, FaMagnifyingGlass, FaPaintbrush, FaTriangleExclamation, FaWrench, FaXmark,
};
use sqlippy::prelude::{
    Basis, Declaration, DefaultConstrainer, Engine, LintGroup, ParserDB, RuleKind,
};

use crate::analysis::{Dialect, DialectChoice, analyze};
use crate::catalog::{CatalogEntry, catalog, kind_phrase};
use crate::proposal::{ProposeLint, proposal_url};
use crate::route::Route;
use crate::rule_icons::RuleIcon;
use crate::{Tone, code_theme, settings};

/// The rule list beside the opened rule, or a prompt to open one.
#[component]
pub fn RulesTab(selected: Option<String>) -> Element {
    let rules = use_hook(|| Rc::new(catalog()));
    let mut query = use_signal(String::new);
    let mut group = use_signal::<Option<LintGroup>>(|| None);
    let mut facet = use_signal::<Option<Facet>>(|| None);
    let needle = query.read().trim().to_lowercase();
    let snake_needle = needle.replace(' ', "_");
    let chosen = group();
    let narrowed = facet();
    let shown: Vec<&CatalogEntry> = rules
        .iter()
        .filter(|rule| chosen.is_none_or(|group| group == rule.group))
        .filter(|rule| narrowed.is_none_or(|facet| facet.matches(rule)))
        .filter(|rule| {
            needle.is_empty()
                || rule.name.contains(&snake_needle)
                || rule.rationale.to_lowercase().contains(&needle)
        })
        .collect();
    let opened = selected
        .as_deref()
        .and_then(|name| rules.iter().find(|rule| rule.name == name));

    rsx! {
        div { class: if opened.is_some() { "rules-layout has-rule" } else { "rules-layout" },
            aside { class: "rule-index",
                div { class: "rule-index-head",
                    h2 {
                        Icon { width: 16, height: 16, icon: FaBook, class: "section-icon".to_string() }
                        "Rules"
                        span { class: "panel-sub", "{shown.len()} of {rules.len()}" }
                    }
                    ProposeLint { label: "Propose", href: proposal_url(None) }
                }
                label { class: "rule-search",
                    Icon { width: 13, height: 13, icon: FaMagnifyingGlass }
                    input {
                        r#type: "search",
                        placeholder: "Search by name or rationale",
                        aria_label: "Search the rules",
                        value: query(),
                        oninput: move |evt| query.set(evt.value()),
                    }
                }
                div { class: "pills",
                    button {
                        class: if chosen.is_none() { "pill active" } else { "pill" },
                        "aria-pressed": chosen.is_none().to_string(),
                        onclick: move |_| group.set(None),
                        Icon { width: 12, height: 12, icon: FaLayerGroup }
                        "all"
                    }
                    for candidate in LintGroup::ALL {
                        button {
                            class: if chosen == Some(candidate) { "pill group-pill active {group_tone(candidate)}" } else { "pill group-pill {group_tone(candidate)}" },
                            "aria-pressed": (chosen == Some(candidate)).to_string(),
                            onclick: move |_| group.set(Some(candidate)),
                            GroupIcon { group: candidate }
                            "{candidate}"
                        }
                    }
                }
                if let Some(active) = narrowed {
                    button {
                        class: "facet-active",
                        title: "Show the rules of every subject, engine, basis and declaration again",
                        onclick: move |_| facet.set(None),
                        "{active.label()}"
                        Icon { width: 11, height: 11, icon: FaXmark }
                    }
                }
                nav { class: "rule-links", aria_label: "Rules",
                    for heading in LintGroup::ALL {
                        if shown.iter().any(|rule| rule.group == heading) {
                            h3 { key: "{heading}", class: "rule-group-heading {group_tone(heading)}",
                                span { class: "rule-group-name",
                                    GroupIcon { group: heading }
                                    "{heading}"
                                }
                                span { class: "rule-group-level", "{heading.default_level()} by default" }
                            }
                            for rule in shown.iter().filter(|rule| rule.group == heading) {
                                a {
                                    key: "{rule.name}",
                                    class: if opened.is_some_and(|open| open.name == rule.name) { "rule-link active {Tone::of(rule.level, rule.group).class()}" } else { "rule-link {Tone::of(rule.level, rule.group).class()}" },
                                    href: Route::Rules(Some(rule.name.to_owned())).href(),
                                    title: "{rule.name}",
                                    RuleIcon { rule: rule.name, size: 12 }
                                    "{rule.name}"
                                }
                            }
                        }
                    }
                    if shown.is_empty() {
                        p { class: "output-empty", "No rule matches." }
                    }
                }
            }
            match opened {
                Some(rule) => rsx! { RulePage { key: "{rule.name}", rule: rule.clone() } },
                None => rsx! { RulesOverview { rules: rules.clone(), group, facet } },
            }
        }
    }
}

/// The crate's README example, which runs as a doctest.
const README: &str = include_str!("../../README.md");

/// The dependencies the README example needs.
const DEPENDENCIES: &str = r#"[dependencies]
sqlippy = { git = "https://github.com/connetto-rs/SQLippy" }
sqlparser = { git = "https://github.com/apache/datafusion-sqlparser-rs" }"#;

/// The first Rust block of the README.
fn readme_example() -> &'static str {
    let start = README
        .find("```rust\n")
        .map_or(0, |fence| fence + "```rust\n".len());
    let length = README[start..].find("\n```").unwrap_or(0);
    &README[start..start + length]
}

/// A property the index can be narrowed to, besides the group and the search.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Facet {
    /// Rules registered on this kind of object.
    Kind(RuleKind),
    /// Rules running on exactly these engines.
    Engines(&'static [Engine]),
    /// Rules deciding from this basis.
    Basis(Basis),
    /// Rules that need this deployment declaration.
    Requires(Declaration),
}

impl Facet {
    fn matches(self, rule: &CatalogEntry) -> bool {
        match self {
            Self::Kind(kind) => rule.kinds.contains(&kind),
            Self::Engines(engines) => rule.engines == engines,
            Self::Basis(basis) => rule.basis == basis,
            Self::Requires(declaration) => rule.requires.contains(&declaration),
        }
    }

    fn label(self) -> String {
        match self {
            Self::Kind(kind) => kind_phrase(kind).to_owned(),
            Self::Engines([only]) => format!("{only} only"),
            Self::Engines(engines) => engines
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" and "),
            Self::Basis(Basis::Declared) => "declared structure".to_owned(),
            Self::Basis(Basis::Names) => "guesses from names".to_owned(),
            Self::Requires(declaration) => declaration.to_string(),
        }
    }
}

/// Every facet of `rules` under its heading with the number of rules it
/// keeps, most rules first.
fn facet_sections(rules: &[CatalogEntry]) -> [(&'static str, Vec<(Facet, usize)>); 4] {
    let mut sections = [
        ("Inspects", Vec::new()),
        ("Runs on", Vec::new()),
        ("Decides from", Vec::new()),
        ("Needs the deployment to declare", Vec::new()),
    ];
    for rule in rules {
        let kinds = rule
            .kinds
            .iter()
            .enumerate()
            .filter(|(position, kind)| !rule.kinds[..*position].contains(kind))
            .map(|(_, kind)| (0, Facet::Kind(*kind)));
        let facets = kinds
            .chain([
                (1, Facet::Engines(rule.engines)),
                (2, Facet::Basis(rule.basis)),
            ])
            .chain(
                rule.requires
                    .iter()
                    .map(|declaration| (3, Facet::Requires(*declaration))),
            );
        for (section, facet) in facets {
            let counts = &mut sections[section].1;
            match counts.iter_mut().find(|(seen, _)| *seen == facet) {
                Some((_, count)) => *count += 1,
                None => counts.push((facet, 1)),
            }
        }
    }
    for (_, counts) in &mut sections {
        counts.sort_by_key(|(_, count)| Reverse(*count));
    }
    sections
}

/// What a group holds.
const fn group_meaning(group: LintGroup) -> &'static str {
    match group {
        LintGroup::Correctness => "Schemas that are outright wrong or useless.",
        LintGroup::Suspicious => "Schemas that are most likely wrong.",
        LintGroup::Perf => "Schemas that can be written to run faster.",
        LintGroup::Complexity => "Schemas that can be written more simply.",
        LintGroup::Style => "Conventions a schema should follow.",
        LintGroup::Pedantic => "Strict checks with occasional false positives.",
        LintGroup::Restriction => "Checks that only some projects want.",
    }
}

/// The rules page before any rule is opened. Every group and facet narrows
/// the index.
#[component]
fn RulesOverview(
    rules: Rc<Vec<CatalogEntry>>,
    group: Signal<Option<LintGroup>>,
    facet: Signal<Option<Facet>>,
) -> Element {
    let (mut group, mut facet) = (group, facet);
    let sections = facet_sections(&rules);
    rsx! {
        section { class: "rule-overview",
            h3 { class: "overview-heading", "Groups" }
            ul { class: "rule-overview-groups",
                for heading in LintGroup::ALL {
                    li { key: "{heading}",
                        button {
                            class: if group() == Some(heading) { "pill group-pill active {group_tone(heading)}" } else { "pill group-pill {group_tone(heading)}" },
                            onclick: move |_| group.set(Some(heading)),
                            GroupIcon { group: heading }
                            "{heading}"
                        }
                        span { class: "group-meaning", "{group_meaning(heading)}" }
                        span { class: "group-count",
                            "{rules.iter().filter(|rule| rule.group == heading).count()} rules, {heading.default_level()} by default"
                        }
                    }
                }
            }
            div { class: "facet-grid",
                for (heading, counts) in sections {
                    div { key: "{heading}", class: "facet-block",
                        h3 { class: "overview-heading", "{heading}" }
                        for (candidate, count) in counts {
                            button {
                                class: if facet() == Some(candidate) { "facet active" } else { "facet" },
                                onclick: move |_| facet.set(Some(candidate)),
                                span { "{candidate.label()}" }
                                span { class: "facet-count", "{count}" }
                            }
                        }
                    }
                }
            }
            h3 { class: "overview-heading", "Get started" }
            p {
                "Add SQLippy and the parser it reads, then check a parsed schema. Levels change per group or per rule, and the "
                code { "allow_*" }
                " methods excuse one reviewed finding."
            }
            pre { class: "dependencies", code { "{DEPENDENCIES}" } }
            div { class: "readme-example",
                Code { src: SourceCode::new(Language::Rust, readme_example()), theme: code_theme() }
            }
            p { class: "propose-row",
                "Missing a check? "
                ProposeLint { label: "Propose a new lint", href: proposal_url(None) }
            }
        }
    }
}

/// The tone class a group's rules run at by default.
fn group_tone(group: LintGroup) -> &'static str {
    Tone::of(group.default_level(), group).class()
}

/// The icon that marks `group` in the pills and the rule index.
#[component]
fn GroupIcon(group: LintGroup) -> Element {
    match group {
        LintGroup::Correctness => rsx! { Icon { width: 12, height: 12, icon: FaBug } },
        LintGroup::Suspicious => rsx! { Icon { width: 12, height: 12, icon: FaEye } },
        LintGroup::Perf => rsx! { Icon { width: 12, height: 12, icon: FaGaugeHigh } },
        LintGroup::Complexity => rsx! { Icon { width: 12, height: 12, icon: FaDiagramProject } },
        LintGroup::Style => rsx! { Icon { width: 12, height: 12, icon: FaPaintbrush } },
        LintGroup::Pedantic => rsx! { Icon { width: 12, height: 12, icon: FaGlasses } },
        LintGroup::Restriction => rsx! { Icon { width: 12, height: 12, icon: FaBan } },
    }
}

/// One rule, explained, with its reported and corrected example.
#[component]
fn RulePage(rule: CatalogEntry) -> Element {
    let tone = Tone::of(rule.level, rule.group).class();
    let kinds = rule
        .kinds
        .iter()
        .map(|kind| kind_phrase(*kind))
        .collect::<Vec<_>>()
        .join(" and ");
    let requires = rule
        .requires
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" and ");
    let engines = rule
        .engines
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" and ");

    rsx! {
        section { class: "rule-page {tone}",
            a { class: "rule-back", href: Route::Rules(None).href(), "← All rules" }
            div { class: "finding-head",
                h2 { class: "rule-title",
                    RuleIcon { rule: rule.name, size: 18 }
                    "{rule.name}"
                }
                if rule.basis == Basis::Names {
                    span {
                        class: "heuristic",
                        title: "This rule guesses what an object holds from words in its name.",
                        "heuristic"
                    }
                }
                span {
                    class: "chip {tone}",
                    title: "Runs at {rule.level} by default, in the {rule.group} group",
                    "{rule.level} · {rule.group}"
                }
            }
            p { class: "rule-rationale", "{rule.rationale}" }
            p { class: "rule-meta",
                "Runs on {kinds}."
                if !rule.requires.is_empty() {
                    " Needs the deployment to declare {requires}."
                }
                if rule.engines != Engine::ALL {
                    " Checks only schemas that run on {engines}."
                }
            }
            if let Some(source) = rule.source {
                p { class: "rule-meta",
                    "Source: "
                    a { href: source, target: "_blank", rel: "noopener", "{source_host(source)}" }
                }
            }
            p { class: "field-help",
                "Both examples are live: edit either one and SQLippy checks it again. They run with every rule enabled, for an API that serves the public schema to the roles anon and authenticated through a pooler and names the caller with current_setting('app.user_id', true)."
            }
            div { class: "example-pair",
                ExamplePanel {
                    rule: rule.name,
                    title: "Reported",
                    initial: rule.example.bad,
                    expects_findings: true,
                }
                ExamplePanel {
                    rule: rule.name,
                    title: "Corrected",
                    initial: rule.example.good,
                    expects_findings: false,
                }
            }
        }
    }
}

/// The host part of `url`, which names a source more readably than the full
/// link.
fn source_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest)
}

/// An editable example and what `rule` reports on it.
#[component]
fn ExamplePanel(
    rule: &'static str,
    title: &'static str,
    initial: &'static str,
    expects_findings: bool,
) -> Element {
    let constrainer: Rc<DefaultConstrainer<ParserDB>> = use_hook(|| Rc::new(settings::examples()));
    let mut sql = use_signal(|| initial.to_owned());
    let outcome = use_memo(move || {
        analyze(
            &sql.read(),
            DialectChoice::Only(Dialect::PostgreSql),
            &constrainer,
        )
        .map(|report| {
            report
                .findings
                .into_iter()
                .filter(|finding| finding.rule == rule)
                .collect::<Vec<_>>()
        })
        .map_err(|failure| failure.to_string())
    });
    let class = if expects_findings {
        "example bad"
    } else {
        "example good"
    };

    rsx! {
        div { class: "{class}",
            h3 { "{title}" }
            CodeEditor {
                value: sql(),
                language: Language::Sql,
                theme: code_theme(),
                line_numbers: true,
                spellcheck: false,
                aria_label: format!("{title} example of {rule}"),
                class: "editor".to_string(),
                oninput: move |value| sql.set(value),
            }
            match &*outcome.read() {
                Err(failure) => rsx! {
                    div { class: "parse-error",
                        Icon { width: 14, height: 14, icon: FaTriangleExclamation }
                        span { "{failure}" }
                    }
                },
                Ok(findings) if findings.is_empty() => rsx! {
                    p { class: "example-verdict clean",
                        Icon { width: 13, height: 13, icon: FaCircleCheck }
                        span { "{rule} reports nothing here." }
                    }
                },
                Ok(findings) => rsx! {
                    ul { class: "example-findings",
                        for (i, finding) in findings.iter().enumerate() {
                            li { key: "{i}",
                                p { class: "finding-message",
                                    span { class: "finding-object", "{finding.object}" }
                                    " {finding.message}"
                                }
                                p { class: "finding-fix",
                                    Icon { width: 12, height: 12, icon: FaWrench }
                                    span { "{finding.resolution}" }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{facet_sections, readme_example};
    use crate::catalog::catalog;

    #[test]
    fn every_facet_counts_the_rules_it_keeps() {
        let rules = catalog();
        for (heading, counts) in facet_sections(&rules) {
            assert!(!counts.is_empty(), "{heading} lists no facet");
            for (facet, count) in counts {
                let kept = rules.iter().filter(|rule| facet.matches(rule)).count();
                assert_eq!(count, kept, "{heading}: {}", facet.label());
            }
        }
    }

    #[test]
    fn the_readme_example_is_the_whole_first_rust_block() {
        let example = readme_example();
        assert!(example.starts_with("use sqlippy::prelude::*;"));
        assert!(example.trim_end().ends_with('}'));
        assert!(!example.contains("```"));
    }
}
