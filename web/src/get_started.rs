//! The Get started tab, how to run SQLippy on a schema from Rust.

use dioxus::prelude::*;
use dioxus_code::{Code, Language, SourceCode};

use crate::code_theme;

/// The crate's README, whose first Rust block runs as a doctest.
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

/// The dependencies and the README example.
#[component]
pub fn GetStarted() -> Element {
    rsx! {
        section { class: "get-started",
            p {
                "Add SQLippy and the parser it reads, then check a parsed schema. Levels change per group or per rule, and the "
                code { "allow_*" }
                " methods excuse one reviewed finding."
            }
            pre { class: "dependencies", code { "{DEPENDENCIES}" } }
            div { class: "readme-example",
                Code { src: SourceCode::new(Language::Rust, readme_example()), theme: code_theme() }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::readme_example;

    #[test]
    fn the_readme_example_is_the_whole_first_rust_block() {
        let example = readme_example();
        assert!(example.starts_with("use sqlippy::prelude::*;"));
        assert!(example.trim_end().ends_with('}'));
        assert!(!example.contains("```"));
    }
}
