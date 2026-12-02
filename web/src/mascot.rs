//! The mascot beside the title, resting most of the time and playing one of
//! its clips now and then or when clicked, the way Clippy did.

use dioxus::prelude::*;
use gloo_timers::future::TimeoutFuture;

const STILL: &str = include_str!("mascot/still.svg");

const CLIPS: [&str; 3] = [
    include_str!("mascot/look.svg"),
    include_str!("mascot/hop.svg"),
    include_str!("mascot/stretch.svg"),
];

/// Must match the `animation-delay` step the clips were drawn with.
const FRAMES_PER_SECOND: u32 = 12;

const SHORTEST_REST_MILLIS: u32 = 8_000;
const LONGEST_REST_MILLIS: u32 = 24_000;

/// The mascot, playing a random clip after each random rest and on click.
#[component]
pub fn Mascot() -> Element {
    let playing = use_signal(|| None::<&'static str>);
    use_future(move || async move {
        loop {
            TimeoutFuture::new(rest_millis()).await;
            if playing.peek().is_none() {
                play(playing).await;
            }
        }
    });
    rsx! {
        button {
            class: "mascot",
            r#type: "button",
            title: "Play an animation",
            "aria-label": "Play an animation of the SQLippy mascot",
            onclick: move |_| {
                if playing.peek().is_none() {
                    spawn(play(playing));
                }
            },
            dangerous_inner_html: playing().unwrap_or(STILL),
        }
    }
}

/// Shows a random clip for as long as it plays. Callers start it only while
/// `playing` is `None`, so two plays never overlap.
async fn play(mut playing: Signal<Option<&'static str>>) {
    let clip = any_clip();
    playing.set(Some(clip));
    TimeoutFuture::new(play_millis(clip)).await;
    playing.set(None);
}

/// How long a clip plays, one frame per `<g>`.
fn play_millis(clip: &str) -> u32 {
    let frames =
        u32::try_from(clip.matches("<g").count()).expect("a clip holds a few dozen frames");
    frames * 1000 / FRAMES_PER_SECOND
}

fn rest_millis() -> u32 {
    let span = f64::from(LONGEST_REST_MILLIS - SHORTEST_REST_MILLIS);
    let offset = (js_sys::Math::random() * span).floor();
    debug_assert!(
        (0.0..span).contains(&offset),
        "Math.random() lies in [0, 1)"
    );
    // Lossless: the floor of a value in [0, span) is a whole number below a u32.
    SHORTEST_REST_MILLIS + offset as u32
}

fn any_clip() -> &'static str {
    let draw = (js_sys::Math::random() * 3.0).floor();
    debug_assert!((0.0..3.0).contains(&draw), "Math.random() lies in [0, 1)");
    // Lossless: the floor of a value in [0, 3) is 0, 1 or 2.
    CLIPS[draw as usize]
}
