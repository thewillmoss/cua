// SPDX-License-Identifier: FSL-1.1-MIT
// Copyright (c) 2026 Cua AI, Inc.
//! Conservative exact native effect registry; unknown names deny when fenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Effect {
    Observation,
    Mutation,
    Unknown,
}
pub(super) fn classify(name: &str) -> Effect {
    match name {
        "screenshot" | "list_windows" | "list_apps" | "browser_list_tabs" => Effect::Observation,
        "click" | "double_click" | "right_click" | "move" | "mouse" | "drag" | "scroll"
        | "type" | "type_text" | "press" | "key" | "hotkey" | "launch_app" | "browser_prepare"
        | "browser_navigate" | "browser_click" | "browser_type" | "browser_fill"
        | "browser_select" | "browser_dialog" | "browser_upload" | "browser_download" => {
            Effect::Mutation
        }
        _ => Effect::Unknown,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cdp_and_unknown_mutators_are_not_observation() {
        assert_eq!(classify("browser_navigate"), Effect::Mutation);
        assert_eq!(classify("browser_dialog"), Effect::Mutation);
        assert_eq!(classify("some_future_mutator"), Effect::Unknown);
        assert_eq!(classify("screenshot"), Effect::Observation);
    }
}
