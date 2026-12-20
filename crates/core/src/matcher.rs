//! Pure process-to-rule matching.
//!
//! No OS APIs, no administrator rights, no drivers: given plain
//! [`ProcessSnapshot`] values and an ancestor chain, decide which
//! [`AppRule`] (if any) governs a process. The engine feeds this with live
//! snapshots from its process tracker; unit tests feed it fixtures.
//!
//! Precedence (stable contract):
//! 1. First enabled rule matching the process itself, in rule order.
//! 2. Otherwise, walking ancestors nearest-first, the first enabled rule
//!    with `include_children = true` matching that ancestor.
//!
//! Disabled rules never match and never confer inheritance. Processes that
//! match nothing are returned as `None` — callers must leave their traffic
//! completely untouched (architecture principle #1).

use crate::config::{AppConfig, AppRule, MatchCriteria};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A point-in-time view of one process, produced by the engine's process
/// tracker (mock in Phase 0, ToolHelp/ETW in Phase 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub exe_name: String,
    pub exe_path: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct RuleMatcher {
    rules: Vec<AppRule>,
}

impl RuleMatcher {
    pub fn new(rules: Vec<AppRule>) -> Self {
        Self { rules }
    }

    pub fn from_config(config: &AppConfig) -> Self {
        Self::new(config.rules.clone())
    }

    pub fn rules(&self) -> &[AppRule] {
        &self.rules
    }

    /// Find the governing rule for `process`. `ancestors` is the parent
    /// chain, nearest ancestor first (empty for top-level processes).
    pub fn match_process<'a>(
        &'a self,
        process: &ProcessSnapshot,
        ancestors: &[ProcessSnapshot],
    ) -> Option<&'a AppRule> {
        for rule in &self.rules {
            if rule.enabled && process_matches_criteria(&rule.match_criteria, process) {
                return Some(rule);
            }
        }
        for ancestor in ancestors {
            for rule in &self.rules {
                if rule.enabled
                    && rule.include_children
                    && process_matches_criteria(&rule.match_criteria, ancestor)
                {
                    return Some(rule);
                }
            }
        }
        None
    }

    pub fn is_match(&self, process: &ProcessSnapshot, ancestors: &[ProcessSnapshot]) -> bool {
        self.match_process(process, ancestors).is_some()
    }

    /// First rule (enabled or disabled) whose criteria match the process
    /// itself. Used by the tray to tell "this app already has a rule"
    /// apart from "no rule targets this app yet".
    pub fn find_any_rule(&self, process: &ProcessSnapshot) -> Option<&AppRule> {
        self.rules
            .iter()
            .find(|rule| process_matches_criteria(&rule.match_criteria, process))
    }
}

/// Direct (non-inherited) criteria check for one process.
pub fn process_matches_criteria(criteria: &MatchCriteria, process: &ProcessSnapshot) -> bool {
    match criteria {
        MatchCriteria::ExactName { exe_name } => exe_name_matches(exe_name, process),
        MatchCriteria::PathPrefix { prefix } => {
            path_has_prefix(&process.exe_path.to_string_lossy(), prefix)
        }
        MatchCriteria::Glob { pattern } => {
            let path = process.exe_path.to_string_lossy();
            if glob_match(pattern, &path) {
                return true;
            }
            // A separator-free pattern is most naturally read as a file-name
            // pattern (e.g. "Discord*.exe").
            if !pattern.contains(['\\', '/']) && glob_match(pattern, &process.exe_name) {
                return true;
            }
            false
        }
        MatchCriteria::Any { patterns } => patterns
            .iter()
            .any(|nested| process_matches_criteria(nested, process)),
    }
}

fn exe_name_matches(criteria_name: &str, process: &ProcessSnapshot) -> bool {
    let wanted = file_name_of(criteria_name).to_lowercase();
    if wanted.is_empty() {
        return false;
    }
    if file_name_of(&process.exe_name).to_lowercase() == wanted {
        return true;
    }
    match process.exe_path.file_name() {
        Some(name) => name.to_string_lossy().to_lowercase() == wanted,
        None => false,
    }
}

fn file_name_of(name: &str) -> &str {
    match name.rfind(['\\', '/']) {
        Some(idx) => &name[idx + 1..],
        None => name,
    }
}

/// Case-insensitive directory-prefix check with a path-boundary guard:
/// prefix `...\Discord` must not match `...\DiscordEvil\app.exe`.
pub fn path_has_prefix(path: &str, prefix: &str) -> bool {
    let normalized_path = normalize_path(path);
    let normalized_prefix = normalize_path(prefix).trim_end_matches('\\').to_string();
    if normalized_prefix.is_empty() {
        return false;
    }
    if normalized_path == normalized_prefix {
        return true;
    }
    match normalized_path.strip_prefix(&normalized_prefix) {
        Some(rest) => rest.starts_with('\\'),
        None => false,
    }
}

fn normalize_path(s: &str) -> String {
    s.replace('/', "\\").to_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobToken {
    Literal(char),
    /// `?` — exactly one non-separator character.
    Question,
    /// `*` — any run of non-separator characters.
    Star,
    /// `**` — any run of characters, separators included.
    CrossStar,
}

/// Case-insensitive glob match of `pattern` against `text`.
///
/// Both inputs are normalized (`/` becomes `\`, ASCII case folded) before
/// matching. `*` does not cross `\`; `**` does — so `**\app-*\*.exe`
/// matches versioned install folders while `*.exe` stays within one folder.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let tokens = tokenize_glob(&normalize_path(pattern));
    let chars: Vec<char> = normalize_path(text).chars().collect();

    // dp[t][s] == first t tokens match first s chars.
    let mut dp = vec![vec![false; chars.len() + 1]; tokens.len() + 1];
    dp[0][0] = true;
    for (ti, token) in tokens.iter().enumerate() {
        for si in 0..=chars.len() {
            // Compute before assigning: the recurrence reads the previous
            // row and the current row's already-computed prefix.
            let value = match token {
                GlobToken::Literal(c) => si > 0 && dp[ti][si - 1] && chars[si - 1] == *c,
                GlobToken::Question => si > 0 && dp[ti][si - 1] && chars[si - 1] != '\\',
                GlobToken::Star => {
                    dp[ti][si] || (si > 0 && chars[si - 1] != '\\' && dp[ti + 1][si - 1])
                }
                GlobToken::CrossStar => dp[ti][si] || (si > 0 && dp[ti + 1][si - 1]),
            };
            dp[ti + 1][si] = value;
        }
    }
    dp[tokens.len()][chars.len()]
}

fn tokenize_glob(pattern: &str) -> Vec<GlobToken> {
    let mut tokens = Vec::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => {
                if chars.peek() == Some(&'*') {
                    // Collapse any run of '*' into a single `**`.
                    while chars.peek() == Some(&'*') {
                        chars.next();
                    }
                    tokens.push(GlobToken::CrossStar);
                } else {
                    tokens.push(GlobToken::Star);
                }
            }
            '?' => tokens.push(GlobToken::Question),
            other => tokens.push(GlobToken::Literal(other)),
        }
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DpiProfile, RouteMode};

    fn proc(pid: u32, parent_pid: Option<u32>, exe_name: &str, exe_path: &str) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid,
            exe_name: exe_name.to_string(),
            exe_path: PathBuf::from(exe_path),
        }
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "test fixture builder parameterizes child-inheritance behavior"
    )]
    fn exact_rule(id: &str, exe_name: &str, include_children: bool) -> AppRule {
        AppRule {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            match_criteria: MatchCriteria::ExactName {
                exe_name: exe_name.to_string(),
            },
            include_children,
            mode: RouteMode::DpiBypass(DpiProfile::default()),
        }
    }

    #[test]
    fn exact_name_matches_case_insensitively() {
        let matcher = RuleMatcher::new(vec![exact_rule("discord", "Discord.exe", false)]);
        let p = proc(
            100,
            None,
            "discord.EXE",
            r"C:\Users\x\AppData\Local\Discord\app-1.0.1\Discord.exe",
        );
        assert!(matcher.is_match(&p, &[]));
        assert_eq!(
            matcher.match_process(&p, &[]).map(|r| r.id.as_str()),
            Some("discord")
        );
    }

    #[test]
    fn non_listed_game_exe_is_never_matched() {
        // Regression guard for architecture principle #1: a game that is not
        // in the rule list must be left completely alone.
        let matcher = RuleMatcher::new(vec![exact_rule("discord", "Discord.exe", true)]);
        let game = proc(200, None, "Valorant.exe", r"C:\Games\Riot\Valorant.exe");
        assert!(!matcher.is_match(&game, &[]));
        assert!(matcher.match_process(&game, &[]).is_none());
    }

    #[test]
    fn path_prefix_matches_updated_subfolder() {
        let rule = AppRule {
            id: "discord".to_string(),
            name: "Discord".to_string(),
            enabled: true,
            match_criteria: MatchCriteria::PathPrefix {
                prefix: r"C:\Users\x\AppData\Local\Discord".to_string(),
            },
            include_children: false,
            mode: RouteMode::DpiBypass(DpiProfile::default()),
        };
        let matcher = RuleMatcher::new(vec![rule]);
        let updated = proc(
            101,
            None,
            "Discord.exe",
            r"C:\Users\x\AppData\Local\Discord\app-1.0.999\Discord.exe",
        );
        assert!(matcher.is_match(&updated, &[]));

        // Boundary guard: a sibling folder with the same textual prefix
        // must not match.
        let evil = proc(
            102,
            None,
            "Discord.exe",
            r"C:\Users\x\AppData\Local\DiscordEvil\Discord.exe",
        );
        assert!(!matcher.is_match(&evil, &[]));
    }

    #[test]
    fn glob_matches_versioned_subfolder() {
        let rule = AppRule {
            id: "discord".to_string(),
            name: "Discord".to_string(),
            enabled: true,
            match_criteria: MatchCriteria::Glob {
                pattern: r"**\Discord\app-*\Discord.exe".to_string(),
            },
            include_children: true,
            mode: RouteMode::DpiBypass(DpiProfile::default()),
        };
        let matcher = RuleMatcher::new(vec![rule]);
        let p = proc(
            103,
            None,
            "Discord.exe",
            r"C:\Users\x\AppData\Local\Discord\app-1.0.123\Discord.exe",
        );
        assert!(matcher.is_match(&p, &[]));

        let other = proc(
            104,
            None,
            "Other.exe",
            r"C:\Users\x\AppData\Local\Other\app-1.0.123\Other.exe",
        );
        assert!(!matcher.is_match(&other, &[]));
    }

    #[test]
    fn glob_matcher_star_semantics() {
        // `*` stays inside one path segment; `**` crosses separators.
        assert!(glob_match(r"*\Discord.exe", r"C\Discord.exe"));
        assert!(!glob_match(r"*\Discord.exe", r"C:\a\b\Discord.exe"));
        assert!(glob_match(r"**\Discord.exe", r"C:\a\b\Discord.exe"));
        assert!(glob_match(
            r"**\app-*\Discord.exe",
            r"C:\x\app-9.9\Discord.exe"
        ));
        // `?` is exactly one non-separator character.
        assert!(glob_match(r"C:\app-?.exe", r"C:\app-1.exe"));
        assert!(!glob_match(r"C:\app-?.exe", r"C:\app-12.exe"));
        // Case-insensitive, separator-agnostic.
        assert!(glob_match("**/DISCORD.EXE", r"c:\a\discord.exe"));
    }

    #[test]
    fn separator_free_glob_also_matches_exe_name() {
        let rule = AppRule {
            id: "helper".to_string(),
            name: "Helper".to_string(),
            enabled: true,
            match_criteria: MatchCriteria::Glob {
                pattern: "Discord*.exe".to_string(),
            },
            include_children: false,
            mode: RouteMode::DpiBypass(DpiProfile::default()),
        };
        let matcher = RuleMatcher::new(vec![rule]);
        let p = proc(
            105,
            None,
            "DiscordHelper.exe",
            r"D:\somewhere\deep\DiscordHelper.exe",
        );
        assert!(matcher.is_match(&p, &[]));
    }

    #[test]
    fn child_inherits_only_when_include_children() {
        let parent = proc(
            300,
            None,
            "Discord.exe",
            r"C:\Users\x\AppData\Local\Discord\app-1.0.1\Discord.exe",
        );
        let child = proc(
            301,
            Some(300),
            "DiscordHelper.exe",
            r"C:\helpers\DiscordHelper.exe",
        );

        let inheriting = RuleMatcher::new(vec![exact_rule("discord", "Discord.exe", true)]);
        assert_eq!(
            inheriting
                .match_process(&child, std::slice::from_ref(&parent))
                .map(|r| r.id.as_str()),
            Some("discord")
        );

        let non_inheriting = RuleMatcher::new(vec![exact_rule("discord", "Discord.exe", false)]);
        assert!(!non_inheriting.is_match(&child, &[parent]));
    }

    #[test]
    fn grandchild_inherits_through_non_matching_intermediate() {
        let discord = proc(300, None, "Discord.exe", r"C:\Discord\Discord.exe");
        let intermediate = proc(301, Some(300), "Update.exe", r"C:\Discord\Update.exe");
        let grandchild = proc(302, Some(301), "Setup.exe", r"C:\Temp\Setup.exe");
        let matcher = RuleMatcher::new(vec![exact_rule("discord", "Discord.exe", true)]);
        // Ancestors are nearest-first: [parent, grandparent].
        assert_eq!(
            matcher
                .match_process(&grandchild, &[intermediate, discord])
                .map(|r| r.id.as_str()),
            Some("discord")
        );
    }

    #[test]
    fn disabled_rule_never_matches() {
        let mut rule = exact_rule("discord", "Discord.exe", true);
        rule.enabled = false;
        let matcher = RuleMatcher::new(vec![rule]);
        let p = proc(100, None, "Discord.exe", r"C:\Discord\Discord.exe");
        let child = proc(101, Some(100), "Helper.exe", r"C:\Discord\Helper.exe");
        assert!(!matcher.is_match(&p, &[]));
        assert!(!matcher.is_match(&child, &[p]));
    }

    #[test]
    fn find_any_rule_includes_disabled_rules() {
        let mut rule = exact_rule("discord", "Discord.exe", false);
        rule.enabled = false;
        let matcher = RuleMatcher::new(vec![rule]);
        let p = proc(100, None, "Discord.exe", r"C:\Discord\Discord.exe");
        // Disabled: no governing rule, but "has a rule" must still be true.
        assert!(!matcher.is_match(&p, &[]));
        assert_eq!(
            matcher.find_any_rule(&p).map(|r| r.id.as_str()),
            Some("discord")
        );
        let other = proc(101, None, "Game.exe", r"C:\Games\Game.exe");
        assert!(matcher.find_any_rule(&other).is_none());
    }

    #[test]
    fn any_criteria_covers_app_and_update_exe() {
        let rule = AppRule {
            id: "discord".to_string(),
            name: "Discord".to_string(),
            enabled: true,
            match_criteria: MatchCriteria::Any {
                patterns: vec![
                    MatchCriteria::Glob {
                        pattern: r"**\Discord\app-*\Discord.exe".to_string(),
                    },
                    MatchCriteria::Glob {
                        pattern: r"**\Discord\Update.exe".to_string(),
                    },
                ],
            },
            include_children: true,
            mode: RouteMode::DpiBypass(DpiProfile::default()),
        };
        let matcher = RuleMatcher::new(vec![rule]);
        let app = proc(
            1,
            None,
            "Discord.exe",
            r"C:\Users\x\AppData\Local\Discord\app-1.0.9275\Discord.exe",
        );
        let updater = proc(
            2,
            None,
            "Update.exe",
            r"C:\Users\x\AppData\Local\Discord\Update.exe",
        );
        let other = proc(
            3,
            None,
            "Update.exe",
            r"C:\Program Files\OtherApp\Update.exe",
        );
        assert!(matcher.is_match(&app, &[]));
        assert!(matcher.is_match(&updater, &[]));
        assert!(!matcher.is_match(&other, &[]));
    }

    #[test]
    fn empty_rules_match_nothing() {
        let matcher = RuleMatcher::default();
        let p = proc(100, None, "Discord.exe", r"C:\Discord\Discord.exe");
        assert!(!matcher.is_match(&p, &[]));
    }
}
