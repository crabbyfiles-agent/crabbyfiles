//! Quick Settings model: the tray panel's toggle tiles + sliders,
//! wired to real backends where the shell has them.
//!
//! Tiles are derived from [`Settings`] each frame (single source
//! of truth, persisted to settings.toml). Toggling returns the
//! settings `apply` id; the shell executes the returned
//! [`Effect`](crate::settings::Effect) against a real backend and
//! reports honestly whether it applied or is only stored:
//! - Wi-Fi / airplane / Bluetooth: `nmcli radio` (NetworkManager),
//!   falling back to `rfkill` for airplane/Bluetooth.
//! - Mute/volume: `wpctl` (PipeWire) then `pactl` (PulseAudio).
//! - Brightness: `/sys/class/backlight` write.
//! - Night light / Do Not Disturb: shell-internal (DND really
//!   suppresses notification toasts via the D-Bus server).

use crate::settings::Settings;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tile {
    Wifi,
    Bluetooth,
    Airplane,
    NightLight,
    DoNotDisturb,
    Muted,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TileState {
    pub tile: Tile,
    pub label: &'static str,
    pub detail: String,
    pub on: bool,
    /// settings::apply id for Action::Toggle.
    pub apply_id: &'static str,
}

pub fn tiles(s: &Settings, interfaces_up: usize) -> Vec<TileState> {
    vec![
        TileState {
            tile: Tile::Wifi,
            label: "Wi-Fi",
            detail: if s.airplane_mode {
                "Off (airplane mode)".into()
            } else if s.wifi && interfaces_up == 0 {
                "On, no interface up".into()
            } else if s.wifi {
                format!("{interfaces_up} interface(s) up")
            } else {
                "Off".into()
            },
            on: s.wifi && !s.airplane_mode,
            apply_id: "network.wifi_radio",
        },
        TileState {
            tile: Tile::Bluetooth,
            label: "Bluetooth",
            detail: if s.airplane_mode {
                "Off (airplane mode)".into()
            } else if s.bluetooth_enabled {
                "On".into()
            } else {
                "Off".into()
            },
            on: s.bluetooth_enabled && !s.airplane_mode,
            apply_id: "network.bluetooth",
        },
        TileState {
            tile: Tile::Airplane,
            label: "Airplane mode",
            detail: if s.airplane_mode {
                "Radios off".into()
            } else {
                "Off".into()
            },
            on: s.airplane_mode,
            apply_id: "network.airplane_radio",
        },
        TileState {
            tile: Tile::NightLight,
            label: "Night light",
            detail: if s.night_light { "On" } else { "Off" }.into(),
            on: s.night_light,
            apply_id: "display.night_light",
        },
        TileState {
            tile: Tile::DoNotDisturb,
            label: "Do not disturb",
            detail: if s.do_not_disturb {
                "Alerts silenced".into()
            } else {
                "Off".into()
            },
            on: s.do_not_disturb,
            apply_id: "notifications.dnd",
        },
        TileState {
            tile: Tile::Muted,
            label: "Mute",
            detail: if s.muted {
                "Muted".into()
            } else {
                format!("Volume {}%", s.volume_pct.min(100))
            },
            on: s.muted,
            apply_id: "sound.muted",
        },
    ]
}

/// Backend command plans (argv lists, tried in order until one
/// succeeds) so the wiring is testable without the tools present.
pub fn wifi_commands(on: bool) -> Vec<Vec<String>> {
    vec![vec![
        "nmcli".into(),
        "radio".into(),
        "wifi".into(),
        if on { "on" } else { "off" }.into(),
    ]]
}
pub fn bluetooth_commands(on: bool) -> Vec<Vec<String>> {
    vec![
        vec![
            "nmcli".into(),
            "radio".into(),
            "bluetooth".into(),
            if on { "on" } else { "off" }.into(),
        ],
        vec![
            "rfkill".into(),
            if on { "unblock" } else { "block" }.into(),
            "bluetooth".into(),
        ],
    ]
}
pub fn airplane_commands(on: bool) -> Vec<Vec<String>> {
    // nmcli radio all covers wifi+wwan; rfkill all is the fallback.
    vec![
        vec![
            "nmcli".into(),
            "radio".into(),
            "all".into(),
            if on { "off" } else { "on" }.into(),
        ],
        vec![
            "rfkill".into(),
            if on { "block" } else { "unblock" }.into(),
            "all".into(),
        ],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{apply, Action, Effect};

    #[test]
    fn tiles_reflect_settings_and_airplane() {
        let mut s = Settings::default();
        let t = tiles(&s, 1);
        assert_eq!(t.len(), 6);
        assert!(t[0].on && t[0].detail.contains("1 interface"));
        s.airplane_mode = true;
        let t = tiles(&s, 0);
        assert!(!t[0].on && t[0].detail.contains("airplane"));
        assert!(t[2].on);
    }

    #[test]
    fn tile_apply_ids_drive_settings() {
        let mut s = Settings::default();
        let (effect, status) = apply(&mut s, "notifications.dnd", Action::Toggle);
        assert_eq!(effect, Effect::DoNotDisturb);
        assert!(s.do_not_disturb && status.contains("on"));
        let (effect, _) = apply(&mut s, "network.airplane_radio", Action::Toggle);
        assert_eq!(effect, Effect::Airplane);
        assert!(s.airplane_mode && !s.wifi && !s.bluetooth_enabled);
        // Turning Wi-Fi back on clears airplane mode.
        let (effect, _) = apply(&mut s, "network.wifi_radio", Action::Toggle);
        assert_eq!(effect, Effect::Wifi);
        assert!(s.wifi && !s.airplane_mode);
        assert_eq!(wifi_commands(true)[0], ["nmcli", "radio", "wifi", "on"]);
        assert_eq!(airplane_commands(true)[0][3], "off");
        assert_eq!(bluetooth_commands(false)[1][0], "rfkill");
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_tiles_airplane_bluetooth_and_forged_volume() {
        let mut s = Settings::default();
        s.airplane_mode = true;
        s.bluetooth_enabled = true;
        s.volume_pct = 250;
        s.muted = false;
        let t = tiles(&s, 0);
        let bt = t.iter().find(|x| x.tile == Tile::Bluetooth).unwrap();
        assert!(!bt.on);
        assert_eq!(bt.detail, "Off (airplane mode)");
        let mute = t.iter().find(|x| x.tile == Tile::Muted).unwrap();
        assert_eq!(mute.detail, "Volume 100%");
    }
}

#[cfg(test)]
mod proof33_tests {
    use super::*;
    #[test]
    fn proof33_legacy_wifi_no_interface_not_connected() {
        let s = Settings::default();
        let t = tiles(&s, 0);
        let wifi = t.iter().find(|x| x.tile == Tile::Wifi).unwrap();
        assert!(wifi.on);
        assert_eq!(wifi.detail, "On, no interface up");
    }
}

// ---------- tile navigation, digest, presets ----------

/// Keyboard navigation over the Quick Settings tile grid.
/// Snapshot of [`tiles`] in rendered order; Left/Right step
/// with wrap, Up/Down move one grid row (`cols` tiles) and
/// clamp at the first/last row. Activation returns the tile's
/// settings apply id — the integrator runs the same
/// `settings::apply(.., Action::Toggle)` path as a click, so
/// keyboard and mouse can never diverge.
#[derive(Clone, Debug, PartialEq)]
pub struct TileNav {
    tiles: Vec<TileState>,
    cols: usize,
    cursor: Option<usize>,
}

impl TileNav {
    pub fn new(s: &Settings, interfaces_up: usize, cols: usize) -> Self {
        let tiles = tiles(s, interfaces_up);
        let cursor = (!tiles.is_empty()).then_some(0);
        Self {
            tiles,
            cols: cols.max(1),
            cursor,
        }
    }

    pub fn len(&self) -> usize {
        self.tiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tiles.is_empty()
    }

    pub fn current(&self) -> Option<&TileState> {
        self.cursor.and_then(|i| self.tiles.get(i))
    }

    /// Settings apply id for the focused tile, for Enter/Space.
    pub fn activate(&self) -> Option<&'static str> {
        self.current().map(|t| t.apply_id)
    }

    pub fn move_horizontal(&mut self, right: bool) -> Option<&TileState> {
        let cur = self.cursor?;
        let len = self.tiles.len();
        let next = if right {
            (cur + 1) % len
        } else {
            (cur + len - 1) % len
        };
        self.cursor = Some(next);
        self.current()
    }

    pub fn move_vertical(&mut self, down: bool) -> Option<&TileState> {
        let cur = self.cursor?;
        let next = if down {
            (cur + self.cols).min(self.tiles.len() - 1)
        } else {
            cur.saturating_sub(self.cols)
        };
        self.cursor = Some(next);
        self.current()
    }

    pub fn home(&mut self) -> Option<&TileState> {
        self.cursor = (!self.tiles.is_empty()).then_some(0);
        self.current()
    }

    pub fn end(&mut self) -> Option<&TileState> {
        self.cursor = self.tiles.len().checked_sub(1);
        self.current()
    }

    /// Type-ahead on tile labels, cycling from after the cursor.
    pub fn type_ahead(&mut self, prefix: &str) -> bool {
        let cur = match self.cursor {
            Some(c) => c,
            None => return false,
        };
        if prefix.is_empty() || prefix.len() > 64 {
            return false;
        }
        let needle = prefix.to_ascii_lowercase();
        for step in 1..=self.tiles.len() {
            let i = (cur + step) % self.tiles.len();
            if self.tiles[i]
                .label
                .to_ascii_lowercase()
                .starts_with(&needle)
            {
                self.cursor = Some(i);
                return true;
            }
        }
        false
    }
}

/// One-glance Quick Settings summary for the tray header:
/// how many tiles are on, plus the states a user would want
/// called out (radios off, Wi-Fi up with no interface, alerts
/// silenced, sound muted) instead of discovering them later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickDigest {
    pub on_count: usize,
    pub total: usize,
    pub attention: Vec<String>,
}

pub fn quick_digest(s: &Settings, interfaces_up: usize) -> QuickDigest {
    let tiles = tiles(s, interfaces_up);
    let mut attention = Vec::new();
    if s.airplane_mode {
        attention.push("Airplane mode on — radios off".to_string());
    } else if s.wifi && interfaces_up == 0 {
        attention.push("Wi-Fi on, no interface up".to_string());
    }
    if s.do_not_disturb {
        attention.push("Do not disturb — alerts silenced".to_string());
    }
    if s.muted {
        attention.push("Sound muted".to_string());
    }
    QuickDigest {
        on_count: tiles.iter().filter(|t| t.on).count(),
        total: tiles.len(),
        attention,
    }
}

impl QuickDigest {
    pub fn summary(&self) -> String {
        let base = format!("{} of {} on", self.on_count, self.total);
        if self.attention.is_empty() {
            base
        } else {
            format!("{base} · {}", self.attention.join(" · "))
        }
    }
}

/// One-tap Quick Settings presets. A preset is a *plan*: the
/// list of tile toggles still needed to reach it from the
/// current settings. Already-satisfied tiles produce no step,
/// so applying a plan and re-planning yields an empty plan.
/// The integrator executes each step through
/// `settings::apply(.., Action::Toggle)` and reports honestly
/// per step, exactly like individual tile clicks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuickPreset {
    Focus,
    Presentation,
    Travel,
    Everyday,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuickStep {
    pub apply_id: &'static str,
    pub label: &'static str,
    /// State the toggle should land in.
    pub desired_on: bool,
}

impl QuickPreset {
    pub const ALL: [QuickPreset; 4] = [
        QuickPreset::Focus,
        QuickPreset::Presentation,
        QuickPreset::Travel,
        QuickPreset::Everyday,
    ];

    pub fn label(self) -> &'static str {
        match self {
            QuickPreset::Focus => "Focus",
            QuickPreset::Presentation => "Presentation",
            QuickPreset::Travel => "Travel",
            QuickPreset::Everyday => "Everyday",
        }
    }

    /// Desired tile states, in safe application order (radios
    /// before the tiles they gate, silence before sound).
    fn desired(self) -> &'static [(Tile, bool)] {
        match self {
            // Silence alerts and sound; leave radios alone.
            QuickPreset::Focus => &[(Tile::DoNotDisturb, true), (Tile::Muted, true)],
            // Silence alerts/sound and keep colours true.
            QuickPreset::Presentation => &[
                (Tile::DoNotDisturb, true),
                (Tile::Muted, true),
                (Tile::NightLight, false),
            ],
            // Radios off in one switch; alerts back on so
            // boarding calls and messages are not silenced.
            QuickPreset::Travel => &[(Tile::Airplane, true), (Tile::DoNotDisturb, false)],
            // Back to normal: radios on, alerts and sound live.
            QuickPreset::Everyday => &[
                (Tile::Airplane, false),
                (Tile::DoNotDisturb, false),
                (Tile::Muted, false),
            ],
        }
    }

    fn current_on(tile: Tile, s: &Settings) -> bool {
        match tile {
            Tile::Wifi => s.wifi,
            Tile::Bluetooth => s.bluetooth_enabled,
            Tile::Airplane => s.airplane_mode,
            Tile::NightLight => s.night_light,
            Tile::DoNotDisturb => s.do_not_disturb,
            Tile::Muted => s.muted,
        }
    }

    fn apply_id(tile: Tile) -> &'static str {
        match tile {
            Tile::Wifi => "network.wifi_radio",
            Tile::Bluetooth => "network.bluetooth",
            Tile::Airplane => "network.airplane_radio",
            Tile::NightLight => "display.night_light",
            Tile::DoNotDisturb => "notifications.dnd",
            Tile::Muted => "sound.muted",
        }
    }

    fn tile_label(tile: Tile) -> &'static str {
        match tile {
            Tile::Wifi => "Wi-Fi",
            Tile::Bluetooth => "Bluetooth",
            Tile::Airplane => "Airplane mode",
            Tile::NightLight => "Night light",
            Tile::DoNotDisturb => "Do not disturb",
            Tile::Muted => "Mute",
        }
    }

    /// Toggles still needed to reach this preset from `s`.
    pub fn plan(self, s: &Settings) -> Vec<QuickStep> {
        self.desired()
            .iter()
            .filter(|(tile, want)| Self::current_on(*tile, s) != *want)
            .map(|(tile, want)| QuickStep {
                apply_id: Self::apply_id(*tile),
                label: Self::tile_label(*tile),
                desired_on: *want,
            })
            .collect()
    }

    pub fn is_active(self, s: &Settings) -> bool {
        self.plan(s).is_empty()
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    use crate::settings::{apply, Action};

    #[test]
    fn scope_tile_nav_grid_and_activate() {
        let s = Settings::default();
        let mut nav = TileNav::new(&s, 1, 3);
        assert_eq!(nav.len(), 6);
        assert_eq!(nav.current().map(|t| t.label), Some("Wi-Fi"));
        assert_eq!(
            nav.move_vertical(true).map(|t| t.label),
            Some("Night light")
        );
        assert_eq!(nav.move_vertical(true).map(|t| t.label), Some("Mute"));
        // Down clamps on the last row; Left wraps in order.
        assert_eq!(nav.move_vertical(true).map(|t| t.label), Some("Mute"));
        assert_eq!(nav.move_horizontal(true).map(|t| t.label), Some("Wi-Fi"));
        assert_eq!(nav.activate(), Some("network.wifi_radio"));
        assert!(nav.type_ahead("do"));
        assert_eq!(nav.current().map(|t| t.label), Some("Do not disturb"));
        assert_eq!(nav.activate(), Some("notifications.dnd"));
        assert_eq!(nav.end().map(|t| t.label), Some("Mute"));
        assert_eq!(nav.home().map(|t| t.label), Some("Wi-Fi"));
    }

    #[test]
    fn scope_quick_digest_attention_states() {
        let mut s = Settings::default();
        let d = quick_digest(&s, 0);
        assert!(d.summary().contains("no interface up"), "{}", d.summary());
        s.airplane_mode = true;
        s.do_not_disturb = true;
        s.muted = true;
        let d = quick_digest(&s, 0);
        assert_eq!(d.attention.len(), 3);
        assert!(d.summary().contains("Airplane mode on"));
        assert!(d.summary().contains("alerts silenced"));
        let calm = quick_digest(&Settings::default(), 1);
        assert!(calm.attention.is_empty());
        assert_eq!(calm.total, 6);
    }

    #[test]
    fn scope_quick_preset_plan_applies_and_settles() {
        let mut s = Settings::default();
        s.night_light = true;
        // Focus needs both toggles; Presentation also night light.
        assert_eq!(QuickPreset::Focus.plan(&s).len(), 2);
        assert_eq!(QuickPreset::Presentation.plan(&s).len(), 3);
        assert!(!QuickPreset::Focus.is_active(&s));
        for step in QuickPreset::Presentation.plan(&s) {
            apply(&mut s, step.apply_id, Action::Toggle);
        }
        assert!(QuickPreset::Presentation.is_active(&s));
        assert!(s.do_not_disturb && s.muted && !s.night_light);
        // Everyday undoes silence/mute and leaves radios on.
        for step in QuickPreset::Everyday.plan(&s) {
            apply(&mut s, step.apply_id, Action::Toggle);
        }
        assert!(QuickPreset::Everyday.is_active(&s));
        assert!(!s.do_not_disturb && !s.muted && !s.airplane_mode);
        // Travel: airplane on, DND off; re-plan settles empty.
        s.do_not_disturb = true;
        let plan = QuickPreset::Travel.plan(&s);
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].apply_id, "network.airplane_radio");
        for step in plan {
            apply(&mut s, step.apply_id, Action::Toggle);
        }
        assert!(s.airplane_mode && !s.do_not_disturb);
        assert!(QuickPreset::Travel.is_active(&s));
    }
}

// ---------- state diff + radio recovery plan ----------

/// What changed between two Quick Settings snapshots, by tile
/// label only. Detail text is compared but never copied into the
/// diff, so a screen-reader announcement or log line built from
/// it cannot echo a volume/interface string it did not need.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuickStateDiff {
    pub turned_on: Vec<&'static str>,
    pub turned_off: Vec<&'static str>,
    /// Same on/off, different detail (e.g. volume moved).
    pub detail_changed: Vec<&'static str>,
    pub unchanged: usize,
}

pub fn quick_state_diff(
    before: &Settings,
    after: &Settings,
    interfaces_up: usize,
) -> QuickStateDiff {
    let a = tiles(before, interfaces_up);
    let b = tiles(after, interfaces_up);
    let mut diff = QuickStateDiff::default();
    for (x, y) in a.iter().zip(b.iter()) {
        if !x.on && y.on {
            diff.turned_on.push(y.label);
        } else if x.on && !y.on {
            diff.turned_off.push(y.label);
        } else if x.detail != y.detail {
            diff.detail_changed.push(y.label);
        } else {
            diff.unchanged += 1;
        }
    }
    diff
}

impl QuickStateDiff {
    pub fn is_empty(&self) -> bool {
        self.turned_on.is_empty() && self.turned_off.is_empty() && self.detail_changed.is_empty()
    }

    /// Short announcement, e.g. "Wi-Fi on, Mute off".
    pub fn announcement(&self) -> String {
        if self.is_empty() {
            return "No quick settings changed".to_string();
        }
        let mut parts: Vec<String> = Vec::new();
        for label in &self.turned_on {
            parts.push(format!("{label} on"));
        }
        for label in &self.turned_off {
            parts.push(format!("{label} off"));
        }
        for label in &self.detail_changed {
            parts.push(format!("{label} updated"));
        }
        parts.join(", ")
    }
}

/// One step of a radio recovery plan: the settings toggle plus
/// the backend command fallbacks the integrator tries in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioRecoveryStep {
    pub apply_id: &'static str,
    pub label: &'static str,
    pub desired_on: bool,
    pub commands: Vec<Vec<String>>,
}

/// Plan to bring radios back after airplane mode (or a Wi-Fi
/// radio that is stored on with no interface up). Planning only:
/// nothing is executed here. Airplane is switched off first so
/// the Wi-Fi/Bluetooth steps are not suppressed, and only radios
/// the user had stored on are restored — recovery never turns
/// on a radio that was off before.
pub fn radio_recovery_plan(s: &Settings, interfaces_up: usize) -> Vec<RadioRecoveryStep> {
    let mut steps = Vec::new();
    if s.airplane_mode {
        steps.push(RadioRecoveryStep {
            apply_id: "network.airplane_radio",
            label: "Airplane mode",
            desired_on: false,
            commands: airplane_commands(false),
        });
        if s.wifi {
            steps.push(RadioRecoveryStep {
                apply_id: "network.wifi_radio",
                label: "Wi-Fi",
                desired_on: true,
                commands: wifi_commands(true),
            });
        }
        if s.bluetooth_enabled {
            steps.push(RadioRecoveryStep {
                apply_id: "network.bluetooth",
                label: "Bluetooth",
                desired_on: true,
                commands: bluetooth_commands(true),
            });
        }
    } else if s.wifi && interfaces_up == 0 {
        // Stored on but nothing came up: one explicit re-assert
        // of the radio, rather than toggling the preference off.
        steps.push(RadioRecoveryStep {
            apply_id: "network.wifi_radio",
            label: "Wi-Fi",
            desired_on: true,
            commands: wifi_commands(true),
        });
    }
    steps
}

#[cfg(test)]
mod quick_suite_scope_tests {
    use super::*;

    #[test]
    fn scope_quick_state_diff_announces_changes() {
        let before = Settings::default();
        let mut after = before.clone();
        after.do_not_disturb = true;
        after.volume_pct = before.volume_pct.saturating_add(10).min(100);
        if after.volume_pct == before.volume_pct {
            after.volume_pct = before.volume_pct.saturating_sub(10);
        }
        let diff = quick_state_diff(&before, &after, 1);
        assert_eq!(diff.turned_on, ["Do not disturb"]);
        assert!(diff.turned_off.is_empty());
        assert_eq!(diff.detail_changed, ["Mute"]);
        assert_eq!(diff.announcement(), "Do not disturb on, Mute updated");
        let none = quick_state_diff(&before, &before, 1);
        assert!(none.is_empty());
        assert_eq!(none.unchanged, 6);
        assert_eq!(none.announcement(), "No quick settings changed");
    }

    #[test]
    fn scope_radio_recovery_restores_only_stored_radios() {
        let mut s = Settings::default();
        s.airplane_mode = true;
        s.wifi = true;
        s.bluetooth_enabled = false;
        let plan = radio_recovery_plan(&s, 0);
        let ids: Vec<&str> = plan.iter().map(|p| p.apply_id).collect();
        assert_eq!(ids, ["network.airplane_radio", "network.wifi_radio"]);
        assert!(!plan[0].desired_on && plan[1].desired_on);
        assert_eq!(plan[1].commands, wifi_commands(true));
        // Bluetooth stored on is restored too, after Wi-Fi.
        s.bluetooth_enabled = true;
        assert_eq!(radio_recovery_plan(&s, 0).len(), 3);
    }

    #[test]
    fn scope_radio_recovery_quiet_when_healthy() {
        let mut s = Settings::default();
        s.wifi = true;
        assert!(radio_recovery_plan(&s, 2).is_empty());
        // Stored on, no interface: single re-assert step.
        let plan = radio_recovery_plan(&s, 0);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].label, "Wi-Fi");
        // Wi-Fi stored off with no interface is not a fault.
        s.wifi = false;
        assert!(radio_recovery_plan(&s, 0).is_empty());
    }
}
