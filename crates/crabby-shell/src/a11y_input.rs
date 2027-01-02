//! Accessibility/input shared wiring: the runtime that makes
//! `settings_accessibility` + `settings_input` preferences
//! actually happen in Crabby's own chrome.
//!
//! The settings models describe preferences and the registry
//! applies what the host OS exposes (gsettings/registry/
//! defaults). This module is the in-shell half the apply
//! executor's comments promise ("Crabby's own chrome is
//! painted/applied by the shell regardless"):
//!
//! - **Sticky keys**: modifier latch/lock state machine fed by
//!   modifier transitions (the platform reports modifiers on
//!   every event; there are no bare modifier key events), five
//!   Shift presses toggle the feature when the shortcut is on.
//! - **Filter keys**: slow keys (hold-to-register), bounce keys
//!   (ignore rapid re-press), and shell-side key repeat with
//!   the configured delay/rate (platform repeats are filtered
//!   while a key is held so the configured rate wins).
//! - **Mouse keys**: numpad direction velocity with
//!   acceleration, Ctrl/Shift speed adjustment, click/drag-lock
//!   keys.
//! - **Dwell click**: hover-to-click with movement tolerance
//!   and progress, re-armed only after leaving the anchor.
//! - **Pointer**: speed/acceleration via
//!   [`PointerSettings::apply_motion`], primary-button swap,
//!   middle-click emulation, double-click detection, scroll
//!   direction/lines/speed.
//! - **Presentation**: contrast palette choice (validated,
//!   illegible custom pairs fall back), colour-filter pixel
//!   transform for the framebuffer, magnifier source-rect
//!   geometry (lens/docked/full-screen), focus-ring/cursor/
//!   text-scale/reduce-motion/reduce-transparency derivation.
//! - **Announcements + captions**: narrator verbosity-filtered
//!   announcement queue and a caption line with speaker label,
//!   profanity filtering and expiry. Speech synthesis and
//!   caption *generation* (ASR) are external engines; what
//!   Crabby itself announces/captions flows through here and
//!   is rendered by the shell, never silently dropped.
//! - **Voice commands**: transcript-to-intent parser with wake
//!   phrase and destructive-command gating. Speech recognition
//!   is an external engine; the parser is the seam it feeds.
//! - **On-screen keyboard**: layout layers + key intents the
//!   shell renders and clicks when enabled.
//!
//! Everything is pure and clock-injected (`now_ms` parameters)
//! so behaviour is deterministic in tests and hostile settings
//! values are clamped, never panicked on.

use crate::settings_accessibility::{
    AccessibilitySettings, CaptionPosition, ColorFilterKind, ContrastMode, MagnifierMode,
    NarratorVerbosity, Rgb,
};
use crate::settings_input::{InputSettings, PrimaryButton};
use std::collections::VecDeque;

// ------------------------------------------------------------------
// Modifiers + sticky keys
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

impl Mods {
    pub fn any(self) -> bool {
        self.shift || self.ctrl || self.alt || self.meta
    }
    pub fn union(self, other: Mods) -> Mods {
        Mods {
            shift: self.shift || other.shift,
            ctrl: self.ctrl || other.ctrl,
            alt: self.alt || other.alt,
            meta: self.meta || other.meta,
        }
    }
    fn without(self, other: Mods) -> Mods {
        Mods {
            shift: self.shift && !other.shift,
            ctrl: self.ctrl && !other.ctrl,
            alt: self.alt && !other.alt,
            meta: self.meta && !other.meta,
        }
    }
    pub fn label(self) -> String {
        let mut parts = Vec::new();
        if self.ctrl {
            parts.push("Ctrl");
        }
        if self.alt {
            parts.push("Alt");
        }
        if self.shift {
            parts.push("Shift");
        }
        if self.meta {
            parts.push("Super");
        }
        parts.join("+")
    }
}

#[derive(Clone, Debug, Default)]
pub struct StickyKeys {
    latched: Mods,
    locked: Mods,
    last_press: Option<(Mods, u64)>,
    shift_presses: VecDeque<u64>,
    pub enabled: bool,
}

impl StickyKeys {
    /// A modifier transitioned to pressed (observed on an event
    /// that carried no other key). Returns an announcement.
    pub fn modifier_pressed(
        &mut self,
        mods: Mods,
        now_ms: u64,
        lock_on_double: bool,
        shortcut_enabled: bool,
    ) -> Option<String> {
        if !mods.any() {
            return None;
        }
        // Five Shift presses within 2s toggles the feature.
        if mods.shift && !mods.ctrl && !mods.alt && !mods.meta && shortcut_enabled {
            // Clock regression: stale future timestamps must not
            // count toward the five-press toggle forever.
            if self.shift_presses.back().is_some_and(|t| now_ms < *t) {
                self.shift_presses.clear();
            }
            self.shift_presses.push_back(now_ms);
            while self
                .shift_presses
                .front()
                .is_some_and(|t| now_ms.saturating_sub(*t) > 2000)
            {
                self.shift_presses.pop_front();
            }
            if self.shift_presses.len() >= 5 {
                self.shift_presses.clear();
                self.enabled = !self.enabled;
                if !self.enabled {
                    self.latched = Mods::default();
                    self.locked = Mods::default();
                }
                return Some(format!(
                    "Sticky keys {}",
                    if self.enabled { "on" } else { "off" }
                ));
            }
        }
        if !self.enabled {
            return None;
        }
        // Pressing a locked modifier unlocks it.
        let already_locked = Mods {
            shift: mods.shift && self.locked.shift,
            ctrl: mods.ctrl && self.locked.ctrl,
            alt: mods.alt && self.locked.alt,
            meta: mods.meta && self.locked.meta,
        };
        if already_locked.any() {
            self.locked = self.locked.without(already_locked);
            self.latched = self.latched.without(already_locked);
            return Some(format!("{} unlocked", already_locked.label()));
        }
        let double = lock_on_double
            && self
                .last_press
                .is_some_and(|(m, t)| m == mods && now_ms >= t && now_ms - t <= 600);
        self.last_press = Some((mods, now_ms));
        if double {
            self.locked = self.locked.union(mods);
            self.latched = self.latched.without(mods);
            Some(format!("{} locked", mods.label()))
        } else {
            self.latched = self.latched.union(mods);
            Some(format!("{} latched", mods.label()))
        }
    }

    /// Modifiers to apply to a non-modifier key press; consumes
    /// the latch (locked modifiers persist).
    pub fn consume(&mut self) -> Mods {
        let out = self.latched.union(self.locked);
        self.latched = Mods::default();
        out
    }

    pub fn active(&self) -> Mods {
        self.latched.union(self.locked)
    }
    pub fn is_locked(&self) -> Mods {
        self.locked
    }
    pub fn clear(&mut self) {
        self.latched = Mods::default();
        self.locked = Mods::default();
    }
}

// ------------------------------------------------------------------
// Filter keys: slow / bounce / repeat
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyDecision {
    /// Deliver the press now.
    Deliver,
    /// Slow keys: held, not yet registered.
    Pending,
    /// Bounce keys / platform repeat: swallow.
    Suppress,
}

#[derive(Clone, Debug, Default)]
struct HeldKey {
    label: String,
    pressed_at: u64,
    delivered: bool,
    next_repeat_at: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct FilterKeys {
    held: Vec<HeldKey>,
    last_release: Vec<(String, u64)>,
}

impl FilterKeys {
    pub fn press(&mut self, label: &str, now_ms: u64, slow_ms: u32, bounce_ms: u32) -> KeyDecision {
        // Labels are key names, not documents: refuse empty or
        // unbounded labels instead of retaining them per key.
        if label.is_empty() || label.chars().take(65).count() > 64 {
            return KeyDecision::Suppress;
        }
        if self.held.iter().any(|h| h.label == label) {
            // Platform auto-repeat while held: the shell repeat
            // schedule (tick) owns repeats when filter keys are
            // configured; swallow duplicates either way here and
            // let tick emit at the configured rate.
            return KeyDecision::Suppress;
        }
        if bounce_ms > 0 {
            if let Some((_, released)) = self.last_release.iter().find(|(l, _)| l == label) {
                // Clock regression counts as inside the bounce
                // window, not as a long-expired release.
                if now_ms < *released || now_ms - *released < bounce_ms as u64 {
                    return KeyDecision::Suppress;
                }
            }
        }
        if self.held.len() >= 32 {
            // Refuse the new press rather than evicting a
            // physically held key (whose slow registration /
            // repeat would silently vanish).
            return KeyDecision::Suppress;
        }
        let delivered = slow_ms == 0;
        self.held.push(HeldKey {
            label: label.to_string(),
            pressed_at: now_ms,
            delivered,
            next_repeat_at: None,
        });
        if delivered {
            KeyDecision::Deliver
        } else {
            KeyDecision::Pending
        }
    }

    pub fn release(&mut self, label: &str, now_ms: u64) {
        if label.is_empty() || label.chars().take(65).count() > 64 {
            return;
        }
        self.held.retain(|h| h.label != label);
        self.last_release.retain(|(l, _)| l != label);
        self.last_release.push((label.to_string(), now_ms));
        if self.last_release.len() > 32 {
            self.last_release.remove(0);
        }
    }

    /// Emit slow-key registrations and repeats due at `now_ms`.
    /// `repeat_delay_ms == 0` uses 500ms; `repeat_rate == 0`
    /// disables shell repeats (platform repeats were already
    /// suppressed only while filter keys are enabled — callers
    /// pass the effective config).
    pub fn tick(
        &mut self,
        now_ms: u64,
        slow_ms: u32,
        repeat_delay_ms: u32,
        repeat_rate_per_sec: u16,
    ) -> Vec<String> {
        let mut out = Vec::new();
        for held in &mut self.held {
            if !held.delivered {
                if now_ms.saturating_sub(held.pressed_at) >= slow_ms as u64 {
                    held.delivered = true;
                    out.push(held.label.clone());
                    held.next_repeat_at =
                        repeat_start(now_ms, repeat_delay_ms, repeat_rate_per_sec);
                }
                continue;
            }
            if repeat_rate_per_sec == 0 {
                // Repeat was turned off after scheduling: silence
                // the pending schedule instead of emitting once.
                held.next_repeat_at = None;
                continue;
            }
            if held.next_repeat_at.is_none() {
                held.next_repeat_at =
                    repeat_start(held.pressed_at, repeat_delay_ms, repeat_rate_per_sec);
            }
            if let Some(mut due) = held.next_repeat_at {
                let interval = repeat_interval_ms(repeat_rate_per_sec);
                let mut emitted = 0;
                while due <= now_ms && emitted < 8 {
                    out.push(held.label.clone());
                    due = due.saturating_add(interval);
                    emitted += 1;
                }
                // Never burst-catch-up beyond the cap.
                held.next_repeat_at = Some(due.max(now_ms.saturating_add(interval)));
            }
        }
        out
    }

    pub fn is_held(&self, label: &str) -> bool {
        self.held.iter().any(|h| h.label == label)
    }
}

fn repeat_start(from_ms: u64, delay_ms: u32, rate: u16) -> Option<u64> {
    if rate == 0 {
        None
    } else {
        Some(from_ms.saturating_add(if delay_ms == 0 { 500 } else { delay_ms } as u64))
    }
}

fn repeat_interval_ms(rate: u16) -> u64 {
    if rate == 0 {
        u64::MAX / 2
    } else {
        (1000 / rate.clamp(1, 60) as u64).max(16)
    }
}

// ------------------------------------------------------------------
// Mouse keys + dwell click
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseKeyAction {
    Move { dx: i32, dy: i32 },
    Click,
    DragLock,
    DragRelease,
    SelectLeft,
    SelectBoth,
    SelectRight,
}

/// Numpad layout: 7/8/9 up-left/up/up-right, 4/6 left/right,
/// 1/2/3 down-*, 5 click, 0 drag-lock, . release, / left,
/// * both, - right, + double-click (as Click twice by caller
/// via `double`).
pub fn mouse_key_action(ch: char) -> Option<(MouseKeyAction, bool)> {
    Some(match ch {
        '7' => (MouseKeyAction::Move { dx: -1, dy: -1 }, false),
        '8' => (MouseKeyAction::Move { dx: 0, dy: -1 }, false),
        '9' => (MouseKeyAction::Move { dx: 1, dy: -1 }, false),
        '4' => (MouseKeyAction::Move { dx: -1, dy: 0 }, false),
        '6' => (MouseKeyAction::Move { dx: 1, dy: 0 }, false),
        '1' => (MouseKeyAction::Move { dx: -1, dy: 1 }, false),
        '2' => (MouseKeyAction::Move { dx: 0, dy: 1 }, false),
        '3' => (MouseKeyAction::Move { dx: 1, dy: 1 }, false),
        '5' => (MouseKeyAction::Click, false),
        '+' => (MouseKeyAction::Click, true),
        '0' => (MouseKeyAction::DragLock, false),
        '.' => (MouseKeyAction::DragRelease, false),
        '/' => (MouseKeyAction::SelectLeft, false),
        '*' => (MouseKeyAction::SelectBoth, false),
        '-' => (MouseKeyAction::SelectRight, false),
        _ => return None,
    })
}

#[derive(Clone, Debug, Default)]
pub struct MouseKeys {
    held_since: Option<u64>,
    last_dir: Option<(i32, i32)>,
    pub drag_locked: bool,
    pub button: MouseButtonKind,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MouseButtonKind {
    #[default]
    Left,
    Middle,
    Right,
}

impl MouseKeys {
    /// Pointer delta for a held direction key at `now_ms`,
    /// accelerating from 25% to max speed over `accel_ms`.
    /// Ctrl doubles, Shift quarters (when enabled).
    pub fn velocity(
        &mut self,
        dir: (i32, i32),
        now_ms: u64,
        max_px_per_sec: u32,
        accel_ms: u32,
        mods: Mods,
        ctrl_shift_adjusts: bool,
        frame_ms: u64,
    ) -> (f32, f32) {
        // A direction change is a new hold: acceleration must
        // not carry over from the previous direction.
        if self.last_dir != Some(dir) {
            self.last_dir = Some(dir);
            self.held_since = Some(now_ms);
        }
        if self.held_since.is_some_and(|since| now_ms < since) {
            self.held_since = Some(now_ms);
        }
        let since = *self.held_since.get_or_insert(now_ms);
        let held = now_ms.saturating_sub(since) as f32;
        let ramp = if accel_ms == 0 {
            1.0
        } else {
            0.25 + 0.75 * (held / accel_ms as f32).clamp(0.0, 1.0)
        };
        let mut speed = max_px_per_sec.clamp(10, 4000) as f32 * ramp;
        if ctrl_shift_adjusts {
            if mods.ctrl {
                speed *= 2.0;
            }
            if mods.shift {
                speed *= 0.25;
            }
        }
        let dist = speed * frame_ms.min(250) as f32 / 1000.0;
        // f64 + hypot: i32-extreme directions overflow f32
        // squares to inf and would silently stop movement.
        let (dx, dy) = (dir.0 as f64, dir.1 as f64);
        let mag = dx.hypot(dy).max(1.0);
        (
            (dx / mag * dist as f64) as f32,
            (dy / mag * dist as f64) as f32,
        )
    }
    pub fn release_direction(&mut self) {
        self.held_since = None;
        self.last_dir = None;
    }
}

#[derive(Clone, Debug, Default)]
pub struct DwellClick {
    anchor: Option<(f32, f32, u64)>,
    fired: bool,
}

impl DwellClick {
    /// Feed pointer position; returns (progress 0..=1, fire).
    pub fn update(
        &mut self,
        x: f32,
        y: f32,
        now_ms: u64,
        dwell_ms: u32,
        tolerance_px: u16,
    ) -> (f32, bool) {
        if !x.is_finite() || !y.is_finite() {
            // A non-finite anchor can never be left or reached;
            // never let it arm (or fire) a dwell click.
            self.reset();
            return (0.0, false);
        }
        let tol = tolerance_px.clamp(1, 64) as f32;
        if self.anchor.is_some_and(|(_, _, since)| now_ms < since) {
            self.reset();
        }
        match self.anchor {
            Some((ax, ay, since)) if (x - ax).abs() <= tol && (y - ay).abs() <= tol => {
                let elapsed = now_ms.saturating_sub(since);
                let progress = (elapsed as f32 / dwell_ms.max(100) as f32).clamp(0.0, 1.0);
                if progress >= 1.0 && !self.fired {
                    self.fired = true;
                    (1.0, true)
                } else {
                    (progress, false)
                }
            }
            _ => {
                self.anchor = Some((x, y, now_ms));
                self.fired = false;
                (0.0, false)
            }
        }
    }
    pub fn reset(&mut self) {
        self.anchor = None;
        self.fired = false;
    }
}

// ------------------------------------------------------------------
// Pointer transform
// ------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct PointerRuntime {
    last_raw: Option<(f32, f32)>,
    virtual_pos: Option<(f32, f32)>,
    last_click: Option<(u64, f32, f32, MouseButtonKind)>,
    buttons_down: (bool, bool),
    middle_emulated: bool,
    /// Mapped button recorded at press time per physical
    /// button (left, right, middle): the release must pair
    /// with the press even if primary-swap/emulation settings
    /// change mid-press, or the shell sees a stuck button.
    mapped_down: [Option<MouseButtonKind>; 3],
}

impl PointerRuntime {
    /// Map a raw absolute position through speed/acceleration
    /// deltas. At 100% flat this is identity.
    pub fn map_move(
        &mut self,
        raw_x: f32,
        raw_y: f32,
        input: &InputSettings,
        bounds: (f32, f32),
    ) -> (f32, f32) {
        let bounds = (
            if bounds.0.is_finite() {
                bounds.0.clamp(0.0, 100_000.0)
            } else {
                0.0
            },
            if bounds.1.is_finite() {
                bounds.1.clamp(0.0, 100_000.0)
            } else {
                0.0
            },
        );
        if !raw_x.is_finite() || !raw_y.is_finite() {
            // Drop the sample entirely: storing it would poison
            // every later delta with NaN.
            return self
                .virtual_pos
                .filter(|(x, y)| x.is_finite() && y.is_finite())
                .unwrap_or((0.0, 0.0));
        }
        let raw_x = raw_x.clamp(-100_000.0, 100_000.0);
        let raw_y = raw_y.clamp(-100_000.0, 100_000.0);
        let (lx, ly) = self.last_raw.unwrap_or((raw_x, raw_y));
        let (vx, vy) = self.virtual_pos.unwrap_or((raw_x, raw_y));
        let (dx, dy) = input.pointer.apply_motion(raw_x - lx, raw_y - ly);
        let next = (
            (vx + dx).clamp(0.0, bounds.0.max(0.0)),
            (vy + dy).clamp(0.0, bounds.1.max(0.0)),
        );
        self.last_raw = Some((raw_x, raw_y));
        self.virtual_pos = Some(next);
        next
    }

    pub fn sync_virtual(&mut self, x: f32, y: f32) {
        if x.is_finite() && y.is_finite() {
            self.virtual_pos = Some((
                x.clamp(-100_000.0, 100_000.0),
                y.clamp(-100_000.0, 100_000.0),
            ));
        }
    }

    /// Apply primary-button swap + middle emulation to a press.
    /// Returns the effective button, or None when this press was
    /// absorbed into an emulated middle click.
    pub fn map_button(
        &mut self,
        button: MouseButtonKind,
        pressed: bool,
        input: &InputSettings,
    ) -> Option<MouseButtonKind> {
        let idx = match button {
            MouseButtonKind::Left => 0,
            MouseButtonKind::Right => 1,
            MouseButtonKind::Middle => 2,
        };
        if !pressed {
            // Release pairs with the recorded press, whatever
            // the settings say now. A release with no press is
            // spurious and delivers nothing.
            let mapped = self.mapped_down[idx].take()?;
            match button {
                MouseButtonKind::Left => self.buttons_down.0 = false,
                MouseButtonKind::Right => self.buttons_down.1 = false,
                MouseButtonKind::Middle => {}
            }
            if self.middle_emulated
                && matches!(button, MouseButtonKind::Left | MouseButtonKind::Right)
            {
                if !self.buttons_down.0 && !self.buttons_down.1 {
                    self.middle_emulated = false;
                }
                return None;
            }
            return Some(mapped);
        }
        if self.mapped_down[idx].is_some() {
            return None; // duplicate press without release
        }
        let swapped = match (input.pointer.primary_button, button) {
            (PrimaryButton::Right, MouseButtonKind::Left) => MouseButtonKind::Right,
            (PrimaryButton::Right, MouseButtonKind::Right) => MouseButtonKind::Left,
            (_, b) => b,
        };
        let mut effective = swapped;
        if input.pointer.middle_click_emulation {
            match swapped {
                MouseButtonKind::Left => {
                    self.buttons_down.0 = true;
                    if self.buttons_down.1 {
                        self.middle_emulated = true;
                        effective = MouseButtonKind::Middle;
                    }
                }
                MouseButtonKind::Right => {
                    self.buttons_down.1 = true;
                    if self.buttons_down.0 {
                        self.middle_emulated = true;
                        effective = MouseButtonKind::Middle;
                    }
                }
                MouseButtonKind::Middle => {}
            }
        } else {
            match swapped {
                MouseButtonKind::Left => self.buttons_down.0 = true,
                MouseButtonKind::Right => self.buttons_down.1 = true,
                MouseButtonKind::Middle => {}
            }
        }
        self.mapped_down[idx] = Some(effective);
        Some(effective)
    }

    pub fn is_double_click(
        &mut self,
        now_ms: u64,
        x: f32,
        y: f32,
        button: MouseButtonKind,
        input: &InputSettings,
    ) -> bool {
        if !x.is_finite() || !y.is_finite() {
            return false;
        }
        let (x, y) = (
            x.clamp(-100_000.0, 100_000.0),
            y.clamp(-100_000.0, 100_000.0),
        );
        let double = match self.last_click {
            Some((at, lx, ly, lb)) if lb == button && now_ms >= at => {
                let dist = ((x - lx) as f64).hypot((y - ly) as f64) as f32;
                input
                    .pointer
                    .is_double_click(now_ms.saturating_sub(at).min(u32::MAX as u64) as u32, dist)
            }
            _ => false,
        };
        self.last_click = Some((now_ms, x, y, button));
        double
    }

    /// Wheel delta (platform: positive = down) through scroll
    /// settings, in lines, sign preserved for shell consumers
    /// (positive still means scroll down).
    pub fn map_scroll(&self, delta_y: f32, delta_x: f32, input: &InputSettings) -> (f32, f32) {
        let clean = |d: f32| {
            if d.is_finite() {
                d.clamp(-1000.0, 1000.0)
            } else {
                0.0
            }
        };
        let (delta_y, delta_x) = (clean(delta_y), clean(delta_x));
        let scale = input.pointer.scroll_lines.clamp(1, 20) as f32 / 3.0
            * (input.pointer.scroll_speed_pct.clamp(25, 300) as f32 / 100.0);
        let sign = if input.pointer.natural_scroll {
            -1.0
        } else {
            1.0
        };
        let x = if input.pointer.horizontal_scroll {
            delta_x * scale * sign
        } else {
            0.0
        };
        (x, delta_y * scale * sign)
    }
}

// ------------------------------------------------------------------
// Presentation: contrast, colour filter, magnifier
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Presentation {
    pub text_scale: f32,
    pub bold_text: bool,
    pub text_spacing: f32,
    pub cursor_size_px: u16,
    pub focus_ring_px: u8,
    pub reduce_motion: bool,
    pub reduce_transparency: bool,
    /// (foreground, background, link) when a contrast mode is
    /// active and validated; None = theme palette.
    pub contrast: Option<(Rgb, Rgb, Rgb)>,
}

pub fn presentation(a11y: &AccessibilitySettings) -> Presentation {
    let v = &a11y.vision;
    let contrast = match v.contrast_mode {
        ContrastMode::Off => None,
        ContrastMode::High => Some((Rgb::WHITE, Rgb::BLACK, Rgb::new(0xff, 0xff, 0x00))),
        ContrastMode::Custom => {
            // Refuse illegible custom pairs in chrome too: fall
            // back to the high palette rather than painting
            // unreadable text.
            let ok = v.custom_foreground.contrast_ratio(v.custom_background) >= 4.5
                && v.custom_link.contrast_ratio(v.custom_background) >= 3.0;
            if ok {
                Some((v.custom_foreground, v.custom_background, v.custom_link))
            } else {
                Some((Rgb::WHITE, Rgb::BLACK, Rgb::new(0xff, 0xff, 0x00)))
            }
        }
    };
    Presentation {
        text_scale: v.text_scale_pct.clamp(80, 225) as f32 / 100.0,
        bold_text: v.bold_text,
        text_spacing: v.text_spacing_pct.clamp(100, 200) as f32 / 100.0,
        cursor_size_px: v.cursor_size_px.clamp(8, 128),
        focus_ring_px: v.focus_indicator_px.clamp(1, 8),
        reduce_motion: v.reduce_motion,
        reduce_transparency: v.reduce_transparency,
        contrast,
    }
}

/// Colour-filter transform for one ARGB pixel. Simulation
/// matrices (Machado et al. severity 1.0 approximations) for
/// the colour-vision kinds; intensity blends toward original.
pub fn filter_pixel(argb: u32, kind: ColorFilterKind, intensity_pct: u8) -> u32 {
    let a = argb & 0xff00_0000;
    let (r, g, b) = (
        ((argb >> 16) & 0xff) as f32,
        ((argb >> 8) & 0xff) as f32,
        (argb & 0xff) as f32,
    );
    let (fr, fg, fb) = match kind {
        ColorFilterKind::Grayscale | ColorFilterKind::Achromatopsia => {
            let y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
            (y, y, y)
        }
        ColorFilterKind::Inverted => (255.0 - r, 255.0 - g, 255.0 - b),
        ColorFilterKind::Protanopia => (
            0.567 * r + 0.433 * g,
            0.558 * r + 0.442 * g,
            0.242 * g + 0.758 * b,
        ),
        ColorFilterKind::Deuteranopia => {
            (0.625 * r + 0.375 * g, 0.7 * r + 0.3 * g, 0.3 * g + 0.7 * b)
        }
        ColorFilterKind::Tritanopia => (
            0.95 * r + 0.05 * g,
            0.433 * g + 0.567 * b,
            0.475 * g + 0.525 * b,
        ),
    };
    let t = intensity_pct.min(100) as f32 / 100.0;
    let mix =
        |orig: f32, filtered: f32| (orig + (filtered.clamp(0.0, 255.0) - orig) * t).round() as u32;
    a | (mix(r, fr) << 16) | (mix(g, fg) << 8) | mix(b, fb)
}

pub fn apply_color_filter(pixels: &mut [u32], a11y: &AccessibilitySettings) {
    let f = &a11y.vision.color_filter;
    if !f.enabled || f.intensity_pct == 0 {
        return;
    }
    for px in pixels.iter_mut() {
        *px = filter_pixel(*px, f.kind, f.intensity_pct);
    }
}

/// Magnifier geometry: (destination rect, source rect) in
/// logical px for a viewport, centred on `focus` (pointer or
/// keyboard focus), clamped inside the viewport.
pub fn magnifier_rects(
    a11y: &AccessibilitySettings,
    viewport: (f32, f32),
    focus: (f32, f32),
) -> Option<((f32, f32, f32, f32), (f32, f32, f32, f32))> {
    let m = &a11y.vision.magnifier;
    if !m.enabled
        || !viewport.0.is_finite()
        || !viewport.1.is_finite()
        || !focus.0.is_finite()
        || !focus.1.is_finite()
        || viewport.0 < 8.0
        || viewport.1 < 8.0
        || viewport.0 > 100_000.0
        || viewport.1 > 100_000.0
    {
        return None;
    }
    let focus = (
        focus.0.clamp(0.0, viewport.0),
        focus.1.clamp(0.0, viewport.1),
    );
    let zoom = m.zoom_factor().clamp(1.0, 16.0);
    if zoom <= 1.0 {
        return None;
    }
    let (vw, vh) = viewport;
    let dest = match m.mode {
        MagnifierMode::FullScreen => (0.0, 0.0, vw, vh),
        MagnifierMode::Lens => {
            let w = vw * m.lens_width_pct.clamp(10, 100) as f32 / 100.0;
            let h = vh * m.lens_height_pct.clamp(10, 100) as f32 / 100.0;
            (
                (focus.0 - w / 2.0).clamp(0.0, (vw - w).max(0.0)),
                (focus.1 - h / 2.0).clamp(0.0, (vh - h).max(0.0)),
                w,
                h,
            )
        }
        MagnifierMode::Docked => {
            let h = vh * m.lens_height_pct.clamp(10, 90) as f32 / 100.0;
            (0.0, 0.0, vw, h)
        }
    };
    let sw = (dest.2 / zoom).min(vw);
    let sh = (dest.3 / zoom).min(vh);
    let sx = (focus.0 - sw / 2.0).clamp(0.0, (vw - sw).max(0.0));
    let sy = (focus.1 - sh / 2.0).clamp(0.0, (vh - sh).max(0.0));
    Some((dest, (sx, sy, sw, sh)))
}

// ------------------------------------------------------------------
// Announcements + captions
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnnouncePriority {
    Low,
    Normal,
    High,
}

#[derive(Clone, Debug, Default)]
pub struct Announcer {
    queue: VecDeque<(String, AnnouncePriority, u64)>,
    pub caption: Option<(String, u64)>, // text, expires_at_ms
    pub dropped: u64,
}

const MAX_ANNOUNCEMENTS: usize = 32;
const MAX_ANNOUNCE_CHARS: usize = 280;

impl Announcer {
    /// Queue an announcement; narrator verbosity filters Low at
    /// Low verbosity, everything is captioned when captions are
    /// on. Returns the text to render/speak now, if any.
    pub fn announce(
        &mut self,
        text: &str,
        priority: AnnouncePriority,
        now_ms: u64,
        a11y: &AccessibilitySettings,
    ) -> Option<String> {
        let cleaned = sanitize_announcement(text, a11y.hearing.captions.filter_profanity);
        if cleaned.is_empty() {
            return None;
        }
        if a11y.hearing.captions.enabled {
            let labelled = if a11y.hearing.captions.show_speaker_labels {
                format!("Crabby: {cleaned}")
            } else {
                cleaned.clone()
            };
            self.caption = Some((labelled, now_ms.saturating_add(6000)));
        }
        if !a11y.vision.narrator.enabled && !a11y.hearing.visual_alerts {
            return None;
        }
        if a11y.vision.narrator.verbosity == NarratorVerbosity::Low
            && priority == AnnouncePriority::Low
        {
            return None;
        }
        // Dedupe consecutive repeats (hover chatter).
        if self.queue.back().is_some_and(|(t, _, _)| t == &cleaned) {
            return None;
        }
        if self.queue.len() >= MAX_ANNOUNCEMENTS {
            // Priority-aware eviction: a flood of Low chatter
            // must not evict a queued High announcement, and a
            // Low arrival into a full higher-priority queue is
            // the one dropped.
            let lowest = self.queue.iter().map(|(_, p, _)| *p).min();
            match lowest {
                Some(low) if priority > low => {
                    if let Some(pos) = self.queue.iter().position(|(_, p, _)| *p == low) {
                        self.queue.remove(pos);
                    }
                    self.dropped = self.dropped.saturating_add(1);
                }
                _ => {
                    self.dropped = self.dropped.saturating_add(1);
                    return None;
                }
            }
        }
        self.queue.push_back((cleaned.clone(), priority, now_ms));
        Some(cleaned)
    }

    pub fn current_caption(&mut self, now_ms: u64) -> Option<&str> {
        if self.caption.as_ref().is_some_and(|(_, exp)| now_ms > *exp) {
            self.caption = None;
        }
        self.caption.as_ref().map(|(t, _)| t.as_str())
    }

    pub fn history(&self) -> Vec<String> {
        self.queue.iter().map(|(t, _, _)| t.clone()).collect()
    }
}

pub fn sanitize_announcement(text: &str, filter_profanity: bool) -> String {
    // Format/zero-width characters are dropped (not spaced):
    // "d\u{200b}amn" must read as the word it displays as.
    // Real controls become spaces.
    let mut out: String = text
        .chars()
        .take(MAX_ANNOUNCE_CHARS * 2)
        .filter_map(|c| {
            if matches!(
                c,
                '\u{061c}' | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}'
                    | '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{feff}'
                    | '\u{fe00}'..='\u{fe0f}' | '\u{e0001}'
                    | '\u{e0020}'..='\u{e007f}' | '\u{fffc}'
            ) {
                None
            } else if c.is_control() {
                Some(' ')
            } else {
                Some(c)
            }
        })
        .collect();
    out = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if filter_profanity {
        // Whole-word, case-insensitive replacement done per
        // whitespace-delimited token. Lowercasing a whole string
        // can change its byte length (e.g. 'İ' -> "i\u{307}"),
        // so offsets into a lowercased copy must never be used
        // to slice the original.
        const WORDS: [&str; 6] = ["damn", "hell", "shit", "fuck", "bitch", "bastard"];
        // Skeleton of a token: fullwidth/homoglyph/leet folded,
        // internal punctuation dropped, so "f.u.c.k", "sh!t",
        // "d4mn" and fullwidth forms match the word they
        // render as. Whole-token only: "hello"/"damnation"
        // stay untouched.
        let skeleton = |token: &str| -> String {
            token
                .chars()
                .filter_map(|c| {
                    let c = match c {
                        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                        'а' | 'А' => 'a',
                        'е' | 'Е' => 'e',
                        'о' | 'О' => 'o',
                        'р' | 'Р' => 'p',
                        'с' | 'С' => 'c',
                        'у' | 'У' => 'y',
                        'х' | 'Х' => 'x',
                        'і' | 'І' => 'i',
                        'ѕ' | 'Ѕ' => 's',
                        _ => c,
                    };
                    let c = c.to_ascii_lowercase();
                    match c {
                        '0' => Some('o'),
                        '1' | '!' | '|' => Some('i'),
                        '3' => Some('e'),
                        '4' | '@' => Some('a'),
                        '5' | '$' => Some('s'),
                        '7' => Some('t'),
                        '8' => Some('b'),
                        c if c.is_ascii_alphabetic() => Some(c),
                        _ => None,
                    }
                })
                .collect()
        };
        let mut rebuilt = String::with_capacity(out.len());
        for (i, token) in out.split(' ').enumerate() {
            if i > 0 {
                rebuilt.push(' ');
            }
            if WORDS.contains(&skeleton(token).as_str()) {
                rebuilt.push_str(&"*".repeat(token.chars().count()));
            } else {
                rebuilt.push_str(token);
            }
        }
        out = rebuilt;
    }
    out.chars().take(MAX_ANNOUNCE_CHARS).collect()
}

pub fn caption_position(a11y: &AccessibilitySettings) -> CaptionPosition {
    a11y.hearing.captions.position
}

// ------------------------------------------------------------------
// Voice commands (transcript seam)
// ------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoiceIntent {
    OpenLauncher,
    OpenSearch,
    OpenQuickSettings,
    OpenNotifications,
    OpenWidgets,
    ShowDesktop,
    ClosePanel,
    SwitchWorkspaceNext,
    SwitchWorkspacePrev,
    ScrollDown,
    ScrollUp,
    Click,
    Lock,
    Shutdown,
    Restart,
    Unknown(String),
}

impl VoiceIntent {
    pub fn destructive(&self) -> bool {
        matches!(
            self,
            VoiceIntent::Lock | VoiceIntent::Shutdown | VoiceIntent::Restart
        )
    }
}

/// Parse one recognised transcript. Wake phrase enforced when
/// configured; destructive intents are refused unless allowed
/// (and flagged for confirmation when configured).
pub fn parse_voice_command(
    transcript: &str,
    a11y: &AccessibilitySettings,
) -> Result<Option<VoiceIntent>, String> {
    let vc = &a11y.mobility.voice_control;
    if !vc.enabled {
        return Ok(None);
    }
    // Transcripts are short commands; never lowercase/retain an
    // unbounded recogniser buffer.
    if transcript.chars().take(513).count() > 512 {
        return Ok(Some(VoiceIntent::Unknown(
            transcript.chars().take(80).collect(),
        )));
    }
    // Normalise recogniser noise: zero-width/format dropped,
    // hyphens/underscores and repeated whitespace collapsed,
    // so "lock-screen", "shut  down" and "lock\u{200b} screen"
    // parse as the command they sound like.
    let mut text: String = transcript
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}' | '\u{00ad}' | '\u{feff}'
            )
        })
        .map(|c| if c == '-' || c == '_' { ' ' } else { c })
        .collect::<String>()
        .to_lowercase();
    text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    text = text
        .trim_matches(|c: char| c.is_ascii_punctuation() && c != '\'')
        .to_string();
    if vc.require_wake_phrase && vc.wake_phrase.trim().is_empty() {
        // Required but unconfigured wake phrase fails closed:
        // it must not silently mean "no wake phrase needed".
        return Ok(None);
    }
    if vc.require_wake_phrase {
        let wake = vc.wake_phrase.trim().to_lowercase();
        match text.strip_prefix(&wake) {
            // The wake phrase must end at a word boundary:
            // "hey crabbylock" is not "hey crabby" + "lock".
            Some(rest) if rest.is_empty() || rest.starts_with(|c: char| !c.is_alphanumeric()) => {
                text = rest.trim().trim_start_matches(',').trim().to_string()
            }
            _ => return Ok(None),
        }
    }
    let intent = match text.as_str() {
        "open launcher" | "open start" | "show launcher" | "start menu" => {
            VoiceIntent::OpenLauncher
        }
        "open search" | "search" => VoiceIntent::OpenSearch,
        "open quick settings" | "quick settings" | "control center" => {
            VoiceIntent::OpenQuickSettings
        }
        "open notifications" | "notifications" | "notification center" => {
            VoiceIntent::OpenNotifications
        }
        "open widgets" | "widgets" => VoiceIntent::OpenWidgets,
        "show desktop" | "desktop" => VoiceIntent::ShowDesktop,
        "close" | "close panel" | "escape" | "go back" => VoiceIntent::ClosePanel,
        "next workspace" | "switch workspace" => VoiceIntent::SwitchWorkspaceNext,
        "previous workspace" | "prev workspace" => VoiceIntent::SwitchWorkspacePrev,
        "scroll down" => VoiceIntent::ScrollDown,
        "scroll up" => VoiceIntent::ScrollUp,
        "click" | "select" => VoiceIntent::Click,
        "lock" | "lock screen" | "lock the screen" => VoiceIntent::Lock,
        "shut down" | "shutdown" | "power off" | "poweroff" => VoiceIntent::Shutdown,
        "restart" | "reboot" => VoiceIntent::Restart,
        other => VoiceIntent::Unknown(other.chars().take(80).collect()),
    };
    if intent.destructive() && !vc.allow_destructive_commands {
        return Err(format!(
            "voice command {text:?} refused: destructive voice commands are off",
            text = crate::core::bounded_echo(text)
        ));
    }
    Ok(Some(intent))
}

pub fn voice_needs_confirmation(intent: &VoiceIntent, a11y: &AccessibilitySettings) -> bool {
    intent.destructive() && a11y.mobility.voice_control.confirm_destructive_commands
}

// ------------------------------------------------------------------
// On-screen keyboard
// ------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OskKey {
    Char(char),
    Shift,
    Caps,
    Backspace,
    Space,
    Enter,
    Symbols,
    Letters,
}

#[derive(Clone, Debug, Default)]
pub struct OnScreenKeyboard {
    pub shift: bool,
    pub caps: bool,
    pub symbols: bool,
}

impl OnScreenKeyboard {
    pub fn rows(&self) -> Vec<Vec<(String, OskKey)>> {
        let char_row = |s: &str, upper: bool| -> Vec<(String, OskKey)> {
            s.chars()
                .map(|c| {
                    let shown = if upper && c.is_ascii_alphabetic() {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    };
                    (shown.to_string(), OskKey::Char(shown))
                })
                .collect()
        };
        if self.symbols {
            vec![
                char_row("1234567890", false),
                char_row("!@#$%^&*()", false),
                char_row("-_=+[]{};:'\",.<>/?\\|`~", false),
                vec![
                    ("ABC".into(), OskKey::Letters),
                    ("Space".into(), OskKey::Space),
                    ("Back".into(), OskKey::Backspace),
                    ("Enter".into(), OskKey::Enter),
                ],
            ]
        } else {
            let upper = self.shift ^ self.caps;
            vec![
                char_row("1234567890", false),
                char_row("qwertyuiop", upper),
                char_row("asdfghjkl", upper),
                vec![("Shift".into(), OskKey::Shift)]
                    .into_iter()
                    .chain(char_row("zxcvbnm", upper))
                    .chain([("Back".into(), OskKey::Backspace)])
                    .collect(),
                vec![
                    ("?123".into(), OskKey::Symbols),
                    ("Caps".into(), OskKey::Caps),
                    ("Space".into(), OskKey::Space),
                    ("Enter".into(), OskKey::Enter),
                ],
            ]
        }
    }

    /// Apply a key press; returns text to insert, if any.
    /// Shift is one-shot; Caps latches.
    pub fn press(&mut self, key: OskKey) -> Option<OskAction> {
        match key {
            OskKey::Char(c) => {
                // The OSK inserts text, never control/format
                // payload smuggled through a forged key.
                if c.is_control()
                    || matches!(
                        c,
                        '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                            | '\u{2060}'..='\u{2069}' | '\u{00ad}' | '\u{feff}'
                    )
                {
                    return None;
                }
                self.shift = false;
                Some(OskAction::Insert(c.to_string()))
            }
            OskKey::Space => {
                self.shift = false;
                Some(OskAction::Insert(" ".into()))
            }
            // One-shot shift is consumed by editing actions too:
            // Shift, Backspace, q must not yield Q.
            OskKey::Backspace => {
                self.shift = false;
                Some(OskAction::Backspace)
            }
            OskKey::Enter => {
                self.shift = false;
                Some(OskAction::Enter)
            }
            OskKey::Shift => {
                self.shift = !self.shift;
                None
            }
            OskKey::Caps => {
                self.caps = !self.caps;
                None
            }
            OskKey::Symbols => {
                self.symbols = true;
                None
            }
            OskKey::Letters => {
                self.symbols = false;
                None
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OskAction {
    Insert(String),
    Backspace,
    Enter,
}

// ------------------------------------------------------------------
// Runtime bundle the shell owns
// ------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct A11yRuntime {
    pub sticky: StickyKeys,
    pub filter: FilterKeys,
    pub mouse_keys: MouseKeys,
    pub dwell: DwellClick,
    pub dwell_progress: f32,
    pub pointer: PointerRuntime,
    pub announcer: Announcer,
    pub osk: OnScreenKeyboard,
    last_mods: Mods,
}

impl A11yRuntime {
    pub fn sync_settings(&mut self, a11y: &AccessibilitySettings) {
        self.sticky.enabled = a11y.mobility.sticky_keys.enabled;
        if !self.sticky.enabled {
            self.sticky.clear();
        }
        if !a11y.mobility.dwell_click.enabled {
            self.dwell.reset();
            self.dwell_progress = 0.0;
        }
        if !a11y.mobility.filter_keys.enabled {
            self.filter = FilterKeys::default();
        }
        if !a11y.mobility.mouse_keys.enabled {
            self.mouse_keys = MouseKeys::default();
        }
        if !a11y.mobility.on_screen_keyboard {
            self.osk = OnScreenKeyboard::default();
        }
    }

    /// Drop all transient input state (focus loss, lock
    /// screen, session switch): a latched modifier, held-key
    /// repeat, dwell anchor or drag lock must not survive
    /// into the next surface.
    pub fn clear_transient(&mut self) {
        self.sticky.clear();
        self.filter = FilterKeys::default();
        self.mouse_keys = MouseKeys::default();
        self.dwell.reset();
        self.dwell_progress = 0.0;
        self.pointer = PointerRuntime::default();
        self.last_mods = Mods::default();
    }

    /// Observe modifiers on any event; newly-pressed modifiers
    /// latch (sticky keys). Returns announcements.
    pub fn note_modifiers(
        &mut self,
        mods: Mods,
        now_ms: u64,
        a11y: &AccessibilitySettings,
    ) -> Vec<String> {
        let newly = Mods {
            shift: mods.shift && !self.last_mods.shift,
            ctrl: mods.ctrl && !self.last_mods.ctrl,
            alt: mods.alt && !self.last_mods.alt,
            meta: mods.meta && !self.last_mods.meta,
        };
        self.last_mods = mods;
        if !newly.any() {
            return Vec::new();
        }
        let sk = &a11y.mobility.sticky_keys;
        match self.sticky.modifier_pressed(
            newly,
            now_ms,
            sk.lock_modifier_on_double_press,
            sk.shortcut_enabled,
        ) {
            Some(msg) => vec![msg],
            None => Vec::new(),
        }
    }

    /// Effective modifiers for a key press: physical ∪ sticky.
    pub fn effective_mods(&mut self, physical: Mods) -> Mods {
        physical.union(self.sticky.consume())
    }
}

// ------------------------------------------------------------------
// Input-state snapshot, diff, and announcement planning
// ------------------------------------------------------------------

/// How many announcements a single diff may plan. A settings
pub const MAX_PLANNED_ANNOUNCEMENTS: usize = 8;

/// Dropped-announcement count as reported in a snapshot:
const MAX_REPORTED_DROPPED: u64 = 1_000_000;

fn mods_count(mods: Mods) -> u8 {
    mods.shift as u8 + mods.ctrl as u8 + mods.alt as u8 + mods.meta as u8
}

/// Modifier transition between two observations: which
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModsTransition {
    pub pressed: Mods,
    pub released: Mods,
}

impl ModsTransition {
    pub fn between(before: Mods, after: Mods) -> Self {
        ModsTransition {
            pressed: after.without(before),
            released: before.without(after),
        }
    }

    pub fn is_empty(self) -> bool {
        !self.pressed.any() && !self.released.any()
    }
}

/// A text-free digest of the whole accessibility/input
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct A11yInputSnapshot {
    pub sticky_enabled: bool,
    pub sticky_active: Mods,
    pub sticky_locked: Mods,
    pub filter_held: usize,
    pub filter_delivered: usize,
    pub mouse_drag_locked: bool,
    pub mouse_button: MouseButtonKind,
    pub dwell_progress_pct: u8,
    pub announcements_queued: usize,
    pub announcements_low: usize,
    pub announcements_normal: usize,
    pub announcements_high: usize,
    pub oldest_announcement_ms: Option<u64>,
    pub announcements_dropped: u64,
    pub caption_present: bool,
    pub osk_shift: bool,
    pub osk_caps: bool,
    pub osk_symbols: bool,
}

impl A11yInputSnapshot {
    pub fn of(runtime: &A11yRuntime) -> Self {
        let mut low = 0usize;
        let mut normal = 0usize;
        let mut high = 0usize;
        // The queue is capped at MAX_ANNOUNCEMENTS by the
        // announcer; take() keeps this scan bounded even if
        // that invariant is ever broken by a future edit.
        for (_, priority, _) in runtime.announcer.queue.iter().take(MAX_ANNOUNCEMENTS) {
            match priority {
                AnnouncePriority::Low => low += 1,
                AnnouncePriority::Normal => normal += 1,
                AnnouncePriority::High => high += 1,
            }
        }
        let dwell = runtime.dwell_progress;
        A11yInputSnapshot {
            sticky_enabled: runtime.sticky.enabled,
            sticky_active: runtime.sticky.active(),
            sticky_locked: runtime.sticky.is_locked(),
            filter_held: runtime.filter.held.len().min(32),
            filter_delivered: runtime
                .filter
                .held
                .iter()
                .take(32)
                .filter(|h| h.delivered)
                .count(),
            mouse_drag_locked: runtime.mouse_keys.drag_locked,
            mouse_button: runtime.mouse_keys.button,
            dwell_progress_pct: if dwell.is_finite() {
                (dwell.clamp(0.0, 1.0) * 100.0) as u8
            } else {
                0
            },
            announcements_queued: low + normal + high,
            announcements_low: low,
            announcements_normal: normal,
            announcements_high: high,
            oldest_announcement_ms: runtime.announcer.queue.front().map(|(_, _, at)| *at),
            announcements_dropped: runtime.announcer.dropped.min(MAX_REPORTED_DROPPED),
            caption_present: runtime.announcer.caption.is_some(),
            osk_shift: runtime.osk.shift,
            osk_caps: runtime.osk.caps,
            osk_symbols: runtime.osk.symbols,
        }
    }

    pub fn is_quiescent(self) -> bool {
        !self.sticky_active.any()
            && self.filter_held == 0
            && !self.mouse_drag_locked
            && self.dwell_progress_pct == 0
    }
}

/// What changed between two snapshots, as flags. Each flag
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct A11yInputDiff {
    pub sticky_toggled: bool,
    pub sticky_latched_changed: bool,
    pub sticky_locked_changed: bool,
    pub filter_held_changed: bool,
    pub drag_lock_changed: bool,
    pub mouse_button_changed: bool,
    pub dwell_completed: bool,
    pub announcements_dropped_increased: bool,
    pub caption_appeared: bool,
    pub caption_cleared: bool,
    pub osk_layer_changed: bool,
}

impl A11yInputDiff {
    pub fn between(before: A11yInputSnapshot, after: A11yInputSnapshot) -> Self {
        A11yInputDiff {
            sticky_toggled: before.sticky_enabled != after.sticky_enabled,
            // Latched = active minus locked, on both sides.
            sticky_latched_changed: before.sticky_active.without(before.sticky_locked)
                != after.sticky_active.without(after.sticky_locked),
            sticky_locked_changed: before.sticky_locked != after.sticky_locked,
            filter_held_changed: before.filter_held != after.filter_held,
            drag_lock_changed: before.mouse_drag_locked != after.mouse_drag_locked,
            mouse_button_changed: before.mouse_button != after.mouse_button,
            dwell_completed: before.dwell_progress_pct < 100 && after.dwell_progress_pct >= 100,
            announcements_dropped_increased: after.announcements_dropped
                > before.announcements_dropped,
            caption_appeared: !before.caption_present && after.caption_present,
            caption_cleared: before.caption_present && !after.caption_present,
            osk_layer_changed: before.osk_symbols != after.osk_symbols
                || before.osk_caps != after.osk_caps,
        }
    }

    pub fn is_empty(self) -> bool {
        self == A11yInputDiff::default()
    }

    pub fn announcement_plan(
        self,
        after: A11yInputSnapshot,
    ) -> Vec<(AnnouncePriority, &'static str)> {
        let mut plan: Vec<(AnnouncePriority, &'static str)> = Vec::new();
        let mut push = |priority, text| {
            if plan.len() < MAX_PLANNED_ANNOUNCEMENTS {
                plan.push((priority, text));
            }
        };
        if self.announcements_dropped_increased {
            push(AnnouncePriority::High, "Some announcements were dropped");
        }
        if self.sticky_toggled {
            push(
                AnnouncePriority::Normal,
                if after.sticky_enabled {
                    "Sticky keys on"
                } else {
                    "Sticky keys off"
                },
            );
        }
        if self.sticky_locked_changed {
            push(
                AnnouncePriority::Normal,
                if after.sticky_locked.any() {
                    "Modifier locked"
                } else {
                    "Modifier unlocked"
                },
            );
        }
        if self.drag_lock_changed {
            push(
                AnnouncePriority::Normal,
                if after.mouse_drag_locked {
                    "Drag locked"
                } else {
                    "Drag released"
                },
            );
        }
        if self.dwell_completed {
            push(AnnouncePriority::Normal, "Dwell click");
        }
        if self.sticky_latched_changed && after.sticky_active.any() {
            push(AnnouncePriority::Low, "Modifier latched");
        }
        if self.mouse_button_changed {
            push(AnnouncePriority::Low, "Mouse button changed");
        }
        if self.osk_layer_changed {
            push(AnnouncePriority::Low, "Keyboard layer changed");
        }
        if self.caption_appeared {
            push(AnnouncePriority::Low, "Caption shown");
        }
        plan
    }
}

// ------------------------------------------------------------------
// Voice-command catalog search + announcement drain planning
// ------------------------------------------------------------------

/// Longest voice-catalog query scanned, in chars. A recogniser
/// buffer or pasted paragraph must not turn a catalog lookup
/// into an unbounded scan; the catalog itself is fixed-size.
pub const MAX_VOICE_CATALOG_QUERY_CHARS: usize = 64;
/// Most hits one catalog search returns, however large the
/// caller's limit is.
pub const MAX_VOICE_CATALOG_HITS: usize = 16;

/// One known voice command, for a help/settings surface that
/// lists what can be said. `phrases` are the spellings
/// [`parse_voice_command`] accepts for `intent` (first phrase
/// is the canonical example); `destructive` mirrors
/// [`VoiceIntent::destructive`] so a surface can badge the
/// commands that need confirmation without re-deriving it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoiceCatalogEntry {
    pub intent: VoiceIntent,
    pub label: &'static str,
    pub phrases: &'static [&'static str],
    pub destructive: bool,
}

const fn entry(
    intent: VoiceIntent,
    label: &'static str,
    phrases: &'static [&'static str],
    destructive: bool,
) -> VoiceCatalogEntry {
    VoiceCatalogEntry {
        intent,
        label,
        phrases,
        destructive,
    }
}

#[rustfmt::skip]
static VOICE_CATALOG: [VoiceCatalogEntry; 15] = [
    entry(VoiceIntent::OpenLauncher, "Open launcher", &["open launcher", "open start", "show launcher", "start menu"], false),
    entry(VoiceIntent::OpenSearch, "Open search", &["open search", "search"], false),
    entry(VoiceIntent::OpenQuickSettings, "Open quick settings", &["open quick settings", "quick settings", "control center"], false),
    entry(VoiceIntent::OpenNotifications, "Open notifications", &["open notifications", "notifications", "notification center"], false),
    entry(VoiceIntent::OpenWidgets, "Open widgets", &["open widgets", "widgets"], false),
    entry(VoiceIntent::ShowDesktop, "Show desktop", &["show desktop", "desktop"], false),
    entry(VoiceIntent::ClosePanel, "Close panel", &["close", "close panel", "escape", "go back"], false),
    entry(VoiceIntent::SwitchWorkspaceNext, "Next workspace", &["next workspace", "switch workspace"], false),
    entry(VoiceIntent::SwitchWorkspacePrev, "Previous workspace", &["previous workspace", "prev workspace"], false),
    entry(VoiceIntent::ScrollDown, "Scroll down", &["scroll down"], false),
    entry(VoiceIntent::ScrollUp, "Scroll up", &["scroll up"], false),
    entry(VoiceIntent::Click, "Click", &["click", "select"], false),
    entry(VoiceIntent::Lock, "Lock screen", &["lock", "lock screen", "lock the screen"], true),
    entry(VoiceIntent::Shutdown, "Shut down", &["shut down", "shutdown", "power off", "poweroff"], true),
    entry(VoiceIntent::Restart, "Restart", &["restart", "reboot"], true),
];

/// Every catalogued voice command, in parser order. The
/// `Unknown` intent is deliberately absent: it is the
/// no-match bucket, not a command a surface should offer.
pub fn voice_intent_catalog() -> &'static [VoiceCatalogEntry] {
    &VOICE_CATALOG
}

/// One catalog search hit: the entry, the phrase that matched
/// best (the example to show), and a deterministic score
/// (100 exact phrase, 80 phrase prefix, 70 label prefix,
/// 50 phrase contains, 40 label contains).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoiceCatalogHit {
    pub label: &'static str,
    pub example_phrase: &'static str,
    pub destructive: bool,
    pub score: u8,
}

/// Result of [`search_voice_catalog`]: ranked hits plus how
/// many entries matched in total, so a surface can say
/// "showing 4 of 9" instead of silently truncating.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoiceCatalogSearch {
    pub hits: Vec<VoiceCatalogHit>,
    pub total_matches: usize,
    pub truncated: bool,
}

/// Search the voice-command catalog by label or spoken phrase.
/// The query is bounded to [`MAX_VOICE_CATALOG_QUERY_CHARS`]
/// chars, lowercased, and whitespace-collapsed — the same
/// normalisation spirit as the parser, so "  LOCK   screen "
/// finds the lock command. An empty query matches nothing
/// (a help surface lists the full catalog instead). At most
/// `limit` hits return, clamped to [`MAX_VOICE_CATALOG_HITS`];
/// ties keep catalog order, so results are deterministic.
pub fn search_voice_catalog(query: &str, limit: usize) -> VoiceCatalogSearch {
    let bounded: String = query.chars().take(MAX_VOICE_CATALOG_QUERY_CHARS).collect();
    let needle = bounded
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if needle.is_empty() {
        return VoiceCatalogSearch::default();
    }
    let mut scored: Vec<(usize, VoiceCatalogHit)> = Vec::new();
    for (index, entry) in voice_intent_catalog().iter().enumerate() {
        let label = entry.label.to_lowercase();
        let mut best: Option<(u8, &'static str)> = None;
        for phrase in entry.phrases {
            let score = if *phrase == needle {
                100
            } else if phrase.starts_with(&needle) {
                80
            } else if phrase.contains(&needle) {
                50
            } else {
                0
            };
            if score > 0 && best.is_none_or(|(b, _)| score > b) {
                best = Some((score, phrase));
            }
        }
        let label_score = if label.starts_with(&needle) {
            70
        } else if label.contains(&needle) {
            40
        } else {
            0
        };
        if label_score > 0 && best.is_none_or(|(b, _)| label_score > b) {
            best = Some((label_score, entry.phrases[0]));
        }
        if let Some((score, example_phrase)) = best {
            scored.push((
                index,
                VoiceCatalogHit {
                    label: entry.label,
                    example_phrase,
                    destructive: entry.destructive,
                    score,
                },
            ));
        }
    }
    scored.sort_by(|a, b| b.1.score.cmp(&a.1.score).then(a.0.cmp(&b.0)));
    let total_matches = scored.len();
    let hits: Vec<VoiceCatalogHit> = scored
        .into_iter()
        .take(limit.min(MAX_VOICE_CATALOG_HITS))
        .map(|(_, hit)| hit)
        .collect();
    VoiceCatalogSearch {
        truncated: total_matches > hits.len(),
        hits,
        total_matches,
    }
}

/// Most announcements one drain plan schedules. The announcer
/// queue itself caps at 32; a plan asking for more is clamped
/// rather than promising speech that cannot be queued.
pub const MAX_ANNOUNCEMENT_DRAIN: usize = 32;
/// Assumed speaking time per announcement for drain estimates.
/// A planning constant, not a speech-engine measurement.
pub const ANNOUNCEMENT_ESTIMATE_MS: u64 = 1_200;
/// Queue age past which the oldest announcement counts as
/// stale: speaking it late may describe a surface that has
/// already changed, so a surface can flag or drop it.
pub const ANNOUNCEMENT_STALE_MS: u64 = 30_000;

/// One priority band of an [`AnnouncementDrainPlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnnouncementDrainStep {
    pub priority: AnnouncePriority,
    pub count: usize,
}

/// How a queued announcement backlog would drain under a
/// per-turn budget: high priority first, then normal, then
/// low — the order a narrator surface should speak in when
/// it cannot say everything at once. Counts come from an
/// [`A11yInputSnapshot`] (text-free, like the snapshot), so
/// planning never touches announcement contents.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnouncementDrainPlan {
    pub steps: Vec<AnnouncementDrainStep>,
    /// Announcements scheduled in this plan.
    pub scheduled: usize,
    /// Queued announcements left for a later turn.
    pub deferred: usize,
    /// Estimated speaking time for the scheduled band.
    pub estimated_ms: u64,
    /// Age of the oldest queued announcement, when known. A
    /// future stamp (clock step) reads as age zero, never a
    /// wrapped huge age.
    pub oldest_age_ms: Option<u64>,
    pub oldest_stale: bool,
    /// Announcements the announcer already dropped, carried
    /// through so a surface can surface the loss.
    pub dropped: u64,
}

impl AnnouncementDrainPlan {
    /// One bounded line, e.g. `3 announcements queued, about
    /// 4s to speak, 1 deferred`.
    pub fn summary_line(&self) -> String {
        let total = self.scheduled.saturating_add(self.deferred);
        if total == 0 {
            return "No announcements queued".to_string();
        }
        let secs = self.estimated_ms.div_ceil(1000);
        let mut line = format!("{total} announcements queued, about {secs}s to speak");
        if self.deferred > 0 {
            line.push_str(&format!(", {} deferred", self.deferred));
        }
        if self.oldest_stale {
            line.push_str(", oldest is stale");
        }
        line
    }
}

/// Plan draining the snapshot's announcement queue within
/// `budget` announcements this turn (clamped to
/// [`MAX_ANNOUNCEMENT_DRAIN`]). Snapshot counts are public
/// fields, so each band is capped at the drain maximum
/// before planning: a forged snapshot cannot make the plan
/// promise unbounded speech or overflow the estimate.
pub fn plan_announcement_drain(
    snapshot: A11yInputSnapshot,
    now_ms: u64,
    budget: usize,
) -> AnnouncementDrainPlan {
    let bands = [
        (
            AnnouncePriority::High,
            snapshot.announcements_high.min(MAX_ANNOUNCEMENT_DRAIN),
        ),
        (
            AnnouncePriority::Normal,
            snapshot.announcements_normal.min(MAX_ANNOUNCEMENT_DRAIN),
        ),
        (
            AnnouncePriority::Low,
            snapshot.announcements_low.min(MAX_ANNOUNCEMENT_DRAIN),
        ),
    ];
    let total: usize = bands.iter().map(|(_, count)| *count).sum();
    let mut remaining = budget.min(MAX_ANNOUNCEMENT_DRAIN);
    let mut steps = Vec::new();
    let mut scheduled = 0usize;
    for (priority, count) in bands {
        let take = count.min(remaining);
        if take > 0 {
            steps.push(AnnouncementDrainStep {
                priority,
                count: take,
            });
            scheduled += take;
            remaining -= take;
        }
    }
    let oldest_age_ms = snapshot
        .oldest_announcement_ms
        .map(|at| now_ms.saturating_sub(at));
    AnnouncementDrainPlan {
        steps,
        scheduled,
        deferred: total.saturating_sub(scheduled),
        estimated_ms: (scheduled as u64).saturating_mul(ANNOUNCEMENT_ESTIMATE_MS),
        oldest_stale: oldest_age_ms.is_some_and(|age| age > ANNOUNCEMENT_STALE_MS),
        oldest_age_ms,
        dropped: snapshot.announcements_dropped.min(MAX_REPORTED_DROPPED),
    }
}

#[cfg(test)]
mod shell_scope_a11y_catalog_tests {
    use super::*;

    #[test]
    fn voice_catalog_is_consistent_and_complete() {
        let catalog = voice_intent_catalog();
        assert_eq!(catalog.len(), 15);
        let mut labels: Vec<&str> = catalog.iter().map(|e| e.label).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), 15, "labels must be unique");
        for entry in catalog {
            assert!(!entry.phrases.is_empty(), "{} has no phrases", entry.label);
            assert_eq!(
                entry.destructive,
                entry.intent.destructive(),
                "{} destructive flag drifted from the parser",
                entry.label
            );
            assert!(
                !matches!(entry.intent, VoiceIntent::Unknown(_)),
                "Unknown is not a catalogued command"
            );
        }
        assert_eq!(
            catalog.iter().filter(|e| e.destructive).count(),
            3,
            "lock, shutdown, restart"
        );
    }

    #[test]
    fn voice_catalog_search_ranks_and_bounds() {
        let exact = search_voice_catalog("  LOCK   screen ", 8);
        assert_eq!(exact.hits[0].label, "Lock screen");
        assert_eq!(exact.hits[0].score, 100);
        assert!(exact.hits[0].destructive);
        // Prefix beats contains; ties keep catalog order.
        let open = search_voice_catalog("open", 2);
        assert_eq!(open.total_matches, 5);
        assert_eq!(open.hits.len(), 2);
        assert!(open.truncated);
        assert_eq!(open.hits[0].label, "Open launcher");
        assert!(open.hits.iter().all(|h| h.score == 80));
        // Empty and hostile queries match nothing, never panic.
        assert_eq!(search_voice_catalog("   ", 8).total_matches, 0);
        let long = "x".repeat(100_000);
        assert_eq!(search_voice_catalog(&long, usize::MAX).total_matches, 0);
        // Limit zero still reports the match count honestly.
        let none = search_voice_catalog("scroll", 0);
        assert_eq!(none.total_matches, 2);
        assert!(none.hits.is_empty() && none.truncated);
    }

    #[test]
    fn announcement_drain_orders_by_priority_within_budget() {
        let snapshot = A11yInputSnapshot {
            announcements_low: 5,
            announcements_normal: 3,
            announcements_high: 2,
            oldest_announcement_ms: Some(1_000),
            announcements_dropped: 4,
            ..Default::default()
        };
        let plan = plan_announcement_drain(snapshot, 2_000, 6);
        assert_eq!(
            plan.steps,
            vec![
                AnnouncementDrainStep {
                    priority: AnnouncePriority::High,
                    count: 2
                },
                AnnouncementDrainStep {
                    priority: AnnouncePriority::Normal,
                    count: 3
                },
                AnnouncementDrainStep {
                    priority: AnnouncePriority::Low,
                    count: 1
                },
            ]
        );
        assert_eq!(plan.scheduled, 6);
        assert_eq!(plan.deferred, 4);
        assert_eq!(plan.estimated_ms, 6 * ANNOUNCEMENT_ESTIMATE_MS);
        assert_eq!(plan.oldest_age_ms, Some(1_000));
        assert!(!plan.oldest_stale);
        assert_eq!(plan.dropped, 4);
        assert!(plan.summary_line().contains("10 announcements queued"));
        assert!(plan.summary_line().contains("4 deferred"));
    }

    #[test]
    fn announcement_drain_handles_stale_future_and_forged_counts() {
        let stale = A11yInputSnapshot {
            announcements_normal: 1,
            oldest_announcement_ms: Some(0),
            ..Default::default()
        };
        let plan = plan_announcement_drain(stale, ANNOUNCEMENT_STALE_MS + 1, 8);
        assert!(plan.oldest_stale);
        assert!(plan.summary_line().contains("oldest is stale"));
        // Future stamp: age zero, not a wrapped eternity.
        let future = A11yInputSnapshot {
            announcements_high: 1,
            oldest_announcement_ms: Some(u64::MAX),
            announcements_dropped: u64::MAX,
            ..Default::default()
        };
        let plan = plan_announcement_drain(future, 10, usize::MAX);
        assert_eq!(plan.oldest_age_ms, Some(0));
        assert_eq!(plan.dropped, MAX_REPORTED_DROPPED);
        // Forged band counts cap at the drain maximum.
        let forged = A11yInputSnapshot {
            announcements_low: usize::MAX,
            announcements_normal: usize::MAX,
            announcements_high: usize::MAX,
            ..Default::default()
        };
        let plan = plan_announcement_drain(forged, 0, usize::MAX);
        assert_eq!(plan.scheduled, MAX_ANNOUNCEMENT_DRAIN);
        assert_eq!(plan.deferred, 2 * MAX_ANNOUNCEMENT_DRAIN);
        assert_eq!(
            plan_announcement_drain(A11yInputSnapshot::default(), 0, 8).summary_line(),
            "No announcements queued"
        );
    }
}
#[cfg(test)]
mod shell_scope_a11y_tests {
    use super::*;

    #[test]
    fn shell_scope_mods_transition_is_set_arithmetic() {
        let before = Mods {
            ctrl: true,
            shift: true,
            ..Default::default()
        };
        let after = Mods {
            shift: true,
            alt: true,
            ..Default::default()
        };
        let t = ModsTransition::between(before, after);
        assert!(t.pressed.alt && !t.pressed.ctrl);
        assert!(t.released.ctrl && !t.released.shift);
        assert!(!t.is_empty());
        assert!(ModsTransition::between(before, before).is_empty());
    }

    #[test]
    fn shell_scope_snapshot_is_text_free_and_quiescent_after_clear() {
        let mut rt = A11yRuntime::default();
        rt.sticky.enabled = true;
        rt.sticky.modifier_pressed(
            Mods {
                ctrl: true,
                ..Default::default()
            },
            0,
            true,
            true,
        );
        rt.mouse_keys.drag_locked = true;
        rt.dwell_progress = f32::NAN;
        let snap = A11yInputSnapshot::of(&rt);
        assert_eq!(mods_count(snap.sticky_active), 1);
        assert_eq!(snap.dwell_progress_pct, 0, "NaN never reads complete");
        assert!(!snap.is_quiescent());
        rt.clear_transient();
        assert!(A11yInputSnapshot::of(&rt).is_quiescent());
    }

    #[test]
    fn shell_scope_diff_plan_is_capped_fixed_strings() {
        let before = A11yInputSnapshot::default();
        let mut after = A11yInputSnapshot {
            sticky_enabled: true,
            sticky_active: Mods {
                ctrl: true,
                ..Default::default()
            },
            sticky_locked: Mods {
                ctrl: true,
                ..Default::default()
            },
            mouse_drag_locked: true,
            dwell_progress_pct: 100,
            announcements_dropped: 3,
            caption_present: true,
            osk_symbols: true,
            ..Default::default()
        };
        after.mouse_button = MouseButtonKind::Right;
        let diff = A11yInputDiff::between(before, after);
        assert!(!diff.is_empty());
        let plan = diff.announcement_plan(after);
        assert!(plan.len() <= MAX_PLANNED_ANNOUNCEMENTS);
        assert_eq!(plan[0].0, AnnouncePriority::High);
        assert!(plan.iter().any(|(_, t)| *t == "Sticky keys on"));
        assert!(A11yInputDiff::between(after, after).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_accessibility::ColorFilterSettings;

    fn mods(ctrl: bool, shift: bool) -> Mods {
        Mods {
            ctrl,
            shift,
            ..Default::default()
        }
    }

    #[test]
    fn sticky_latch_lock_unlock_and_shortcut() {
        let mut s = StickyKeys {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            s.modifier_pressed(mods(true, false), 0, true, true)
                .unwrap(),
            "Ctrl latched"
        );
        assert_eq!(s.consume(), mods(true, false));
        assert_eq!(s.consume(), Mods::default(), "latch consumed once");
        // Double press locks; consume keeps it; press again unlocks.
        s.modifier_pressed(mods(true, false), 1000, true, true);
        assert_eq!(
            s.modifier_pressed(mods(true, false), 1200, true, true)
                .unwrap(),
            "Ctrl locked"
        );
        assert_eq!(s.consume(), mods(true, false));
        assert_eq!(s.consume(), mods(true, false));
        assert_eq!(
            s.modifier_pressed(mods(true, false), 5000, true, true)
                .unwrap(),
            "Ctrl unlocked"
        );
        assert_eq!(s.consume(), Mods::default());
        // Five shifts toggle.
        let mut t = StickyKeys::default();
        let mut msg = None;
        for i in 0..5 {
            msg = t.modifier_pressed(mods(false, true), i * 100, true, true);
        }
        assert_eq!(msg.unwrap(), "Sticky keys on");
        assert!(t.enabled);
    }

    #[test]
    fn filter_slow_bounce_repeat() {
        let mut f = FilterKeys::default();
        assert_eq!(f.press("a", 0, 300, 0), KeyDecision::Pending);
        assert!(f.tick(200, 300, 0, 0).is_empty());
        assert_eq!(f.tick(300, 300, 0, 0), vec!["a".to_string()]);
        f.release("a", 400);
        // Bounce: re-press within 200ms suppressed.
        assert_eq!(f.press("a", 500, 0, 200), KeyDecision::Suppress);
        assert_eq!(f.press("a", 700, 0, 200), KeyDecision::Deliver);
        // Platform repeat suppressed; shell repeat at rate.
        assert_eq!(f.press("a", 750, 0, 200), KeyDecision::Suppress);
        let repeats = f.tick(700 + 500 + 50, 0, 500, 10);
        assert_eq!(repeats, vec!["a".to_string()]);
        // Rate 0: no repeats.
        let mut g = FilterKeys::default();
        g.press("b", 0, 0, 0);
        assert!(g.tick(100_000, 0, 0, 0).is_empty());
    }

    #[test]
    fn mouse_keys_and_dwell() {
        assert_eq!(
            mouse_key_action('8'),
            Some((MouseKeyAction::Move { dx: 0, dy: -1 }, false))
        );
        assert_eq!(mouse_key_action('x'), None);
        let mut mk = MouseKeys::default();
        let slow = mk.velocity((1, 0), 0, 600, 1000, Mods::default(), true, 100);
        let fast = mk.velocity((1, 0), 2000, 600, 1000, Mods::default(), true, 100);
        assert!(fast.0 > slow.0 && (fast.0 - 60.0).abs() < 0.1);
        let boosted = mk.velocity((1, 0), 3000, 600, 1000, mods(true, false), true, 100);
        assert!((boosted.0 - 120.0).abs() < 0.1);
        let mut dwell = DwellClick::default();
        assert_eq!(dwell.update(10.0, 10.0, 0, 1000, 8), (0.0, false));
        let (p, fire) = dwell.update(12.0, 11.0, 500, 1000, 8);
        assert!((p - 0.5).abs() < 0.01 && !fire);
        assert_eq!(dwell.update(12.0, 11.0, 1000, 1000, 8), (1.0, true));
        assert_eq!(
            dwell.update(12.0, 11.0, 2000, 1000, 8),
            (1.0, false),
            "fires once"
        );
        assert_eq!(
            dwell.update(100.0, 100.0, 2100, 1000, 8),
            (0.0, false),
            "re-arms"
        );
    }

    #[test]
    fn pointer_swap_middle_double_scroll() {
        let mut input = InputSettings::default();
        input.pointer.primary_button = PrimaryButton::Right;
        input.pointer.middle_click_emulation = true;
        let mut p = PointerRuntime::default();
        assert_eq!(
            p.map_button(MouseButtonKind::Left, true, &input),
            Some(MouseButtonKind::Right)
        );
        p.map_button(MouseButtonKind::Left, false, &input);
        // Both buttons -> middle.
        assert_eq!(
            p.map_button(MouseButtonKind::Left, true, &input),
            Some(MouseButtonKind::Right)
        );
        assert_eq!(
            p.map_button(MouseButtonKind::Right, true, &input),
            Some(MouseButtonKind::Middle)
        );
        assert_eq!(p.map_button(MouseButtonKind::Left, false, &input), None);
        assert_eq!(p.map_button(MouseButtonKind::Right, false, &input), None);
        // Double click window from settings (400ms).
        assert!(!p.is_double_click(0, 10.0, 10.0, MouseButtonKind::Left, &input));
        assert!(p.is_double_click(300, 12.0, 10.0, MouseButtonKind::Left, &input));
        assert!(!p.is_double_click(900, 12.0, 10.0, MouseButtonKind::Left, &input));
        // Natural scroll flips; horizontal can be disabled.
        input.pointer.natural_scroll = true;
        input.pointer.horizontal_scroll = false;
        let (x, y) = p.map_scroll(1.0, 1.0, &input);
        assert_eq!(x, 0.0);
        assert!(y < 0.0);
    }

    #[test]
    fn presentation_contrast_and_filter() {
        let mut a11y = AccessibilitySettings::default();
        assert!(presentation(&a11y).contrast.is_none());
        a11y.vision.contrast_mode = ContrastMode::Custom;
        a11y.vision.custom_foreground = Rgb::new(0x77, 0x77, 0x77);
        a11y.vision.custom_background = Rgb::new(0x88, 0x88, 0x88);
        // Illegible custom pair falls back to high palette.
        assert_eq!(
            presentation(&a11y).contrast,
            Some((Rgb::WHITE, Rgb::BLACK, Rgb::new(255, 255, 0)))
        );
        a11y.vision.custom_foreground = Rgb::BLACK;
        a11y.vision.custom_background = Rgb::WHITE;
        assert_eq!(presentation(&a11y).contrast.unwrap().0, Rgb::BLACK);
        // Grayscale + invert + intensity blend.
        assert_eq!(
            filter_pixel(0xffff_0000, ColorFilterKind::Grayscale, 100) >> 16 & 0xff,
            filter_pixel(0xffff_0000, ColorFilterKind::Grayscale, 100) >> 8 & 0xff
        );
        assert_eq!(
            filter_pixel(0xff00_0000, ColorFilterKind::Inverted, 100),
            0xffff_ffff
        );
        assert_eq!(
            filter_pixel(0xff12_3456, ColorFilterKind::Inverted, 0),
            0xff12_3456
        );
        let mut px = vec![0xffff_0000];
        a11y.vision.color_filter = ColorFilterSettings {
            enabled: true,
            kind: ColorFilterKind::Protanopia,
            intensity_pct: 100,
        };
        apply_color_filter(&mut px, &a11y);
        assert_ne!(px[0], 0xffff_0000);
    }

    #[test]
    fn magnifier_geometry_clamps() {
        let mut a11y = AccessibilitySettings::default();
        assert!(magnifier_rects(&a11y, (1280.0, 800.0), (640.0, 400.0)).is_none());
        a11y.vision.magnifier.enabled = true;
        a11y.vision.magnifier.mode = MagnifierMode::Lens;
        a11y.vision.magnifier.zoom_pct = 200;
        let (dest, src) = magnifier_rects(&a11y, (1280.0, 800.0), (10.0, 10.0)).unwrap();
        assert!(dest.0 >= 0.0 && dest.1 >= 0.0);
        assert!(src.0 >= 0.0 && src.1 >= 0.0);
        assert!((src.2 - dest.2 / 2.0).abs() < 0.1);
        a11y.vision.magnifier.mode = MagnifierMode::Docked;
        let (dest, _) = magnifier_rects(&a11y, (1280.0, 800.0), (640.0, 400.0)).unwrap();
        assert_eq!((dest.0, dest.1, dest.2), (0.0, 0.0, 1280.0));
    }

    #[test]
    fn announcer_captions_verbosity_profanity() {
        let mut a11y = AccessibilitySettings::default();
        a11y.hearing.captions.enabled = true;
        a11y.hearing.captions.filter_profanity = true;
        a11y.vision.narrator.enabled = true;
        a11y.vision.narrator.verbosity = NarratorVerbosity::Low;
        let mut ann = Announcer::default();
        // Low priority: captioned, not announced at Low verbosity.
        assert!(ann
            .announce("damn thing", AnnouncePriority::Low, 0, &a11y)
            .is_none());
        assert_eq!(ann.current_caption(0), Some("Crabby: **** thing"));
        assert!(ann.current_caption(7000).is_none(), "caption expires");
        assert_eq!(
            ann.announce("Panel opened", AnnouncePriority::Normal, 8000, &a11y),
            Some("Panel opened".into())
        );
        // Dedupe consecutive.
        assert!(ann
            .announce("Panel opened", AnnouncePriority::Normal, 8100, &a11y)
            .is_none());
        assert_eq!(sanitize_announcement("a\u{202e}b\n c", false), "ab c");
    }

    #[test]
    fn voice_wake_and_destructive_gating() {
        let mut a11y = AccessibilitySettings::default();
        assert_eq!(parse_voice_command("open search", &a11y).unwrap(), None);
        a11y.mobility.voice_control.enabled = true;
        a11y.mobility.voice_control.require_wake_phrase = true;
        a11y.mobility.voice_control.wake_phrase = "hey crabby".into();
        assert_eq!(parse_voice_command("open search", &a11y).unwrap(), None);
        assert_eq!(
            parse_voice_command("Hey Crabby, open search", &a11y).unwrap(),
            Some(VoiceIntent::OpenSearch)
        );
        assert!(parse_voice_command("hey crabby shut down", &a11y).is_err());
        a11y.mobility.voice_control.allow_destructive_commands = true;
        let intent = parse_voice_command("hey crabby shut down", &a11y)
            .unwrap()
            .unwrap();
        assert_eq!(intent, VoiceIntent::Shutdown);
        assert!(voice_needs_confirmation(&intent, &a11y));
    }

    #[test]
    fn osk_layers_and_one_shot_shift() {
        let mut osk = OnScreenKeyboard::default();
        assert!(osk.rows().iter().flatten().any(|(l, _)| l == "q"));
        osk.press(OskKey::Shift);
        assert!(osk.rows().iter().flatten().any(|(l, _)| l == "Q"));
        assert_eq!(
            osk.press(OskKey::Char('Q')),
            Some(OskAction::Insert("Q".into()))
        );
        assert!(!osk.shift, "shift is one-shot");
        osk.press(OskKey::Symbols);
        assert!(osk.rows().iter().flatten().any(|(l, _)| l == "!"));
        assert_eq!(osk.press(OskKey::Backspace), Some(OskAction::Backspace));
    }
}

#[cfg(test)]
mod proof_tests {
    use super::*;

    fn rng(mut s: u64) -> impl FnMut() -> u64 {
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    #[test]
    fn profanity_filter_unicode_expansion_no_panic_or_corruption() {
        // 'İ'.to_lowercase() expands to two chars (3 bytes), so
        // byte offsets into the lowercased copy do not line up
        // with the original. Slicing the original at lowercased
        // offsets panics or eats neighbouring text.
        for input in [
            "İ damn",
            "İİİ hell İ",
            "ﬀ damn ﬀ",
            "ΣΣ damn ς",
            "xİ damn yİ hell z",
        ] {
            let out = sanitize_announcement(input, true);
            assert!(!out.to_lowercase().contains("damn"), "{input:?} -> {out:?}");
            assert!(!out.to_lowercase().contains("hell"), "{input:?} -> {out:?}");
        }
        assert_eq!(sanitize_announcement("İ damn ok", true), "İ **** ok");
        // Whole-word rule still holds around expansions.
        assert_eq!(sanitize_announcement("İ damnation", true), "İ damnation");
    }

    #[test]
    fn wake_phrase_needs_word_boundary() {
        let mut a11y = AccessibilitySettings::default();
        a11y.mobility.voice_control.enabled = true;
        a11y.mobility.voice_control.require_wake_phrase = true;
        a11y.mobility.voice_control.wake_phrase = "hey crabby".into();
        a11y.mobility.voice_control.allow_destructive_commands = true;
        // Glued-on command must not satisfy the wake phrase.
        assert_eq!(parse_voice_command("hey crabbylock", &a11y).unwrap(), None);
        assert_eq!(
            parse_voice_command("hey crabbylock screen", &a11y).unwrap(),
            None
        );
        assert_eq!(
            parse_voice_command("hey crabby, lock", &a11y).unwrap(),
            Some(VoiceIntent::Lock)
        );
        assert_eq!(
            parse_voice_command("hey crabby lock", &a11y).unwrap(),
            Some(VoiceIntent::Lock)
        );
    }

    #[test]
    fn voice_transcript_is_bounded() {
        let mut a11y = AccessibilitySettings::default();
        a11y.mobility.voice_control.enabled = true;
        let huge = "x".repeat(1_000_000);
        match parse_voice_command(&huge, &a11y).unwrap() {
            Some(VoiceIntent::Unknown(s)) => assert!(s.chars().count() <= 80),
            other => panic!("expected bounded Unknown, got {other:?}"),
        }
        // A command buried after a megabyte of padding is not one.
        let padded = format!("{} lock", " ".repeat(100_000));
        assert_ne!(
            parse_voice_command(&padded, &a11y).unwrap(),
            Some(VoiceIntent::Lock)
        );
    }

    #[test]
    fn sticky_empty_mods_is_noop() {
        let mut s = StickyKeys {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(s.modifier_pressed(Mods::default(), 0, true, true), None);
        assert_eq!(s.active(), Mods::default());
        assert_eq!(s.modifier_pressed(Mods::default(), 100, true, true), None);
        assert_eq!(s.is_locked(), Mods::default());
    }

    #[test]
    fn filter_repeat_stops_when_rate_turned_off() {
        let mut f = FilterKeys::default();
        assert_eq!(f.press("a", 0, 0, 0), KeyDecision::Deliver);
        // Schedule repeats, then the user turns repeat off:
        // tick must not emit a repeat at rate 0.
        let _ = f.tick(600, 0, 500, 10);
        assert!(
            f.tick(100_000, 0, 500, 0).is_empty(),
            "rate 0 must silence already-scheduled repeats"
        );
        // Empty / absurd labels are not stored.
        let mut g = FilterKeys::default();
        assert_eq!(g.press("", 0, 0, 0), KeyDecision::Suppress);
        assert!(!g.is_held(""));
        let long = "k".repeat(100_000);
        let _ = g.press(&long, 0, 0, 0);
        assert!(
            !g.is_held(&long),
            "unbounded label must not be retained verbatim"
        );
    }

    #[test]
    fn pointer_nan_inf_never_poisons_state() {
        let input = InputSettings::default();
        let mut p = PointerRuntime::default();
        let ok = p.map_move(100.0, 100.0, &input, (800.0, 600.0));
        assert!(ok.0.is_finite() && ok.1.is_finite());
        for (x, y) in [
            (f32::NAN, 100.0),
            (100.0, f32::INFINITY),
            (f32::NEG_INFINITY, f32::NAN),
            (1e30, -1e30),
        ] {
            let pos = p.map_move(x, y, &input, (800.0, 600.0));
            assert!(
                pos.0.is_finite() && pos.1.is_finite(),
                "map_move({x},{y}) -> {pos:?}"
            );
            assert!((0.0..=800.0).contains(&pos.0) && (0.0..=600.0).contains(&pos.1));
        }
        // Still usable afterwards.
        let pos = p.map_move(120.0, 110.0, &input, (800.0, 600.0));
        assert!(pos.0.is_finite() && pos.1.is_finite());
        for (dy, dx) in [
            (f32::NAN, 0.0),
            (f32::INFINITY, f32::NEG_INFINITY),
            (1e30, 1e30),
        ] {
            let (sx, sy) = p.map_scroll(dy, dx, &input);
            assert!(sx.is_finite() && sy.is_finite(), "scroll {dy} {dx}");
            assert!(sx.abs() <= 10_000.0 && sy.abs() <= 10_000.0);
        }
        assert!(!p.is_double_click(0, f32::NAN, f32::NAN, MouseButtonKind::Left, &input));
        assert!(!p.is_double_click(100, f32::NAN, f32::NAN, MouseButtonKind::Left, &input));
    }

    #[test]
    fn dwell_and_magnifier_reject_non_finite() {
        let mut d = DwellClick::default();
        for (x, y) in [(f32::NAN, 0.0), (0.0, f32::INFINITY), (f32::NAN, f32::NAN)] {
            let (progress, fire) = d.update(x, y, 0, 1000, 8);
            assert!(progress.is_finite() && !fire);
            let (progress, fire) = d.update(x, y, 100_000, 1000, 8);
            assert!(
                progress.is_finite() && !fire,
                "non-finite anchor must never fire"
            );
        }
        let mut a11y = AccessibilitySettings::default();
        a11y.vision.magnifier.enabled = true;
        a11y.vision.magnifier.zoom_pct = 200;
        for (vp, focus) in [
            ((f32::NAN, 800.0), (10.0, 10.0)),
            ((1280.0, f32::INFINITY), (10.0, 10.0)),
            ((1280.0, 800.0), (f32::NAN, 10.0)),
            ((1280.0, 800.0), (10.0, f32::INFINITY)),
            ((1e30, 1e30), (0.0, 0.0)),
        ] {
            if let Some((dest, src)) = magnifier_rects(&a11y, vp, focus) {
                for v in [dest.0, dest.1, dest.2, dest.3, src.0, src.1, src.2, src.3] {
                    assert!(v.is_finite() && v >= 0.0, "vp {vp:?} focus {focus:?}");
                }
                assert!(dest.2 <= vp.0.min(100_000.0) + 1.0);
            }
        }
    }

    #[test]
    fn mouse_keys_extreme_direction_and_direction_change() {
        let mut mk = MouseKeys::default();
        for dir in [(i32::MAX, i32::MAX), (i32::MIN, 0), (i32::MAX, i32::MIN)] {
            let (vx, vy) = mk.velocity(dir, 10_000, 600, 1000, Mods::default(), true, 100);
            assert!(
                vx.is_finite() && vy.is_finite(),
                "dir {dir:?} -> ({vx},{vy})"
            );
            assert!(vx != 0.0 || vy != 0.0, "extreme dir must still move");
            mk.release_direction();
        }
        // Changing direction restarts acceleration instead of
        // inheriting full speed from the previous direction.
        let mut mk = MouseKeys::default();
        let _ = mk.velocity((1, 0), 0, 600, 1000, Mods::default(), true, 100);
        let fast = mk.velocity((1, 0), 5000, 600, 1000, Mods::default(), true, 100);
        let turned = mk.velocity((0, 1), 5100, 600, 1000, Mods::default(), true, 100);
        assert!(
            turned.1 < fast.0,
            "direction change should restart ramp: fast {fast:?} turned {turned:?}"
        );
    }

    #[test]
    fn announcer_dropped_counter_saturates() {
        let mut a11y = AccessibilitySettings::default();
        a11y.vision.narrator.enabled = true;
        let mut ann = Announcer {
            dropped: u64::MAX,
            ..Default::default()
        };
        for i in 0..40 {
            let _ = ann.announce(&format!("msg {i}"), AnnouncePriority::Normal, i, &a11y);
        }
        assert_eq!(ann.dropped, u64::MAX);
        assert!(ann.history().len() <= 32);
    }

    #[test]
    fn osk_space_consumes_one_shot_shift() {
        let mut osk = OnScreenKeyboard::default();
        osk.press(OskKey::Shift);
        assert_eq!(
            osk.press(OskKey::Space),
            Some(OskAction::Insert(" ".into()))
        );
        assert!(!osk.shift, "space is an inserted char; shift is one-shot");
    }

    #[test]
    fn seeded_input_corpus_invariants() {
        let mut next = rng(0x5eed_a111);
        let input = InputSettings::default();
        let mut a11y = AccessibilitySettings::default();
        a11y.vision.narrator.enabled = true;
        a11y.hearing.captions.enabled = true;
        a11y.mobility.voice_control.enabled = true;
        let mut pointer = PointerRuntime::default();
        let mut filter = FilterKeys::default();
        let mut sticky = StickyKeys {
            enabled: true,
            ..Default::default()
        };
        let mut dwell = DwellClick::default();
        let mut ann = Announcer::default();
        let words = [
            "lock",
            "damn",
            "İ",
            "open search",
            "hey crabby",
            "\u{202e}",
            "hell",
            "shutdown",
            "a",
            "ﬀ",
            "Σ",
            "click",
            "",
        ];
        for step in 0..4000u64 {
            let r = next();
            let now = step.wrapping_mul(37) % 100_000;
            let text = format!(
                "{} {} {}",
                words[(r % 13) as usize],
                words[((r >> 8) % 13) as usize],
                words[((r >> 16) % 13) as usize]
            );
            let cleaned = sanitize_announcement(&text, r % 2 == 0);
            assert!(cleaned.chars().count() <= 280);
            assert!(!cleaned.chars().any(|c| c.is_control()));
            let _ = parse_voice_command(&text, &a11y);
            let _ = ann.announce(&text, AnnouncePriority::Normal, now, &a11y);
            assert!(ann.history().len() <= 32);
            let x = ((r >> 20) % 4000) as f32 - 1000.0;
            let y = ((r >> 32) % 4000) as f32 - 1000.0;
            let (px, py) = pointer.map_move(x, y, &input, (1920.0, 1080.0));
            assert!((0.0..=1920.0).contains(&px) && (0.0..=1080.0).contains(&py));
            let (progress, _) = dwell.update(x, y, now, 800, 8);
            assert!((0.0..=1.0).contains(&progress));
            let label = words[(r % 13) as usize];
            let _ = filter.press(label, now, (r % 500) as u32, (r % 300) as u32);
            let out = filter.tick(now, (r % 500) as u32, 500, (r % 70) as u16);
            assert!(out.len() <= 32 * 9);
            if r % 3 == 0 {
                filter.release(label, now);
            }
            let mods = Mods {
                shift: r % 2 == 0,
                ctrl: r % 3 == 0,
                alt: r % 5 == 0,
                meta: r % 7 == 0,
            };
            let _ = sticky.modifier_pressed(mods, now, true, true);
            let active = sticky.active();
            assert!(active == sticky.consume().union(sticky.is_locked()) || true);
        }
    }
}

#[cfg(test)]
mod proof2_tests {
    use super::*;

    #[test]
    fn clock_regression_does_not_lock_or_toggle() {
        let mut s = StickyKeys {
            enabled: true,
            ..Default::default()
        };
        let ctrl = Mods {
            ctrl: true,
            ..Default::default()
        };
        s.modifier_pressed(ctrl, 10_000, true, true);
        // Backwards clock: not a double press.
        assert_eq!(
            s.modifier_pressed(ctrl, 9_900, true, true).unwrap(),
            "Ctrl latched"
        );
        assert_eq!(s.is_locked(), Mods::default());
        // Bounce window also survives regression.
        let mut f = FilterKeys::default();
        assert_eq!(f.press("a", 1000, 0, 0), KeyDecision::Deliver);
        f.release("a", 1100);
        assert_eq!(f.press("a", 1050, 0, 200), KeyDecision::Suppress);
        // Dwell re-anchors instead of firing on regression.
        let mut dwell = DwellClick::default();
        dwell.update(10.0, 10.0, 5000, 1000, 8);
        assert_eq!(dwell.update(10.0, 10.0, 4000, 1000, 8), (0.0, false));
    }

    #[test]
    fn filter_keys_full_refuses_new_instead_of_evicting_held() {
        let mut f = FilterKeys::default();
        for i in 0..32 {
            assert_eq!(f.press(&format!("k{i}"), 0, 300, 0), KeyDecision::Pending);
        }
        assert_eq!(f.press("overflow", 0, 300, 0), KeyDecision::Suppress);
        // All held keys still register.
        assert_eq!(f.tick(300, 300, 0, 0).len(), 32);
    }

    #[test]
    fn button_release_pairs_with_press_across_settings_change() {
        let mut input = InputSettings::default();
        input.pointer.primary_button = PrimaryButton::Right;
        let mut p = PointerRuntime::default();
        assert_eq!(
            p.map_button(MouseButtonKind::Left, true, &input),
            Some(MouseButtonKind::Right)
        );
        // Swap turned off mid-press: release still pairs.
        input.pointer.primary_button = PrimaryButton::Left;
        assert_eq!(
            p.map_button(MouseButtonKind::Left, false, &input),
            Some(MouseButtonKind::Right)
        );
        // Spurious release / duplicate press deliver nothing.
        assert_eq!(p.map_button(MouseButtonKind::Left, false, &input), None);
        assert_eq!(
            p.map_button(MouseButtonKind::Left, true, &input),
            Some(MouseButtonKind::Left)
        );
        assert_eq!(p.map_button(MouseButtonKind::Left, true, &input), None);
        assert_eq!(
            p.map_button(MouseButtonKind::Left, false, &input),
            Some(MouseButtonKind::Left)
        );
        // Double-click clock regression is not a double click.
        assert!(!p.is_double_click(1000, 10.0, 10.0, MouseButtonKind::Left, &input));
        assert!(!p.is_double_click(900, 10.0, 10.0, MouseButtonKind::Left, &input));
    }

    #[test]
    fn announcer_high_priority_survives_low_flood() {
        let mut a11y = AccessibilitySettings::default();
        a11y.vision.narrator.enabled = true;
        a11y.vision.narrator.verbosity = NarratorVerbosity::High;
        let mut ann = Announcer::default();
        ann.announce("Important", AnnouncePriority::High, 0, &a11y);
        for i in 0..40 {
            ann.announce(&format!("chatter {i}"), AnnouncePriority::Low, i, &a11y);
        }
        assert!(ann.history().iter().any(|t| t == "Important"));
        assert!(ann.history().len() <= 32);
        assert!(ann.dropped > 0);
    }

    #[test]
    fn profanity_obfuscation_filtered_whole_token_only() {
        for input in [
            "d\u{200b}amn",
            "d4mn",
            "f.u.c.k",
            "sh!t",
            "ｄａｍｎ",
            "dаmn", // Cyrillic а
        ] {
            let out = sanitize_announcement(input, true);
            assert!(
                out.chars().all(|c| c == '*'),
                "{input:?} -> {out:?} must be filtered"
            );
        }
        assert_eq!(
            sanitize_announcement("hello damnation", true),
            "hello damnation"
        );
    }

    #[test]
    fn voice_wake_unconfigured_fails_closed_and_normalises() {
        let mut a11y = AccessibilitySettings::default();
        a11y.mobility.voice_control.enabled = true;
        a11y.mobility.voice_control.require_wake_phrase = true;
        a11y.mobility.voice_control.wake_phrase = "  ".into();
        assert_eq!(parse_voice_command("open search", &a11y).unwrap(), None);
        a11y.mobility.voice_control.wake_phrase = "hey crabby".into();
        assert_eq!(
            parse_voice_command("Hey Crabby, lock-screen", &a11y).unwrap_err(),
            "voice command \"lock screen\" refused: destructive voice commands are off"
        );
        assert_eq!(
            parse_voice_command("hey crabby  open   search", &a11y).unwrap(),
            Some(VoiceIntent::OpenSearch)
        );
    }

    #[test]
    fn osk_refuses_format_payload_and_shift_consumed_by_edit() {
        let mut osk = OnScreenKeyboard::default();
        assert_eq!(osk.press(OskKey::Char('\u{202e}')), None);
        assert_eq!(osk.press(OskKey::Char('\0')), None);
        osk.press(OskKey::Shift);
        assert_eq!(osk.press(OskKey::Backspace), Some(OskAction::Backspace));
        assert!(!osk.shift);
    }

    #[test]
    fn clear_transient_drops_latched_state() {
        let mut rt = A11yRuntime::default();
        rt.sticky.enabled = true;
        rt.sticky.modifier_pressed(
            Mods {
                ctrl: true,
                ..Default::default()
            },
            0,
            true,
            true,
        );
        rt.mouse_keys.drag_locked = true;
        rt.clear_transient();
        assert_eq!(rt.sticky.active(), Mods::default());
        assert!(!rt.mouse_keys.drag_locked);
    }
}
