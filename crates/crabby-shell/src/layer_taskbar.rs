//! Driving the shell taskbar as a Wayland layer surface.
//!
//! Opt-in only, default off: `CRABBY_SHELL_LAYER_TASKBAR=1`
//! (or `--layer-taskbar`) together with the native Wayland
//! backend (`CRABBY_BACKEND=wayland`). Anything else — flag
//! unset, X11/Windows/macOS backend, compositor without
//! `zwlr_layer_shell_v1` (e.g. GNOME/Mutter), create failure —
//! falls back to the ordinary shell window and says why; the
//! taskbar is never silently a layer surface that is not one.
//!
//! What is wired: create the `crabby-taskbar` layer surface
//! (top layer, bottom+left+right anchor, exclusive zone =
//! bar height) through the generic `platform::Window` layer
//! methods, present the rendered taskbar strip to it at the
//! surface's own scale, route its pointer input back into the
//! shell's click/hover handling with coordinates translated
//! into shell space, reconfigure in place when the bar height
//! changes, and drop back to toplevel-only if the compositor
//! closes the surface.
//!
//! Honest limits: the desktop/panels still live in the
//! ordinary shell window (so the taskbar strip is mirrored
//! there until panels get their own surfaces), keyboard
//! interactivity is `none` (a taskbar must not steal focus;
//! launcher/launcher-search keyboard needs its own overlay
//! surface), no per-output choice yet (compositor places it),
//! and this is mock-compositor verified only — no real
//! compositor was available in the dev VM.

use platform::layer_shell::{expected_device_size, LayerSurfaceConfig};
use platform::{Event, MouseButton, Window};

/// Env var that opts in. Default (unset/`0`) is off.
pub const ENV_ENABLE: &str = "CRABBY_SHELL_LAYER_TASKBAR";

/// Widest logical taskbar accepted from a compositor
/// configure. Matches the platform presentation planner's
/// plausibility cap, so a size accepted here is never
/// rejected there after the shell has rendered it.
pub const MAX_LOGICAL_WIDTH: u32 = 16_384;
/// Tallest logical taskbar accepted. The requested bar
/// height is clamped to 24..=240 at create/reconfigure, so
/// a configure more than twice that is not a taskbar strip:
/// accepting it made the shell allocate a strip framebuffer
/// of `device_width * min(height * scale, 32768)` pixels
/// (hundreds of MiB for a buggy/hostile configure) before
/// the platform planner ever got to refuse the size.
pub const MAX_LOGICAL_HEIGHT: u32 = 480;
/// Largest device-pixel strip the shell will render. Each
/// axis is already capped at 32768 by the platform planner,
/// but the product was not: 32768x32768 is a 4 GiB buffer.
pub const MAX_DEVICE_PIXELS: u64 = 32 * 1024 * 1024;

/// A configure size the shell may store and render. Zero is
/// refused rather than collapsed to 1x1: in layer-shell a
/// zero dimension means "client chooses", and the honest
/// client choice here is to keep the previous size (or stay
/// unconfigured) instead of shrinking the bar to a pixel.
fn plausible_logical(width: u32, height: u32) -> bool {
    (1..=MAX_LOGICAL_WIDTH).contains(&width) && (1..=MAX_LOGICAL_HEIGHT).contains(&height)
}

/// Decide whether layer-taskbar driving was requested.
/// `Ok(true)` only for an explicit opt-in on the Wayland
/// backend; `Err(reason)` for an opt-in that cannot be
/// honoured (caller logs it and falls back); `Ok(false)` for
/// no opt-in (the default, silent).
pub fn requested(flag: bool, env: Option<&str>, backend: Option<&str>) -> Result<bool, String> {
    let env_on = matches!(env, Some("1") | Some("true") | Some("taskbar"));
    if !flag && !env_on {
        return Ok(false);
    }
    match backend {
        Some("wayland") => Ok(true),
        other => Err(format!(
            "{ENV_ENABLE} needs CRABBY_BACKEND=wayland (backend is {:?}); \
             taskbar stays in the ordinary shell window",
            crate::core::bounded_echo(other.unwrap_or("x11 (default)"))
        )),
    }
}

/// One routed layer-taskbar happening, already translated
/// into shell coordinates (`y` includes the desktop height
/// above the bar, so existing click/hover geometry applies).
#[derive(Clone, Debug, PartialEq)]
pub enum TaskbarAction {
    /// Configured size or scale changed: re-render the strip.
    Redraw,
    Hover {
        x: f32,
        y: f32,
    },
    Click {
        x: f32,
        y: f32,
        right: bool,
    },
    /// Compositor closed the surface: caller drops to
    /// toplevel-only and surfaces the fallback in the UI.
    Closed,
    /// Input we deliberately do not act on (keyboard with
    /// interactivity `none`, focus, wheel over the bar).
    Ignored,
}

/// Live layer-taskbar state the shell binary drives.
#[derive(Clone, Debug)]
pub struct TaskbarLayer {
    pub id: u32,
    /// Bar height last requested from the compositor.
    pub requested_h: u32,
    /// Configured logical size, once the compositor replies.
    pub logical: Option<(u32, u32)>,
    /// Per-surface scale (1.0 until the compositor says).
    pub scale: f32,
    pub closed: bool,
}

impl TaskbarLayer {
    /// Create the surface on `window`. Errors are fallback
    /// reasons for the caller to log, never fatal.
    pub fn start(window: &mut dyn Window, bar_h: u32) -> Result<TaskbarLayer, String> {
        let bar_h = bar_h.clamp(24, 240);
        if window.layer_shell_version().is_none() {
            return Err(
                "compositor does not advertise zwlr_layer_shell_v1 (GNOME?); \
                 taskbar stays in the ordinary shell window"
                    .into(),
            );
        }
        let id = window.create_layer_surface(LayerSurfaceConfig::taskbar(bar_h))?;
        Ok(TaskbarLayer {
            id,
            requested_h: bar_h,
            logical: None,
            scale: 1.0,
            closed: false,
        })
    }

    /// Device-pixel frame size to render/present, once
    /// configured. Uses the same rounding the platform
    /// presentation planner pins, so the frame is accepted
    /// instead of rejected as a scale mismatch.
    pub fn device_size(&self) -> Option<(u32, u32)> {
        // Forged scale/closed state gets the same gate
        // on_event enforces (proof22).
        if self.closed || !self.scale.is_finite() || self.scale <= 0.0 || self.scale > 8.0 {
            return None;
        }
        let logical = self.logical?;
        // Forged logical state gets the same gate on_event
        // enforces, plus a total-pixel budget: the caller
        // allocates width*height pixels from this answer.
        if !plausible_logical(logical.0, logical.1) {
            return None;
        }
        let scale_120 = ((self.scale * 120.0).round() as u32).max(1);
        let device = expected_device_size(logical, scale_120);
        if u64::from(device.0) * u64::from(device.1) > MAX_DEVICE_PIXELS {
            return None;
        }
        Some(device)
    }

    /// Logical width to render the shell frame at (the layer
    /// spans the output, which may differ from the toplevel).
    /// A closed surface or implausible stored width falls
    /// back instead of driving click/render geometry.
    pub fn render_width(&self, fallback: u32) -> u32 {
        let stored = if self.closed {
            None
        } else {
            self.logical
                .filter(|&(w, h)| plausible_logical(w, h))
                .map(|(w, _)| w)
        };
        stored.unwrap_or(fallback).clamp(1, MAX_LOGICAL_WIDTH)
    }

    /// Fold one layer event into state and say what the shell
    /// should do. `shell_h`/`bar_h` are the shell window's
    /// logical height and bar height, for y translation.
    pub fn on_event(&mut self, event: Event, shell_h: f32, bar_h: f32) -> TaskbarAction {
        // A closed surface emits nothing and mutates nothing
        // (proof14: clicks/redraws after Close).
        if self.closed {
            return TaskbarAction::Ignored;
        }
        let y_off = (shell_h - bar_h).max(0.0);
        match event {
            Event::Resize { width, height } => {
                // Refuse implausible configures and keep the
                // previous size; never clamp a hostile size
                // into a renderable-looking one.
                if !plausible_logical(width, height) {
                    return TaskbarAction::Ignored;
                }
                self.logical = Some((width, height));
                TaskbarAction::Redraw
            }
            Event::ScaleChanged { scale } => {
                if scale.is_finite() && scale > 0.0 && scale <= 8.0 {
                    self.scale = scale;
                    TaskbarAction::Redraw
                } else {
                    TaskbarAction::Ignored
                }
            }
            Event::MouseMove { x, y, .. } => TaskbarAction::Hover {
                x: x as f32,
                y: y as f32 + y_off,
            },
            Event::MouseDown {
                x,
                y,
                button: MouseButton::Left,
                ..
            } => TaskbarAction::Click {
                x: x as f32,
                y: y as f32 + y_off,
                right: false,
            },
            Event::MouseDown {
                x,
                y,
                button: MouseButton::Right,
                ..
            } => TaskbarAction::Click {
                x: x as f32,
                y: y as f32 + y_off,
                right: true,
            },
            Event::Close => {
                self.closed = true;
                TaskbarAction::Closed
            }
            _ => TaskbarAction::Ignored,
        }
    }

    /// If the bar height changed (density/settings), ask the
    /// compositor to reconfigure in place. Returns whether a
    /// reconfigure was sent; errors are fallback reasons.
    pub fn sync_bar_height(&mut self, window: &mut dyn Window, bar_h: u32) -> Result<bool, String> {
        let bar_h = bar_h.clamp(24, 240);
        if self.closed || bar_h == self.requested_h {
            return Ok(false);
        }
        window.reconfigure_layer_surface(self.id, LayerSurfaceConfig::taskbar(bar_h))?;
        self.requested_h = bar_h;
        Ok(true)
    }
}

/// Crop the bottom `strip_h` device rows (the taskbar) out of
/// a full shell framebuffer. `None` on impossible geometry —
/// the caller then skips the layer present instead of
/// presenting a stretched or partial strip.
pub fn crop_taskbar_strip(
    frame: &[u32],
    width: u32,
    height: u32,
    strip_h: u32,
) -> Option<Vec<u32>> {
    if width == 0 || height == 0 || strip_h == 0 || strip_h > height {
        return None;
    }
    let (w, h, s) = (width as usize, height as usize, strip_h as usize);
    if frame.len() < w.checked_mul(h)? {
        return None;
    }
    Some(frame[w * (h - s)..w * h].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform::Modifiers;

    #[test]
    fn opt_in_is_default_off_and_wayland_only() {
        assert_eq!(requested(false, None, Some("wayland")), Ok(false));
        assert_eq!(requested(false, Some("0"), Some("wayland")), Ok(false));
        assert_eq!(requested(false, Some("1"), Some("wayland")), Ok(true));
        assert_eq!(requested(true, None, Some("wayland")), Ok(true));
        // Opt-in without the Wayland backend: named fallback.
        let err = requested(false, Some("1"), None).unwrap_err();
        assert!(err.contains("CRABBY_BACKEND=wayland"), "{err}");
        assert!(requested(true, None, Some("x11")).is_err());
    }

    #[test]
    fn events_translate_into_shell_coordinates() {
        let mut layer = TaskbarLayer {
            id: 7,
            requested_h: 56,
            logical: None,
            scale: 1.0,
            closed: false,
        };
        assert_eq!(
            layer.on_event(
                Event::Resize {
                    width: 1920,
                    height: 56
                },
                800.0,
                56.0
            ),
            TaskbarAction::Redraw
        );
        assert_eq!(
            layer.on_event(Event::ScaleChanged { scale: 1.25 }, 800.0, 56.0),
            TaskbarAction::Redraw
        );
        // 1920x56 at 125% -> 2400x70 device pixels.
        assert_eq!(layer.device_size(), Some((2400, 70)));
        assert_eq!(layer.render_width(1280), 1920);
        // Click at layer y=28 lands at shell y=800-56+28.
        assert_eq!(
            layer.on_event(
                Event::MouseDown {
                    x: 40,
                    y: 28,
                    button: MouseButton::Left,
                    modifiers: Modifiers::NONE,
                },
                800.0,
                56.0
            ),
            TaskbarAction::Click {
                x: 40.0,
                y: 772.0,
                right: false
            }
        );
        assert_eq!(
            layer.on_event(Event::Close, 800.0, 56.0),
            TaskbarAction::Closed
        );
        assert!(layer.closed);
        // Keyboard on a no-interactivity taskbar is not acted on.
        assert_eq!(
            layer.on_event(Event::Text("a".into()), 800.0, 56.0),
            TaskbarAction::Ignored
        );
    }

    #[test]
    fn crop_takes_exactly_the_bottom_strip() {
        let frame: Vec<u32> = (0..4 * 3).collect();
        assert_eq!(
            crop_taskbar_strip(&frame, 4, 3, 1),
            Some(vec![8, 9, 10, 11])
        );
        assert_eq!(crop_taskbar_strip(&frame, 4, 3, 3), Some(frame.clone()));
        assert_eq!(crop_taskbar_strip(&frame, 4, 3, 4), None);
        assert_eq!(crop_taskbar_strip(&frame, 4, 3, 0), None);
        assert_eq!(crop_taskbar_strip(&frame[..5], 4, 3, 1), None);
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    use platform::Modifiers;
    #[test]
    fn proof14_closed_surface_ignores_events_and_scale_bounded() {
        let mut layer = TaskbarLayer {
            id: 7,
            requested_h: 56,
            logical: Some((1920, 56)),
            scale: 1.0,
            closed: false,
        };
        assert_eq!(
            layer.on_event(Event::ScaleChanged { scale: 1e30 }, 800.0, 56.0),
            TaskbarAction::Ignored
        );
        assert_eq!(layer.scale, 1.0);
        assert_eq!(
            layer.on_event(Event::Close, 800.0, 56.0),
            TaskbarAction::Closed
        );
        for ev in [
            Event::Resize {
                width: 10,
                height: 10,
            },
            Event::ScaleChanged { scale: 2.0 },
            Event::MouseMove {
                x: 1,
                y: 1,
                modifiers: Modifiers::NONE,
            },
            Event::MouseDown {
                x: 1,
                y: 1,
                button: MouseButton::Left,
                modifiers: Modifiers::NONE,
            },
        ] {
            assert_eq!(layer.on_event(ev, 800.0, 56.0), TaskbarAction::Ignored);
        }
        assert_eq!((layer.logical, layer.scale), (Some((1920, 56)), 1.0));
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_device_size_refuses_forged_scale_and_closed() {
        for (scale, closed) in [
            (f32::NAN, false),
            (f32::INFINITY, false),
            (0.0, false),
            (100.0, false),
            (1.0, true),
        ] {
            let layer = TaskbarLayer {
                id: 7,
                requested_h: 56,
                logical: Some((1920, 56)),
                scale,
                closed,
            };
            assert_eq!(layer.device_size(), None, "scale {scale} closed {closed}");
        }
    }
}

#[cfg(test)]
mod chief2241_tests {
    use super::*;

    fn layer(logical: Option<(u32, u32)>, scale: f32) -> TaskbarLayer {
        TaskbarLayer {
            id: 7,
            requested_h: 56,
            logical,
            scale,
            closed: false,
        }
    }

    #[test]
    fn implausible_configure_refused_previous_size_kept() {
        let mut l = layer(Some((1920, 56)), 1.0);
        // A configure far taller than any requested bar
        // (24..=240) previously drove a strip allocation of
        // 1920 * 32768 pixels in the shell loop.
        for (w, h) in [
            (1920, 100_000),
            (1920, MAX_LOGICAL_HEIGHT + 1),
            (MAX_LOGICAL_WIDTH + 1, 56),
            (u32::MAX, u32::MAX),
            (0, 56),
            (1920, 0),
            (0, 0),
        ] {
            assert_eq!(
                l.on_event(
                    Event::Resize {
                        width: w,
                        height: h
                    },
                    800.0,
                    56.0
                ),
                TaskbarAction::Ignored,
                "{w}x{h}"
            );
            assert_eq!(l.logical, Some((1920, 56)), "{w}x{h} replaced size");
        }
        // Boundary sizes still configure normally.
        assert_eq!(
            l.on_event(
                Event::Resize {
                    width: MAX_LOGICAL_WIDTH,
                    height: MAX_LOGICAL_HEIGHT
                },
                800.0,
                56.0
            ),
            TaskbarAction::Redraw
        );
        assert_eq!(l.logical, Some((MAX_LOGICAL_WIDTH, MAX_LOGICAL_HEIGHT)));
        // A hostile first configure leaves the layer honestly
        // unconfigured instead of 1x1 or gigantic.
        let mut fresh = layer(None, 1.0);
        assert_eq!(
            fresh.on_event(
                Event::Resize {
                    width: 1920,
                    height: 100_000
                },
                800.0,
                56.0
            ),
            TaskbarAction::Ignored
        );
        assert_eq!(fresh.logical, None);
        assert_eq!(fresh.device_size(), None);
        assert_eq!(fresh.render_width(1280), 1280);
    }

    #[test]
    fn forged_logical_and_pixel_budget_gate_device_size() {
        for logical in [(1920, 100_000), (16_384, 16_384), (0, 56), (1920, 0)] {
            assert_eq!(layer(Some(logical), 1.0).device_size(), None, "{logical:?}");
        }
        // Widest/tallest plausible bar at 200% fits the budget.
        assert_eq!(
            layer(Some((MAX_LOGICAL_WIDTH, MAX_LOGICAL_HEIGHT)), 2.0).device_size(),
            Some((32_768, 960))
        );
        // Same bar at a higher scale would exceed the total
        // pixel budget even though each axis is capped.
        assert_eq!(
            layer(Some((MAX_LOGICAL_WIDTH, MAX_LOGICAL_HEIGHT)), 2.25).device_size(),
            None
        );
        // Ordinary bars are unaffected.
        assert_eq!(
            layer(Some((1920, 56)), 1.25).device_size(),
            Some((2400, 70))
        );
    }

    #[test]
    fn render_width_falls_back_when_closed_or_implausible() {
        let mut closed = layer(Some((1920, 56)), 1.0);
        closed.closed = true;
        assert_eq!(closed.render_width(1280), 1280);
        assert_eq!(layer(Some((u32::MAX, 56)), 1.0).render_width(1280), 1280);
        assert_eq!(layer(Some((1920, 100_000)), 1.0).render_width(1280), 1280);
        assert_eq!(layer(Some((1920, 56)), 1.0).render_width(1280), 1920);
        // Even a forged fallback cannot widen render geometry
        // past the planner's cap.
        assert_eq!(layer(None, 1.0).render_width(u32::MAX), MAX_LOGICAL_WIDTH);
        assert_eq!(layer(None, 1.0).render_width(0), 1);
    }
}

// ---------------------------------------------------------------- scope: configure/health/action planners

/// Scale as the platform planner's 1/120 units, or `None`
/// for a scale the shell must refuse (non-finite, zero,
pub fn scale_to_120(scale: f32) -> Option<u32> {
    if !scale.is_finite() || scale <= 0.0 || scale > 8.0 {
        return None;
    }
    Some(((scale * 120.0).round() as u32).max(1))
}

/// Verdict on a compositor configure (logical size + scale)
/// before any state is stored or frame allocated. Refusals
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigureVerdict {
    Accept {
        device: (u32, u32),
        device_pixels: u64,
    },
    /// Zero means "client chooses" in layer-shell; the
    /// client choice here is to keep the previous size.
    ZeroDimension,
    TooWide,
    TooTall,
    InvalidScale,
    PixelBudgetExceeded {
        device: (u32, u32),
        device_pixels: u64,
    },
}

impl ConfigureVerdict {
    pub fn is_accept(&self) -> bool {
        matches!(self, ConfigureVerdict::Accept { .. })
    }
}

/// Judge a configure with the same gates `on_event` and
/// `device_size` enforce, in a fixed order: zero, width,
pub fn classify_configure(width: u32, height: u32, scale: f32) -> ConfigureVerdict {
    if width == 0 || height == 0 {
        return ConfigureVerdict::ZeroDimension;
    }
    if width > MAX_LOGICAL_WIDTH {
        return ConfigureVerdict::TooWide;
    }
    if height > MAX_LOGICAL_HEIGHT {
        return ConfigureVerdict::TooTall;
    }
    let Some(scale_120) = scale_to_120(scale) else {
        return ConfigureVerdict::InvalidScale;
    };
    let device = expected_device_size((width, height), scale_120);
    let device_pixels = u64::from(device.0).saturating_mul(u64::from(device.1));
    if device_pixels > MAX_DEVICE_PIXELS {
        ConfigureVerdict::PixelBudgetExceeded {
            device,
            device_pixels,
        }
    } else {
        ConfigureVerdict::Accept {
            device,
            device_pixels,
        }
    }
}

/// What a bar-height change would do, decided without a
/// window so settings UI can preview it and tests can pin
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarHeightPlan {
    NoChange { height: u32 },
    Reconfigure { from: u32, to: u32 },
    Closed,
}

/// Overall state of the layer surface for status UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerHealth {
    Closed,
    /// Created, compositor has not configured a size yet.
    Unconfigured,
    /// Stored logical size is outside the plausible strip
    /// bounds (forged state; `on_event` never stores these).
    ImplausibleSize,
    InvalidScale,
    PixelBudgetExceeded,
    Ready,
}

/// Snapshot summary of a [`TaskbarLayer`]: health plus the
/// numbers status UI shows, all derived through the same
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LayerDigest {
    pub health: LayerHealth,
    pub requested_h: u32,
    pub logical: Option<(u32, u32)>,
    pub scale: f32,
    pub device: Option<(u32, u32)>,
    pub device_pixels: u64,
}

impl TaskbarLayer {
    /// Plan a bar-height change: the desired height is
    /// clamped to the same 24..=240 band create/reconfigure
    pub fn plan_bar_height(&self, desired_h: u32) -> BarHeightPlan {
        if self.closed {
            return BarHeightPlan::Closed;
        }
        let to = desired_h.clamp(24, 240);
        if to == self.requested_h {
            BarHeightPlan::NoChange { height: to }
        } else {
            BarHeightPlan::Reconfigure {
                from: self.requested_h,
                to,
            }
        }
    }

    pub fn health(&self) -> LayerHealth {
        if self.closed {
            return LayerHealth::Closed;
        }
        let Some(logical) = self.logical else {
            return LayerHealth::Unconfigured;
        };
        if !plausible_logical(logical.0, logical.1) {
            return LayerHealth::ImplausibleSize;
        }
        if scale_to_120(self.scale).is_none() {
            return LayerHealth::InvalidScale;
        }
        if self.device_size().is_none() {
            // Plausible size and valid scale, yet no device
            // size: the total-pixel budget is the only gate
            // left in device_size.
            return LayerHealth::PixelBudgetExceeded;
        }
        LayerHealth::Ready
    }

    pub fn digest(&self) -> LayerDigest {
        let device = self.device_size();
        LayerDigest {
            health: self.health(),
            requested_h: self.requested_h,
            logical: self.logical,
            scale: self.scale,
            device,
            device_pixels: device.map_or(0, |(w, h)| u64::from(w).saturating_mul(u64::from(h))),
        }
    }
}

/// Exact slice bounds for cropping the taskbar strip out of
/// a framebuffer, planned without touching the pixels so a
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StripCropPlan {
    pub start: usize,
    pub end: usize,
    pub pixels: usize,
    pub rows: u32,
}

/// Plan the crop [`crop_taskbar_strip`] performs: `None`
/// on zero/impossible geometry or a frame shorter than
pub fn plan_strip_crop(
    frame_len: usize,
    width: u32,
    height: u32,
    strip_h: u32,
) -> Option<StripCropPlan> {
    if width == 0 || height == 0 || strip_h == 0 || strip_h > height {
        return None;
    }
    let (w, h, s) = (width as usize, height as usize, strip_h as usize);
    let needed = w.checked_mul(h)?;
    // The strip itself must fit the device-pixel budget:
    // forged dimensions whose product fits usize still must
    // not plan a multi-gigapixel crop.
    if frame_len < needed || (w as u64).saturating_mul(s as u64) > MAX_DEVICE_PIXELS {
        return None;
    }
    Some(StripCropPlan {
        start: w * (h - s),
        end: needed,
        pixels: w * s,
        rows: strip_h,
    })
}

/// Coalesce a burst of routed actions before the shell
/// processes them: `Ignored` drops out, consecutive
pub fn coalesce_actions(actions: Vec<TaskbarAction>) -> Vec<TaskbarAction> {
    let mut out: Vec<TaskbarAction> = Vec::with_capacity(actions.len().min(64));
    for action in actions {
        match action {
            TaskbarAction::Ignored => {}
            TaskbarAction::Closed => {
                out.retain(|a| matches!(a, TaskbarAction::Click { .. }));
                out.push(TaskbarAction::Closed);
                break;
            }
            TaskbarAction::Redraw => {
                if out.last() != Some(&TaskbarAction::Redraw) {
                    out.push(TaskbarAction::Redraw);
                }
            }
            hover @ TaskbarAction::Hover { .. } => {
                if matches!(out.last(), Some(TaskbarAction::Hover { .. })) {
                    *out.last_mut().expect("last checked") = hover;
                } else {
                    out.push(hover);
                }
            }
            click @ TaskbarAction::Click { .. } => out.push(click),
        }
    }
    out
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn layer(logical: Option<(u32, u32)>, scale: f32, closed: bool) -> TaskbarLayer {
        TaskbarLayer {
            id: 7,
            requested_h: 56,
            logical,
            scale,
            closed,
        }
    }

    #[test]
    fn classify_configure_names_each_refusal() {
        assert_eq!(
            classify_configure(1920, 56, 1.25),
            ConfigureVerdict::Accept {
                device: (2400, 70),
                device_pixels: 168_000
            }
        );
        assert!(classify_configure(1920, 56, 1.0).is_accept());
        assert_eq!(
            classify_configure(0, 56, 1.0),
            ConfigureVerdict::ZeroDimension
        );
        assert_eq!(
            classify_configure(1920, 0, 1.0),
            ConfigureVerdict::ZeroDimension
        );
        assert_eq!(
            classify_configure(MAX_LOGICAL_WIDTH + 1, 56, 1.0),
            ConfigureVerdict::TooWide
        );
        assert_eq!(
            classify_configure(1920, MAX_LOGICAL_HEIGHT + 1, 1.0),
            ConfigureVerdict::TooTall
        );
        for scale in [f32::NAN, f32::INFINITY, 0.0, -1.0, 8.5] {
            assert_eq!(
                classify_configure(1920, 56, scale),
                ConfigureVerdict::InvalidScale,
                "scale {scale}"
            );
            assert_eq!(scale_to_120(scale), None);
        }
        assert_eq!(scale_to_120(1.25), Some(150));
        assert_eq!(scale_to_120(8.0), Some(960));
        // Plausible strip, valid scale, over the pixel budget.
        match classify_configure(MAX_LOGICAL_WIDTH, MAX_LOGICAL_HEIGHT, 2.25) {
            ConfigureVerdict::PixelBudgetExceeded { device_pixels, .. } => {
                assert!(device_pixels > MAX_DEVICE_PIXELS);
            }
            other => panic!("expected budget refusal, got {other:?}"),
        }
        // Forged extremes refuse by name, never wrap.
        assert_eq!(
            classify_configure(u32::MAX, u32::MAX, 1.0),
            ConfigureVerdict::TooWide
        );
    }

    #[test]
    fn bar_height_plan_clamps_and_respects_closed() {
        let l = layer(Some((1920, 56)), 1.0, false);
        assert_eq!(
            l.plan_bar_height(56),
            BarHeightPlan::NoChange { height: 56 }
        );
        assert_eq!(
            l.plan_bar_height(72),
            BarHeightPlan::Reconfigure { from: 56, to: 72 }
        );
        assert_eq!(
            l.plan_bar_height(0),
            BarHeightPlan::Reconfigure { from: 56, to: 24 }
        );
        assert_eq!(
            l.plan_bar_height(u32::MAX),
            BarHeightPlan::Reconfigure { from: 56, to: 240 }
        );
        let closed = layer(Some((1920, 56)), 1.0, true);
        assert_eq!(closed.plan_bar_height(72), BarHeightPlan::Closed);
    }

    #[test]
    fn health_and_digest_track_every_state() {
        let ready = layer(Some((1920, 56)), 1.25, false);
        assert_eq!(ready.health(), LayerHealth::Ready);
        let d = ready.digest();
        assert_eq!(d.device, Some((2400, 70)));
        assert_eq!(d.device_pixels, 168_000);
        assert_eq!(d.requested_h, 56);
        assert_eq!(layer(None, 1.0, false).health(), LayerHealth::Unconfigured);
        assert_eq!(
            layer(Some((1920, 100_000)), 1.0, false).health(),
            LayerHealth::ImplausibleSize
        );
        assert_eq!(
            layer(Some((1920, 56)), f32::NAN, false).health(),
            LayerHealth::InvalidScale
        );
        assert_eq!(
            layer(Some((MAX_LOGICAL_WIDTH, MAX_LOGICAL_HEIGHT)), 2.25, false).health(),
            LayerHealth::PixelBudgetExceeded
        );
        let closed = layer(Some((1920, 56)), 1.0, true);
        assert_eq!(closed.health(), LayerHealth::Closed);
        assert_eq!(closed.digest().device, None);
        assert_eq!(closed.digest().device_pixels, 0);
    }

    #[test]
    fn strip_plans_and_action_coalescing() {
        assert_eq!(
            plan_strip_crop(12, 4, 3, 1),
            Some(StripCropPlan {
                start: 8,
                end: 12,
                pixels: 4,
                rows: 1
            })
        );
        assert_eq!(plan_strip_crop(11, 4, 3, 1), None);
        assert_eq!(plan_strip_crop(12, 4, 3, 4), None);
        assert_eq!(plan_strip_crop(usize::MAX, u32::MAX, u32::MAX, 1), None);

        let click = TaskbarAction::Click {
            x: 1.0,
            y: 2.0,
            right: false,
        };
        let burst = vec![
            TaskbarAction::Ignored,
            TaskbarAction::Hover { x: 1.0, y: 1.0 },
            TaskbarAction::Hover { x: 2.0, y: 1.0 },
            TaskbarAction::Redraw,
            TaskbarAction::Redraw,
            click.clone(),
            TaskbarAction::Hover { x: 3.0, y: 1.0 },
        ];
        assert_eq!(
            coalesce_actions(burst),
            vec![
                TaskbarAction::Hover { x: 2.0, y: 1.0 },
                TaskbarAction::Redraw,
                click.clone(),
                TaskbarAction::Hover { x: 3.0, y: 1.0 },
            ]
        );
        // Closed truncates: pending hover/redraw drop, clicks
        // before it stand, nothing after it is acted on.
        let burst = vec![
            click.clone(),
            TaskbarAction::Redraw,
            TaskbarAction::Closed,
            click.clone(),
        ];
        assert_eq!(coalesce_actions(burst), vec![click, TaskbarAction::Closed]);
        assert!(coalesce_actions(Vec::new()).is_empty());
    }
}

/// Additive pointer-clamp planner and action-burst
/// digest. Pure: no surface is touched and no frame is
/// allocated.
pub mod layer_pointer_burst_planners {
    use super::{TaskbarAction, MAX_LOGICAL_HEIGHT, MAX_LOGICAL_WIDTH};

    /// Most actions one burst digest folds in.
    pub const MAX_ACTION_BURST: usize = 512;

    /// Clamp a routed pointer action into the bar's
    /// logical bounds before shell geometry consumes it.
    /// `width`/`height` are the bar's logical size, capped
    /// at the same plausibility bounds a configure must
    /// meet. Non-finite coordinates, zero bounds, and
    /// non-pointer actions yield `None` (drop the event)
    /// rather than a clamped-looking forgery; the click
    /// side is preserved.
    pub fn plan_pointer_clamp(
        action: &TaskbarAction,
        width: u32,
        height: u32,
    ) -> Option<TaskbarAction> {
        if width == 0 || height == 0 || width > MAX_LOGICAL_WIDTH || height > MAX_LOGICAL_HEIGHT {
            return None;
        }
        let clamp = |x: f32, y: f32| -> Option<(f32, f32)> {
            if !x.is_finite() || !y.is_finite() {
                return None;
            }
            Some((
                x.clamp(0.0, width.saturating_sub(1) as f32),
                y.clamp(0.0, height.saturating_sub(1) as f32),
            ))
        };
        match action {
            TaskbarAction::Hover { x, y } => {
                let (x, y) = clamp(*x, *y)?;
                Some(TaskbarAction::Hover { x, y })
            }
            TaskbarAction::Click { x, y, right } => {
                let (x, y) = clamp(*x, *y)?;
                Some(TaskbarAction::Click {
                    x,
                    y,
                    right: *right,
                })
            }
            _ => None,
        }
    }

    /// Counts-only digest of one routed-action burst, for
    /// status/log surfaces. Coordinates are never copied;
    /// `closed_at` is the index of the first `Closed`
    /// within the considered window, if any.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ActionBurstDigest {
        pub considered: u32,
        pub truncated: bool,
        pub redraws: u32,
        pub hovers: u32,
        pub clicks: u32,
        pub right_clicks: u32,
        pub ignored: u32,
        pub closed_at: Option<u32>,
        /// Pointer actions carrying non-finite coordinates
        /// (forged input `on_event` never routes).
        pub non_finite_pointers: u32,
    }

    impl ActionBurstDigest {
        /// Whether the burst asks the shell to do anything
        /// beyond ignoring input.
        pub fn has_work(&self) -> bool {
            self.redraws > 0 || self.hovers > 0 || self.clicks > 0 || self.closed_at.is_some()
        }
    }

    /// Fold `actions` into an [`ActionBurstDigest`] in one
    /// bounded pass: at most [`MAX_ACTION_BURST`] actions
    /// are considered, the rest reported via `truncated`.
    pub fn digest_action_burst(actions: &[TaskbarAction]) -> ActionBurstDigest {
        let mut digest = ActionBurstDigest {
            truncated: actions.len() > MAX_ACTION_BURST,
            ..Default::default()
        };
        for (index, action) in actions.iter().take(MAX_ACTION_BURST).enumerate() {
            digest.considered = digest.considered.saturating_add(1);
            match action {
                TaskbarAction::Redraw => {
                    digest.redraws = digest.redraws.saturating_add(1);
                }
                TaskbarAction::Hover { x, y } => {
                    digest.hovers = digest.hovers.saturating_add(1);
                    if !x.is_finite() || !y.is_finite() {
                        digest.non_finite_pointers = digest.non_finite_pointers.saturating_add(1);
                    }
                }
                TaskbarAction::Click { x, y, right } => {
                    digest.clicks = digest.clicks.saturating_add(1);
                    if *right {
                        digest.right_clicks = digest.right_clicks.saturating_add(1);
                    }
                    if !x.is_finite() || !y.is_finite() {
                        digest.non_finite_pointers = digest.non_finite_pointers.saturating_add(1);
                    }
                }
                TaskbarAction::Closed => {
                    if digest.closed_at.is_none() {
                        digest.closed_at = Some(index as u32);
                    }
                }
                TaskbarAction::Ignored => {
                    digest.ignored = digest.ignored.saturating_add(1);
                }
            }
        }
        digest
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn pointer_clamp_bounds_and_refusals() {
            assert_eq!(
                plan_pointer_clamp(&TaskbarAction::Hover { x: -5.0, y: 999.0 }, 1920, 56),
                Some(TaskbarAction::Hover { x: 0.0, y: 55.0 })
            );
            assert_eq!(
                plan_pointer_clamp(
                    &TaskbarAction::Click {
                        x: 5000.0,
                        y: 10.0,
                        right: true
                    },
                    1920,
                    56
                ),
                Some(TaskbarAction::Click {
                    x: 1919.0,
                    y: 10.0,
                    right: true
                })
            );
            for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
                assert_eq!(
                    plan_pointer_clamp(&TaskbarAction::Hover { x: bad, y: 1.0 }, 1920, 56),
                    None
                );
            }
            // Non-pointer actions and implausible bounds drop.
            assert_eq!(plan_pointer_clamp(&TaskbarAction::Redraw, 1920, 56), None);
            assert_eq!(plan_pointer_clamp(&TaskbarAction::Closed, 1920, 56), None);
            assert_eq!(
                plan_pointer_clamp(&TaskbarAction::Hover { x: 1.0, y: 1.0 }, 0, 56),
                None
            );
            assert_eq!(
                plan_pointer_clamp(&TaskbarAction::Hover { x: 1.0, y: 1.0 }, u32::MAX, u32::MAX),
                None
            );
        }

        #[test]
        fn burst_digest_counts_closed_index_and_flood_cap() {
            let digest = digest_action_burst(&[
                TaskbarAction::Ignored,
                TaskbarAction::Hover { x: 1.0, y: 2.0 },
                TaskbarAction::Click {
                    x: f32::NAN,
                    y: 2.0,
                    right: true,
                },
                TaskbarAction::Redraw,
                TaskbarAction::Closed,
                TaskbarAction::Closed,
            ]);
            assert_eq!(digest.considered, 6);
            assert_eq!(digest.ignored, 1);
            assert_eq!(digest.hovers, 1);
            assert_eq!(digest.clicks, 1);
            assert_eq!(digest.right_clicks, 1);
            assert_eq!(digest.non_finite_pointers, 1);
            assert_eq!(digest.closed_at, Some(4));
            assert!(digest.has_work());
            assert!(!digest_action_burst(&[TaskbarAction::Ignored]).has_work());
            assert_eq!(digest_action_burst(&[]).considered, 0);

            let flood = vec![TaskbarAction::Hover { x: 1.0, y: 1.0 }; 100_000];
            let digest = digest_action_burst(&flood);
            assert_eq!(digest.considered, MAX_ACTION_BURST as u32);
            assert!(digest.truncated);
            assert_eq!(digest.hovers, MAX_ACTION_BURST as u32);
        }
    }
}
