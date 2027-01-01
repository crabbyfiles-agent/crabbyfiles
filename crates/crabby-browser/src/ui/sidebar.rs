//! Vertical tab rail planner: section rects inside the rail
//! and which tab/group cells are visible when the rail is
//! shorter than the tab list. Pure geometry; the shell paints
//! and hit-tests exactly these rects.

use super::chrome::UiRect;
use super::theme::SPACE_2;

pub const TAB_CARD_H: f32 = 54.0;
pub const GROUP_CHIP_H: f32 = 38.0;
pub const CELL_GAP: f32 = 6.0;
pub const RAIL_PAD: f32 = 14.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RailSections {
    pub header: UiRect,
    pub search: UiRect,
    pub workspace: UiRect,
    pub tabs: UiRect,
    pub new_tab: UiRect,
    pub pinned: UiRect,
    pub footer: UiRect,
}

/// Stack the rail sections top-to-bottom. In slim mode the
/// search/workspace/pinned labels collapse (zero-height
/// search + workspace, icon-only footer); tabs keep the rest.
pub fn layout_rail(sidebar: UiRect, slim: bool) -> RailSections {
    let x = sidebar.x + if slim { 10.0 } else { RAIL_PAD };
    let w = (sidebar.w - (x - sidebar.x) * 2.0).max(0.0);
    let header_h = 44.0;
    let search_h = if slim { 0.0 } else { 38.0 };
    let workspace_h = if slim { 0.0 } else { 34.0 };
    let new_tab_h = 42.0;
    let pinned_h = if slim { 0.0 } else { 52.0 };
    let footer_h = if slim { 176.0 } else { 118.0 };
    let mut y = sidebar.y + 14.0;
    let header = UiRect::new(x, y, w, header_h);
    y += header_h + SPACE_2;
    let search = UiRect::new(x, y, w, search_h);
    if search_h > 0.0 {
        y += search_h + 10.0;
    }
    let workspace = UiRect::new(x, y, w, workspace_h);
    if workspace_h > 0.0 {
        y += workspace_h + SPACE_2;
    }
    let footer = UiRect::new(x, sidebar.bottom() - footer_h - 12.0, w, footer_h);
    let pinned = UiRect::new(
        x,
        footer.y - pinned_h - if pinned_h > 0.0 { SPACE_2 } else { 0.0 },
        w,
        pinned_h,
    );
    let new_tab = UiRect::new(x, pinned.y - new_tab_h - SPACE_2, w, new_tab_h);
    let tabs = UiRect::new(x, y, w, (new_tab.y - SPACE_2 - y).max(0.0));
    RailSections {
        header,
        search,
        workspace,
        tabs,
        new_tab,
        pinned,
        footer,
    }
}

/// Which cells fit in `available_h`, keeping the active cell
/// visible. Returns `(start, end, hidden_before, hidden_after)`
/// over `heights` (cell heights in strip order). The shell
/// paints `start..end` and, when cells are hidden, an overflow
/// row that activates the first hidden tab. `cell_gap` is the
/// user-selected rail density's gap (see
/// `appearance::RailDensity::metrics`); the
/// planner and the painter must use the same gap or the
/// overflow window disagrees with what is painted.
pub fn plan_rail_cells_with_gap(
    heights: &[f32],
    available_h: f32,
    active_cell: usize,
    cell_gap: f32,
) -> (usize, usize, usize, usize) {
    if heights.is_empty() || available_h <= 0.0 {
        return (0, 0, 0, heights.len());
    }
    let active = active_cell.min(heights.len() - 1);
    // Reserve one overflow row when not everything fits.
    let total: f32 =
        heights.iter().sum::<f32>() + cell_gap * heights.len().saturating_sub(1) as f32;
    let budget = if total > available_h {
        (available_h - 34.0).max(0.0)
    } else {
        available_h
    };
    // Grow a window around the active cell, preferring cells
    // before it (reading order) then after.
    let mut start = active;
    let mut end = active + 1;
    let mut used = heights[active];
    loop {
        let mut grew = false;
        if start > 0 && used + cell_gap + heights[start - 1] <= budget {
            start -= 1;
            used += cell_gap + heights[start];
            grew = true;
        }
        if end < heights.len() && used + cell_gap + heights[end] <= budget {
            used += cell_gap + heights[end];
            end += 1;
            grew = true;
        }
        if !grew {
            break;
        }
    }
    // If the active cell alone exceeds the budget it still
    // shows (clipped by the rail), never an empty rail.
    (start, end, start, heights.len() - end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rail_sections_stack_without_overlap() {
        let s = layout_rail(UiRect::new(0.0, 0.0, 256.0, 900.0), false);
        assert!(s.header.bottom() <= s.search.y);
        assert!(s.search.bottom() <= s.workspace.y);
        assert!(s.workspace.bottom() <= s.tabs.y);
        assert!(s.tabs.bottom() <= s.new_tab.y);
        assert!(s.new_tab.bottom() <= s.pinned.y);
        assert!(s.pinned.bottom() <= s.footer.y);
        assert!(s.footer.bottom() <= 900.0);
        assert!(s.tabs.h > 300.0);
    }

    #[test]
    fn slim_rail_collapses_labels() {
        let s = layout_rail(UiRect::new(0.0, 0.0, 76.0, 800.0), true);
        assert_eq!(s.search.h, 0.0);
        assert_eq!(s.workspace.h, 0.0);
        assert!(s.tabs.h > 300.0);
        assert!(s.footer.bottom() <= 800.0);
    }

    #[test]
    fn all_cells_fit_when_room() {
        let heights = vec![TAB_CARD_H; 4];
        assert_eq!(
            plan_rail_cells_with_gap(&heights, 600.0, 2, CELL_GAP),
            (0, 4, 0, 0)
        );
    }

    #[test]
    fn overflow_keeps_active_visible() {
        let heights = vec![TAB_CARD_H; 30];
        let (start, end, before, after) = plan_rail_cells_with_gap(&heights, 420.0, 20, CELL_GAP);
        assert!(start <= 20 && 20 < end, "{start}..{end}");
        assert_eq!(before, start);
        assert_eq!(after, 30 - end);
        assert!(end - start >= 5);
    }

    #[test]
    fn empty_and_tiny_are_safe() {
        assert_eq!(
            plan_rail_cells_with_gap(&[], 400.0, 0, CELL_GAP),
            (0, 0, 0, 0)
        );
        let (s, e, _, _) = plan_rail_cells_with_gap(&[TAB_CARD_H; 3], 10.0, 1, CELL_GAP);
        assert!(s <= 1 && 1 < e);
    }

    #[test]
    fn density_gap_changes_overflow_window() {
        // Compact gap fits strictly more cells than spacious
        // gap at the same heights/budget.
        let heights = vec![44.0; 20];
        let compact = plan_rail_cells_with_gap(&heights, 420.0, 0, 4.0);
        let spacious = plan_rail_cells_with_gap(&heights, 420.0, 0, 8.0);
        assert!(compact.1 > spacious.1, "{compact:?} vs {spacious:?}");
        // Comfortable density is exactly the legacy constants.
        let comfortable = crabby_browser::RailDensity::Comfortable.metrics();
        assert_eq!(comfortable.tab_card_h, TAB_CARD_H);
        assert_eq!(comfortable.group_chip_h, GROUP_CHIP_H);
        assert_eq!(comfortable.cell_gap, CELL_GAP);
    }
}
