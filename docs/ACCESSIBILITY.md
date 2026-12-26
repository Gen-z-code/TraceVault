# Accessibility audit — TraceVault 0.1.0

**Date:** 2026-12-25
**Build:** development build (`npm run tauri dev`) for the automated audit; the release build for the screen-reader pass. Windows 11, WebView2
**Target:** WCAG 2.1 level AA
**Scope:** all 22 module pages, the welcome, onboarding and lock screens, and three dialogs

This document records what was checked, what was fixed, and what has **not** been verified. Passing these checks does not mean TraceVault is certified as WCAG-conformant.

## Method

| Part | How it was done |
|---|---|
| Automated rules | [axe-core](https://github.com/dequelabs/axe-core) 4.14.1, injected into the running app over the local DevTools port by `scripts/a11y-audit.mjs`. It ran the WCAG 2.0/2.1 A and AA rule sets plus axe's best-practice rules on 47 states: 22 module pages in the dark and light themes, the welcome, onboarding and lock screens, and three open dialogs. The pages were populated with the synthetic acceptance workspace. |
| Keyboard | The same script presses real Tab, Enter, Escape and arrow keys through the DevTools input API. On every Tab stop it records whether a focus indicator is drawn and whether the control has a name. It also checks the skip link, the tab widgets, keyboard row selection, and dialog focus: initial focus, trapping, Escape, and focus return. |
| Contrast | axe's contrast rule in both themes. Where axe could not decide (text over chart SVG or inside scrolled regions), the colour tokens involved were calculated by hand. |
| Zoom and reflow | Layout checked at 150% and 200% zoom by emulating 960 px and 720 px CSS viewports. In each case the check confirmed that every control is visible or inside a scrollable container. |
| Screen reader | **NVDA 2026.3.3** (portable copy, official NV Access build, signature checked) on the release build. See [Screen reader pass (NVDA)](#screen-reader-pass-nvda). JAWS and Narrator were not tested. |

To repeat the audit, start the dev app with the debug port (see DEVELOPMENT.md), then run:

```bash
node scripts/a11y-audit.mjs <workspace-with-data> <case-id> <scratch-dir> [out.json]
```

## Results

| Check | Before fixes | After fixes |
|---|---|---|
| axe violations (nodes, across 47 states) | **420** | **0** |
| Contrast failures | 321 (dark: sidebar group labels; light: muted text, accent, cyan, info, warn and danger text on tinted badges, white text on primary buttons) | 0 |
| Unlabelled form controls | 40 filter dropdowns | 0 |
| Heading order (h1 → h3) | 24 | 0 |
| Empty table headers | 6 | 0 |
| Pages without a `main` landmark | 3 (welcome, onboarding, lock) | 0 |
| Scrollable regions not reachable by keyboard | 4 | 0 |
| Tab stops without a visible focus indicator | 0 | 0 |
| Tab stops without an accessible name | 2 (dashboard charts) | 0 |
| Mouse-only clickable rows | 20 (cases, evidence, log events) | 0 |
| Dialog focus | Focus not moved into the dialog, escaped it on Tab, and was lost on close. The command palette was not exposed as a dialog. | All 3 dialogs: focus moves in, is trapped, closes on Escape, and returns to the trigger |
| Skip link | None | First Tab stop; Enter moves focus to the page's `h1` |
| 200% zoom | The header overflowed by a few pixels and was clipped (`body` does not scroll), so the theme button and the graph toolbar's "Save layout" were unreachable | Every control reachable; the sidebar becomes an icon rail below 1024 px CSS width |

The raw results of the final run are reproducible with the script above. They are not committed because they contain local paths.

## What was changed

**Colour (WCAG 1.4.3)**
- Sidebar group labels use the full `muted` colour instead of 80% opacity.
- The light-theme text tokens are darker: `muted` `#56626e`, `accent`/`ok` `#036c4f`, `cyan` `#0a6580`, `info` `#1d4ed8`, `warn` `#9a4508` and `danger` `#b11b1b`. Each keeps at least 4.5:1 on panels and on 10–15% tinted badge backgrounds.

**Structure and names (1.3.1, 2.4.2, 2.4.6, 4.1.2)**
- Card headings are `h2` under the page `h1`.
- Each page sets the window title to "*Page* — TraceVault".
- Welcome, onboarding and lock are `main` landmarks.
- Filter dropdowns, the note title, icon-only buttons, the copy button and the job "cancel" button have accessible names. Icon buttons fall back to their `title`.
- Empty table headers read "Actions", and headers have `scope="col"`.
- Charts are one `role="img"` each, with a text summary of their data, and are no longer Tab stops.
- The relationship graph canvas has a summary label. A new "Nodes and relationships (text view)" panel lists the same nodes and edges as tables, whose rows open the details panel.
- Loading indicators are `role="status"` and error boxes are `role="alert"`. Toast messages are announced through dedicated live regions (polite, or assertive for errors).
- The case switcher and jobs popovers expose `aria-expanded` and close with Escape. The pin button exposes `aria-pressed`.

**Keyboard (2.1.1, 2.4.1, 2.4.3, 2.4.7)**
- A "Skip to main content" link.
- Clickable table rows and log event rows are focusable and respond to Enter and Space.
- Tabs follow the WAI-ARIA pattern: one Tab stop, with Left/Right/Home/End to move.
- The Timeline "delete" button, previously visible only on hover, also appears on keyboard focus.
- A shared `useFocusTrap` hook drives all modals and the command palette. It moves focus to the first field (not the close button), traps Tab, gives Escape to the innermost dialog only, and returns focus to the element that was focused before the dialog opened.
- The command palette is a labelled dialog containing a combobox and a listbox with `aria-activedescendant`.

**Resize (1.4.4, 1.4.10)**
- Below 1024 px CSS width, which is 200% zoom on a 1440 px-wide window, the sidebar collapses to an icon rail with screen-reader labels and tooltips.
- The header controls can shrink, and the graph toolbar wraps.

## Screen reader pass (NVDA)

**Setup:** NVDA 2026.3.3 portable, run from a scratch folder and deleted afterwards. Speech went to the silent synthesizer and was read back from NVDA's input/output log (log level "input/output"), so every result below is what NVDA actually spoke. Keys were real OS key events sent to the TraceVault window. The release build was used with the synthetic acceptance workspace. Default NVDA settings, browse mode on.

The first pass found the problems in the first table. They were fixed, the app was rebuilt, and the scenarios were run again.

**Problems found and fixed**

| Found | Cause | Fix |
|---|---|---|
| A focused table row was read only as "row" | `<tr>` has no name of its own | Focusable rows get a name from their cells; the selected row is `aria-current` and NVDA says "current" |
| "Title \*" was read without "required", and the hint was read as part of the label | Label wrapped the control and hint | `Field` links the label with `for`, the hint with `aria-describedby`, and sets `aria-required` |
| Changing page from the command palette read the old page title | No announcement on route change | A live region announces "*Page* page" after each route change |
| The skip link, and focus recovery after a dialog, read the whole main region | Focus went to `<main>` | Focus goes to the page's `h1` |
| "MODULE:" spelled in capitals; the palette dialog was announced twice | Screen-reader text inside an uppercase badge; a second delayed focus call | Text moved out of the badge; only the focus trap moves focus |
| A "complementary" landmark and unstructured lists around the sidebar | `<aside>`, plain `div`s | The sidebar is one "Modules" navigation landmark with a labelled list per group |
| Toasts: only "Dismiss notification" was spoken, not the message | Live region on the visual toast stack | The message is written to separate polite/assertive live regions |
| After "Verify all", focus dropped to the document | The busy button was `disabled` | Busy buttons stay focusable (`aria-disabled`, clicks ignored) |
| Ctrl+K opened the palette on top of an open dialog | Shortcut did not check for a dialog | Ignored while a modal dialog is open |
| "unknown" spoken while typing in the palette, and a resting mouse pointer changed the selected option | Options re-created on each keystroke; selection on `mouseenter` | Options keyed by position; selection only on real pointer movement |
| The results count was spoken after every keystroke | Live region updated immediately | Updated once typing pauses (600 ms) |
| After choosing a page in the palette, focus could be left on an element of the old page | The restored element was then removed | If focus is lost after a route change, it moves to the new `h1` |

**What NVDA says now (final build)**

| Scenario | Spoken (abridged) |
|---|---|
| Ctrl+Home, Enter on skip link | "Skip to main content" → "main landmark, Dashboard, heading level 1" |
| Ctrl+K, type "cases" | "Command palette dialog … Module: Dashboard … 1 of 21" → "1 result" |
| Enter on a palette result | "Cases page" and "Cases, heading level 1" |
| Focus a row in Evidence Vault, Enter | "messages.db EV-…, Database, 12.0 KiB, a926…, Verified, 2026-12-25 12:34, row" → "current" |
| Filter select | "Filter by type, combo box, All types, collapsed" |
| New case dialog | "New case, dialog, A case ID (TV-YYYY-XXXXXX) is assigned automatically." → "Title, edit, required, blank"; Tab → "Category, combo box, Osint, collapsed" |
| Escape in the dialog | First Escape: NVDA leaves focus mode (NVDA's own behaviour). Second Escape closes the dialog → "New case, button" |
| Verify all | "Verify all, button" → "unavailable, busy" → "Verified 10 item(s): 10 pass, 0 fail/missing"; focus stays on the button |
| Dashboard charts | Each chart is read as one image with its data summary |

**Still imperfect or untested with NVDA**
- Dialogs are announced twice on opening ("New case dialog …" twice in a row). NVDA reports the dialog both for the dialog and for the focus moving into it. The text is correct, but the announcement is repeated.
- The tab widget's arrow keys were not confirmed with NVDA. In browse mode, NVDA's own arrow keys move its reading cursor, which is the expected NVDA behaviour. The injected keys could not reliably put NVDA's cursor on the tab list, so this was not concluded. Arrow-key behaviour is covered by the keyboard audit and a unit test.
- JAWS and Narrator were not tested.

## Not verified / known gaps

- **Screen readers.** Tested with NVDA only; see above. JAWS, Narrator and Orca have not been tested.
- **Relationship graph canvas.** Nodes cannot be moved or connected with the keyboard on the canvas itself. The text view provides read access and selection; adding nodes and relationships works through the keyboard-accessible "Node" and "Relationship" dialogs.
- **Virtualised log list.** Rows outside the scrolled window are not in the DOM. Keyboard users move through the list by scrolling the region (it is focusable) and with the paging buttons. A focused row that is scrolled far out of view loses focus.
- **Reflow at 320 px (1.4.10).** The window has a minimum size of 1100 × 680, and dense data tables scroll horizontally inside their containers, which WCAG allows for data tables. Zoom beyond 200% was not tested.
- **Native dialogs.** File open and save dialogs are the operating system's and were not audited.
- **Report output.** Generated PDF and HTML reports were not audited (PDF tagging, reading order).
- **Linux.** WebKitGTK was only launch-tested in containers; the audit and Orca were not run there.
- **Colour blindness.** Status and severity are always written as text as well as shown in colour. The graph legend pairs colours with labels, and hypothesis edges are dashed. No simulation tooling was used.
