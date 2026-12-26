# Trustpoint UI Style Guide

Version: 0.1 | Date: 2026-12-26 | Status: Design proposal — pending approval

## 1. Scope and design principles

Trustpoint is a technical, on-premises machine identity and PKI management application. Its interface prioritizes operational clarity, productive density, predictable behavior and explicit relationships between managed entities. This guide specifies appearance and interaction conventions, not new product functionality.

Source hierarchy: explicit product decisions take precedence over screenshots; `data/brand_guidelines.json` in `trustpoint-knowledge.json` owns shared brand identity; `ui_redesign.zip` supplies visual direction. The nine screenshots cover overview, domains, domain details, device details, notifications, notification details, issuing CAs, management and device credentials. Preserve their graphite surfaces, restrained accents, compact navigation and entity relationships. Reduce nested borders, improve alignment and use available workspace width. Light mode is a proposed counterpart, not an observed reference.

**Fixed requirement: no sidebar.** No permanent sidebar, collapsible rail, contextual navigation sidebar or navigation drawer at any breakpoint. Breadcrumbs are the sole persistent hierarchical navigation mechanism. Overview cards, tables and contextual links provide entry into child or related pages; header utilities are not a second navigation system.

All numerical design values below are proposed defaults unless explicitly confirmed. Open Sans is the confirmed brand font. Preserve original product logo artwork; do not substitute the Trustpoint Labs corporate logo.

## 2. Color tokens

Use semantic tokens in components. Blue is the sole chromatic brand accent; status colors communicate meaning, not decoration.

| CSS token | Light | Dark | Purpose |
|---|---|---|---|
| `--brand-blue` | #004AAD | #004AAD | Brand identity |
| `--canvas` | #F5F6F8 | #202327 | Workspace background |
| `--surface` | #FFFFFF | #282C31 | Cards, header, tables |
| `--surface-raised` | #FFFFFF | #30353B | Menus and overlays |
| `--surface-subtle` | #EDF0F3 | #24282D | Secondary surfaces |
| `--text` | #18212B | #EDF0F3 | Primary text |
| `--text-muted` | #586575 | #B1BAC5 | Secondary text |
| `--border` | #D9DDE3 | #3B4149 | Decorative separators |
| `--control-border` | #85909E | #75818F | Required control boundaries |
| `--link` | #004AAD | #79ACFF | Links and active accents |
| `--action` | #0054C7 | #0054C7 | Filled primary action |
| `--on-action` | #FFFFFF | #FFFFFF | Primary action text |
| `--action-hover` | #003E94 | #004AAD | Primary hover |
| `--focus` | #0054C7 | #79ACFF | Focus outline |
| `--selected` | #E7EFFC | #233B5B | Selected surface |
| `--success` | #166534 | #8DDBAF | Success text |
| `--success-bg` | #E7F5ED | #18382B | Success background |
| `--warning` | #854D0E | #F5CB75 | Warning text |
| `--warning-bg` | #FFF4DA | #3D321C | Warning background |
| `--danger` | #B42318 | #FFAAA5 | Critical text |
| `--danger-bg` | #FDEBE9 | #452729 | Critical background |
| `--danger-action` | #B42318 | #B42318 | Destructive filled action |
| `--info` | #174EA6 | #A6C8FF | Information text |
| `--info-bg` | #E7EFFC | #233B5B | Information background |
| `--neutral` | #4B5563 | #B1BAC5 | Unknown/inactive text |
| `--neutral-bg` | #E9EDF1 | #343A42 | Neutral background |

Use text and icons in addition to color. Decorative borders are not sufficient for essential control boundaries. Validate all actual foreground/background pairs, including hover, selected and focus states; token definitions alone do not establish accessibility compliance.

## 3. Typography

Font: `"Open Sans", sans-serif`, locally hosted. Use sentence case for titles and controls. Reserve uppercase for short section labels. Avoid excessive weight variation and oversized headings.

| Role | Size / line height (px) | Weight |
|---|---|---|
| Page title | 24 / 32 | 600 |
| Section title | 18 / 26 | 600 |
| Entity title | 16 / 24 | 600 |
| Body | 14 / 22 | 400 |
| Navigation | 14 / 20 | 500 |
| Breadcrumb | 13 / 20 | 500 |
| Button and field label | 13 / 20 | 600 |
| Metadata | 12 / 18 | 400 |
| Metric | 28 / 36 | 600 |

Use rem units in implementation and tabular numerals for dates, counts and durations. Wrap long distinguished names and fingerprints without losing access to the full value. A monospace exception for encoded values requires brand approval.

## 4. Geometry and spacing

4 px base spacing unit; scale: 4, 8, 12, 16, 24, 32, 40, 48, 64 px. Align related content on the same grid.

| Token or dimension | Value |
|---|---|
| Header height | 56 px minimum |
| Breadcrumb region | 40 px minimum |
| Workspace max width | 1440 px; wide inventories/hierarchies may use fluid width |
| Desktop / tablet / mobile gutter | 32 / 24 / 16 px |
| Form content max width | 720 px |
| Grid gap | 16 px |
| Card padding | 16 px; compact 12 px |
| Control height | 36 px minimum |
| Table row height | 40 px compact; 48 px standard, expands for wrapped content |
| Touch target | 44 px preferred |
| Border | 1 px |
| Radius: control / card / dialog | 4 / 6 / 8 px |
| Status radius | 3–4 px |
| Focus | 2 px outline, 2 px offset; verify contrast |
| Default shadow | None |
| Menu shadow | 0 4px 12px rgba(0,0,0,.14) |
| Dialog shadow | 0 12px 32px rgba(0,0,0,.24) |

Avoid nested cards unless each boundary has a distinct semantic purpose. No decorative gradients, glass effects or pill-shaped general controls.

## 5. Application shell

```text
┌─────────────────────────────────────────────────────────────┐
│ Trustpoint logo                  Notifications · Help · User │
├─────────────────────────────────────────────────────────────┤
│ Overview / Domains / assembly / PLC-Assembly-01             │
│                                                             │
│ PLC-Assembly-01                            Context actions  │
│ Entity metadata and status                                  │
│ ─────────────────────────────────────────────────────────── │
│ Contextual toolbar (when applicable)                        │
│                                                             │
│ Main content: full available workspace width                │
└─────────────────────────────────────────────────────────────┘
```

Header: product logo and existing notification/help/account utilities. Do not introduce global section tabs or a duplicated navigation menu. Overview is the central entry page. Below it, place breadcrumbs before the page title. Breadcrumbs reflect logical hierarchy, not browser history. All ancestors are links; current page is text with `aria-current="page"`. Use a 12 px chevron separator hidden from assistive technology and 8 px spacing. On narrow screens wrap or collapse intermediate ancestors into an accessible inline menu, retaining access to all ancestors. No sidebar or drawer.

Page sequence: breadcrumb → entity/page title and primary action → status/metadata → contextual toolbar → content. Use a full page for complex details and forms; dialogs for focused tasks. Do not introduce side panels as a substitute for navigation.

## 6. Workspace patterns

- **Overview:** compact counts and status summaries for managed entities; grouped links for catalog and operations. No decorative analytics or invented health score.
- **Relationships:** CA hierarchy and domain groups with labeled connectors. Group by verified relationships, keep connectors attached to objects and provide an equivalent structured list. Never imply relationships absent from the data model.
- **Inventory:** tables or card views where supported; common toolbar, filters, sorting and pagination according to existing behavior.
- **Configuration:** narrow readable forms or grouped management links, no unnecessary card around each field.
- **Entity details:** title, context, key metadata, relevant actions and grouped child objects. Device details distinguish domain credentials from application credentials.
- **Notifications:** severity, source, timestamp, read and resolution state where supported; detail page with explicit actions. Reading is not resolution.

## 7. Components

| Component | Rules |
|---|---|
| Button | Primary filled blue; secondary outlined; tertiary text; destructive explicitly labeled. One dominant action per logical section. |
| Icon button | 16 px icon, accessible name, tooltip for ambiguous actions; adequate hit area. |
| Input/select | Visible label, 36 px minimum height, contrast-safe boundary, helper text and associated error; no placeholder-only labels. |
| Checkbox/radio | Native semantics and label; selected state not color-only. |
| Entity card | Title, key metadata, labeled status, contextual link/action. Avoid nested interactive elements. |
| Credential card | Common name, profile, validity dates/status, applicable lifecycle actions. Align comparable fields across cards. |
| Data table | Semantic headers, numeric alignment, restrained separators, visible sorting, predictable pagination. Preserve full values and row identity. |
| Toolbar | Search, filters, view switch and existing export options as applicable; wrap on narrow widths. |
| Breadcrumb | Consistent placement, clickable ancestors, current page label, accessible collapsed menu on narrow screens. |
| Menu | Anchored, keyboard operable, closes on Escape, clear focus and selection. |
| Dialog | Title, explanation, relevant object, cancel and explicit action; focus containment and restoration. |
| Tooltip | Supplemental information only; keyboard and hover accessible, dismissible, persistent while hovered. |
| Status | Compact text and semantic icon; optional subtle tinted background. No color-only meaning. |
| Toast | Short-lived operation feedback, accessible announcement; persistent operational alerts remain available separately. |
| Loading | Stable layout, skeleton or progress text, accessible busy state. |
| Empty/error | Explain true empty state vs filtered results vs failed request; recovery action if available. |

Iconography: reuse the existing icon library if consistent; otherwise consider Lucide. Use outline icons at 16 px in controls, 18 px in navigation, 20–24 px only where warranted. No decorative icons on every label.

## 8. Interaction states and security-sensitive actions

Every interactive component defines default, hover, focus-visible, active, selected, disabled, busy and error states as applicable. Hover uses a subtle surface/border change; selection adds a non-color indicator. Disabled controls explain the limitation where necessary. Preserve inputs on errors. Distinguish stale data, unknown status, loading, empty and unavailable data. Never invent successful operation feedback.

Revocation and other irreversible actions use explicit action labels, identify the affected certificate or object, explain consequences and require confirmation. Render only actions supported by the actual workflow and permissions. UI visibility is not an authorization boundary. Do not invent status aggregation, expiry thresholds or capability availability in the design layer.

## 9. Responsive behavior

| Width | Behavior |
|---|---|
| >=1600 px | Expanded grid and wide inventories |
| 1280–1599 px | Standard desktop workspace |
| 1024–1279 px | Compact desktop; wrap toolbars |
| 768–1023 px | Tablet; reduced grid columns, wrapping controls |
| 480–767 px | Single-column cards and compact breadcrumbs |
| 320–479 px | Stacked controls, touch targets, accessible ancestor menu |

Use CSS Grid/Flexbox and content-driven sizing. No navigation sidebar at any width. Wide technical tables may scroll inside their own region when two-dimensional presentation is essential. Provide structured list alternatives for complex graphs. Never shrink fonts to fit a fixed-width layout.

## 10. Theme and motion

Proposed theme choices: system, light, dark. Same markup and behavior in both themes; override semantic tokens only. Respect system preference, avoid initial theme flash and keep assets local. Use the bundled white logo asset directly on the dark header surface; do not place the default logo on a light backing.

Transitions: 100 ms button colors; 100–150 ms card hover; 150 ms menus; 150–200 ms dialogs. No sidebar transitions, decorative animation or animated table reordering. Security state changes appear immediately. Respect `prefers-reduced-motion`.

## 11. Implementation guidance (after approval)

Maintain one token source and reuse existing frontend architecture. Suggested organization: `tokens.css`, `themes.css`, `base.css`, `layout.css`, component styles. Components: AppShell, GlobalHeader, Breadcrumbs, PageHeader, EntityHeader, Toolbar, Button, IconButton, FormField, DataTable, EntityCard, CredentialCard, RelationshipGroup, StatusIndicator, Dialog, Menu, Tooltip, Alert, LoadingState, EmptyState. Do not create a Sidebar component or sidebar tokens. No new framework dependency solely for redesign.

Example token mapping (specification, not an application patch):

```css
:root {
  --font-family: "Open Sans", sans-serif;
  --space-1: .25rem;
  --space-2: .5rem;
  --space-4: 1rem;
  --radius-control: 4px;
  --header-height: 3.5rem;
  --workspace-max: 90rem;
  --canvas: #F5F6F8;
  --surface: #FFFFFF;
  --text: #18212B;
  --link: #004AAD;
  color-scheme: light;
}
[data-theme="dark"] {
  --canvas: #202327;
  --surface: #282C31;
  --text: #EDF0F3;
  --link: #79ACFF;
  color-scheme: dark;
}
```

Maintain a local component gallery and visual regression specimens; external services are unnecessary. Map all tokens in section 2 before implementation.

## 12. Accessibility and acceptance checks

Target WCAG 2.2 AA: https://www.w3.org/TR/WCAG22/. Verify normal text contrast >=4.5:1, large text >=3:1, required non-text contrast >=3:1, keyboard operation, visible unobscured focus, minimum 24 CSS px targets subject to applicable exceptions, 200% text resizing, reflow at 320 CSS px where applicable, accessible names, errors and announcements, dialog focus management, semantic tables and accessible authentication.

- [ ] No sidebar, navigation rail or navigation drawer at any viewport.
- [ ] Breadcrumbs provide access to every ancestor; deep links and browser history remain usable.
- [ ] Original product identity and Open Sans preserved.
- [ ] All pages use shared tokens and components in both themes.
- [ ] Test overview, domains, issuing CAs, device credentials, notifications and management at representative desktop/tablet/mobile widths.
- [ ] Test long names, empty lists, large inventories, denied actions, failed requests and loading states.
- [ ] No new product capability, permission or state inferred from mockups.
- [ ] Contrast, keyboard, screen reader and responsive checks completed in actual implementation.

## 13. Open decisions and approval boundary

Confirmed: sidebar-free, breadcrumb-based navigation. Shared brand: Open Sans and original artwork. Proposed: graphite palette, light theme, exact tokens, default system theme, density, icon library and responsive thresholds. Outstanding: formal approval of the dark logo asset, exact entity/status semantics, existing frontend architecture and action availability, large hierarchy behavior, accessibility validation and approval of the remaining design choices.

An initial implementation based on this guide exists; see section 14 for what was implemented, verified and still unresolved. Proposed defaults remain proposals until approved, and this guide is not a claim of tested compliance.

## 14. Implementation status (2026-12-26)

The application now uses this guide as its single design specification. Status of the implementation:

- **Token source:** `trustpoint/static/css/tokens.css` is the only semantic token source (light/dark values, typography, spacing, geometry, motion, and the Bootstrap CSS-variable bridge). Other stylesheets reference tokens and define no competing color palettes.
- **Shared components:** `trustpoint/static/css/trustpoint.css` provides base typography, shell, breadcrumbs, buttons, forms, tables, cards, alerts, badges/status indicators, menus, tooltips, modals/dialogs, tabs and settings navigation. `trustpoint/static/css/topology.css` covers the overview workspace, relationship graphs, entity cards and topology dialogs.
- **Application shell:** `trustpoint/templates/trustpoint/base.html` renders the header utilities, skip link, workspace and breadcrumb region. There is no sidebar, rail or navigation drawer. Breadcrumbs are generated for all top-level pages by `shared/templatetags/breadcrumbs.py` (Overview root plus logical ancestors and an `aria-current="page"` label); detailed topology templates may override `{% block trail %}`.
- **Typography:** Open Sans is hosted locally under `trustpoint/static/css/fonts/open-sans-*.woff2` with its OFL license. Quicksand was removed. Monospace remains for encoded/technical values; this is still a brand exception requiring approval.
- **Theme:** the theme script runs synchronously in `<head>` before paint. Unauthenticated pages default to the system preference and allow light/dark toggling; authenticated users keep the persisted account theme (currently `light` or `dark` only — a `system` account preference is still unresolved).
- **Logo:** the bundled white logo asset renders directly on the dark header surface; the default logo is used in light mode. The light-backing treatment was removed.
- **Pages covered:** overview, PKI (CAs, domains, certificates, CRLs, truststores, certificate profiles, owner/zero-touch credentials), devices and credential lifecycle, agents, discovery, signer, workflows, notifications, management/settings, users/roles/service accounts, authentication, error pages and the setup wizard share the tokens and components. Legacy Bootstrap markup is restyled globally rather than rewritten page by page.
- **Verification performed:** automated tests for shell/navigation, CSP, setup wizard and breadcrumb generation; Ruff/Mypy/Django checks; browser rendering checks in light and dark themes at 1440, 1024, 768 and 390 px for representative pages (overview, domains, devices, notifications, settings, login). Token foreground/background pairs for text, statuses, links, actions and control borders were contrast-checked. This is not a claim of full WCAG 2.2 AA compliance: screen-reader review, 200% zoom/text-resize, all long-value and large-inventory states, dialog focus restoration and every legacy page still require dedicated verification.
- **Unresolved design decisions:** formal approval of the dark logo asset, system theme for authenticated accounts, approval of proposed color/density/responsive defaults, exact status semantics for every domain object, large hierarchy behavior, monospace exception approval, and complete accessibility validation.
