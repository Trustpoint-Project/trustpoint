# Design template — generate or update STYLE_GUIDE.md

Use this instruction template with the current reference screenshots, existing style guide (if any), product requirements and authoritative brand guidance. Produce a single repository-ready Markdown file named `STYLE_GUIDE.md`. Do not implement the application or modify product source files.

## Inputs and precedence

- Product: Trustpoint, industrial PKI and machine identity management.
- Fixed requirement: no sidebar, navigation rail or navigation drawer. Breadcrumbs are the sole persistent hierarchical navigation; overview and contextual links lead into child pages.
- Brand source: `trustpoint-knowledge.json` → `files["data/brand_guidelines.json"]`. Preserve Open Sans and original product artwork.
- Visual references: `ui_redesign.zip` or explicitly supplied replacement screenshots.
- Existing approved decisions override conflicting visual references; identify disagreements and unresolved inputs. Do not treat proposals as approvals.

## Required output structure

1. Scope, version, status, sources, fixed requirements and design principles.
2. Reference analysis: adopt, adapt, avoid; separate observations from proposals.
3. Design tokens: light/dark semantic colors with HEX, typography, spacing, sizing, radii, borders, elevation and motion.
4. Application shell: header utilities, breadcrumbs, page title, toolbar, main workspace; show a text wireframe. No sidebar at any viewport.
5. Workspace patterns: overview, relationships, inventories, configuration, entity details, notifications.
6. Component specifications: buttons, inputs, tables, cards, menus, tooltips, dialogs, status and feedback; include all relevant states.
7. Responsive rules: desktop, tablet and mobile, including long breadcrumbs and wide tables.
8. Technical implementation guidelines: semantic CSS custom properties, reusable components, local assets, theme management, no gratuitous dependencies.
9. WCAG 2.2 AA target and testable acceptance criteria; do not claim compliance without validation.
10. Open decisions, assumptions, approval boundary and change summary when revising an existing guide.

## Quality rules

Use precise, compact technical English. Define one authoritative value per token and avoid inconsistent duplicate specifications. Prefer tables for token matrices and component specifications. Use realistic examples clearly marked as illustrative. Preserve existing functionality; do not invent operations, status semantics, permission rules or product capabilities. Include keyboard behavior and non-color state cues. Keep the visual language restrained and technically oriented. Ask only for material missing inputs; otherwise mark them unresolved and proceed. When updating a guide, retain unaffected approved decisions. Stop at design review; implementation requires separate approval.
