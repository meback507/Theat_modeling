# 06. UI Design System

## 1. Design brief

- **Subject:** an enterprise tool where security engineers and leads review evidence-backed threat models and decide what to trust.
- **Primary job of the UI:** make provenance, confidence and evidence visible at a glance, and make review fast.
- **Audience:** analysts (daily, dense work), security leads (sign-off, coverage), viewers (read results).
- **Tone:** precise, calm, technical. Sentence case, plain verbs, no marketing language.

### Design plan (the choices that make this product look like itself)
- **The memorable element: the provenance glyph.** Every fact, threat and finding shows a small glyph. Shape = source (square deterministic, diamond LLM, circle human, triangle imported). Fill = confidence (outline low, half medium, solid high). **Unknown** is drawn as a hatched pattern, never as blank. Users learn to read trust visually. Everything else stays quiet.
- **Structure over decoration.** Docked panes, ruled tables and split views instead of a grid of cards. Borders encode structure (pane edges, selected rows). Shadows only on floating layers.
- **Evidence is always one gesture away.** Any claim opens the evidence viewer beside it, never in a modal that hides the claim.
- **Density is a feature.** Compact by default, comfortable optional. Tables are the main object.

## 2. Tokens

### Color (light theme default)
| Token | Hex | Use |
|---|---|---|
| `--ink` | `#17212B` | Primary text |
| `--ink-2` | `#4A5866` | Secondary text |
| `--paper` | `#F3F5F7` | App background |
| `--surface` | `#FFFFFF` | Panes, tables, inputs |
| `--rule` | `#D5DCE3` | Borders and dividers |
| `--rail` | `#1B2733` | Navigation rail background |
| `--rail-ink` | `#C9D3DD` | Navigation rail text and icons |
| `--accent` | `#0B7A75` | Primary actions, focus, selection (verdigris) |
| `--accent-weak` | `#DCEFED` | Selected row, active tab background |
| `--src-det` | `#3A5F8F` | Deterministic source glyph |
| `--src-llm` | `#7A4FB3` | LLM source glyph |
| `--src-human` | `#0B7A75` | Human source glyph |
| `--src-imp` | `#6B7885` | Imported source glyph |
| `--sev-critical` | `#B3261E` | Critical |
| `--sev-high` | `#C4470F` | High |
| `--sev-medium` | `#A87400` | Medium |
| `--sev-low` | `#3F7A4A` | Low |
| `--sev-info` | `#5C6B7A` | Info |
| `--warn-bg` | `#FFF4D6` | Banners: unconfirmed model, rules-only mode |
| `--danger-bg` | `#FDE8E6` | Error banners |
| `--ok-bg` | `#E3F3E6` | Success |

Dark theme: invert surfaces (`--paper #0F161D`, `--surface #17212B`, `--rule #2B3947`, `--ink #E6ECF1`, `--ink-2 #A9B6C2`), keep hues, raise lightness of severity and source colors until contrast on `--surface` is at least 4.5:1. Theme follows OS setting with a manual toggle; define both in `design/tokens.css` under `:root`, `@media (prefers-color-scheme: dark)` and `[data-theme]`.

Severity and status are never color-only: each has an icon and a text label.

### Typography
| Role | Family | Notes |
|---|---|---|
| UI and body | IBM Plex Sans | Weights 400, 500, 600 |
| Code, IDs, evidence, numbers in tables | JetBrains Mono | Tabular figures |

| Step | Size / line height | Use |
|---|---|---|
| `text-xs` | 12 / 16 | Table meta, chips |
| `text-sm` | 13 / 20 | Table cells, default compact body |
| `text-base` | 14 / 22 | Comfortable body, forms |
| `text-md` | 16 / 24 | Pane titles |
| `text-lg` | 20 / 28 | Page titles |
| `text-xl` | 26 / 34 | Dashboard figures only |
Line length for prose panes: under 80 characters. No all-caps labels; no tracked-out eyebrow text. Use weight and size for hierarchy.

### Spacing, shape, elevation, motion
- Spacing scale (px): 2, 4, 8, 12, 16, 24, 32, 48. Table row height: 32 compact, 40 comfortable.
- Radius: 2 for chips and badges, 4 for controls, 8 for floating layers (dialogs, popovers). Docked panes have square corners.
- Elevation: none for docked panes; floating layers use a single shadow token `--shadow-float: 0 8px 24px rgb(15 22 29 / 0.18)`.
- Motion: 120 ms ease-out for drawer open/close and expand/collapse; no entrance animations on page load; no hover animations on rows. Respect `prefers-reduced-motion` (disable all transitions).
- Focus: 2 px `--accent` ring with 2 px offset on every interactive element.

## 3. Layout and navigation

```
+------+--------------------------------------------------------------+
| Rail | Top bar: project switcher | search (Ctrl+K) | run status | user |
|      +--------------------------------------------------------------+
|      | Page header: title, status, primary action                    |
|      +----------------------+---------------------------------------+
|      | Main pane (table /   | Inspector (right docked, resizable,   |
|      | canvas)              | evidence viewer / details / comments) |
+------+----------------------+---------------------------------------+
```
- **Rail (56 px collapsed, 232 px expanded):** Projects, Models, Threats, Coverage, Runs, Vulnerability Context (feature-flagged), IT Estate (feature-flagged), Reports, Settings, Audit.
- **Project scope:** inside a project, a secondary tab bar: Overview, Inputs, Model, Gate, Threats, Coverage, Versions, Reports.
- **Panes** are resizable, remember width per user, and can collapse. The inspector is a docked pane, not a modal.
- **Breakpoints:** desktop first (1280+ target). 1024 to 1279: inspector overlays. Below 1024: read-only register, approvals and comments only.

## 4. Component inventory

Build every component in `frontend/src/components/` with Storybook-style example pages or Vitest render tests and axe checks.

| Group | Components |
|---|---|
| Shell | `AppShell`, `NavRail`, `TopBar`, `ProjectSwitcher`, `CommandPalette`, `Breadcrumbs`, `PageHeader`, `Tabs`, `SplitPane`, `InspectorPanel` |
| Data | `DataTable` (virtualized, column chooser, resize, sticky header, row selection, saved views, filter bar, bulk action bar), `FilterChip`, `SearchInput`, `Pagination` (server mode), `KeyValueList`, `Timeline`, `DiffView` |
| Trust | `ProvenanceGlyph`, `ConfidenceMeter`, `EvidenceChip`, `EvidenceViewer` (code via Monaco with highlighted ranges; diagram view with highlighted element; document passage view), `AssumptionTag`, `UnknownPattern` |
| Risk | `SeverityBadge`, `StateBadge`, `VerificationBadge` (Verified, Plausible, Needs information), `TierBadge` (Act now, Fix soon, Track, Deprioritized), `RiskMatrix`, `CoverageMatrix` |
| Graph | `GraphCanvas` (React Flow, trust-boundary groups, minimap, filter by layer and confidence, node inspector), `PathView` (ordered attack path or data path) |
| Workflow | `Wizard`, `Stepper`, `RunTimeline` (stage list with counts, tokens, warnings), `ReviewQueue` (list rows with approve, edit, reject, unknown), `GapQuestionForm`, `CommentThread`, `AssignMenu` |
| Inputs | `FileDropzone`, `RepoSourceForm`, `TextField`, `Select`, `MultiSelect`, `Combobox`, `Switch`, `Checkbox`, `RadioGroup`, `Slider` (budgets), `DatePicker`, `RichTextLite` (Markdown, sanitized) |
| Feedback | `Toast`, `Banner` (info, warn, danger), `Dialog`, `ConfirmDialog` (with required reason field for destructive and sign-off actions), `EmptyState`, `Skeleton`, `ProgressBar`, `Spinner`, `Tooltip`, `Popover`, `Kbd` |
| Reports | `ReportPreview`, `ExportMenu` |

### Component contracts that matter
- **ProvenanceGlyph** props: `source`, `confidence` (0 to 1), `status`. Renders shape, fill and hatch for unknown. Tooltip text: "Deterministic, high confidence" and so on. Always accompanied by an accessible name.
- **EvidenceChip** props: `kind`, `ref`, `range`. Click opens `EvidenceViewer` in the inspector. Shows `file:line-line` or `diagram element` or `document p.N`.
- **DataTable** must support: 5,000 rows virtualized, server-side sort and filter for larger sets, keyboard navigation (arrows, space to select, enter to open), column visibility and order persisted per user, CSV export of current view, bulk actions with confirmation counts.
- **ConfirmDialog** for any state change that affects risk (accept risk, downgrade, reject with reason, delete) requires a reason text and shows what will change.
- **Banner** types used by the product: `unconfirmed-model`, `rules-only-mode`, `budget-exceeded`, `stale-snapshot`, `no-architectural-context`.

## 5. Interaction patterns
- **Review is keyboard-first.** In queues: `j`/`k` move, `a` accept or confirm, `r` reject, `u` mark unknown, `e` edit, `c` comment, `Enter` open evidence, `?` shortcuts. Every action has a visible button as well.
- **Command palette (Ctrl or Cmd + K):** jump to project, threat by id or title, run command (start run, export, new project), search facts.
- **Saved views:** filters plus columns, shareable by link, per user and shared per project.
- **Optimistic updates** for state changes with rollback and toast on failure.
- **Long operations** (runs, imports, exports) show in a global run tray and the `RunTimeline`; navigating away never cancels them.
- **Autosave** on forms that edit models; explicit save for settings.
- **Undo** for bulk confirm and bulk state changes (10 minutes).
- **Everything linkable:** every threat, fact, finding and run has a stable URL.

## 6. States every screen must implement
| State | Pattern |
|---|---|
| Loading | Skeleton matching the final layout; no spinners over empty panes |
| Empty | One sentence on what belongs here and one primary action ("Add a repository", "Import findings") |
| Error | What failed, why if known, how to fix, retry action. No apology language |
| Permission denied | Explain which role is needed and who can grant it |
| Partial data | Banner naming what is missing (for example "3 layers not assessed") |
| Stale | Banner when the model has a newer version than the view, with refresh action |
| Offline or LLM unavailable | Banner with the capability loss (rules-only mode) |

## 7. Copy rules
- Sentence case. Buttons name the action: "Confirm fact", "Start run", "Sign off downgrade", not "Submit".
- The same action keeps its name through the flow: "Confirm" button, "Confirmed" toast and status.
- Name things as users do: "Threat", "Evidence", "Not assessed", "Unconfirmed model". Avoid internal words (extractor ids, stage codes) except in the run detail view.
- Never show a number without its unit or basis ("Coverage: 6 of 9 layers assessed").
- Error format: `<what happened>. <what to do>.`

## 8. Accessibility (NFR-9)
- WCAG 2.2 AA: contrast 4.5:1 for text, 3:1 for UI components and glyph shapes; target size at least 24 by 24 px; visible focus; no keyboard traps; drag operations have keyboard alternatives.
- Landmarks, headings in order, table semantics (`th scope`), live regions for toasts and run status.
- Glyphs, severity and state are never color-only.
- Automated: axe-core in component tests and Playwright; manual keyboard pass per screen before a step is "done".

## 9. Data visualization rules
- Coverage matrix: rows = nine layers, columns = evidence count, threat count, highest risk, assessment status. Not assessed is the hatch pattern with the label.
- Risk matrix: 5 by 5 likelihood by impact with counts; click filters the table.
- Charts use the same tokens; always include a table or text alternative.
- Graph canvas: nodes colored by type only through an icon and border style; confidence shown by the glyph; edges dashed when unconfirmed; trust boundaries as labeled groups.

## 10. Implementation notes for the builder
- Tokens live in `frontend/src/design/tokens.css`; Tailwind theme reads them via `var(--token)`. No raw hex in components.
- Build the design system and the shell first (Build Plan step F1), then screens.
- Provide a `/design` route (dev only) that renders all components and states for visual and accessibility checks.
