# Design language: Sky Guard

Every page of the approval UI uses this design language: the same tokens,
components and mascot, and no page-specific colours or one-off components.
A pull request that adds or changes a page includes screenshots of it (see
[Screenshots](#screenshots)).

The reference pages in [`design/reference/`](design/reference/) are
standalone HTML files that implement everything below. They are the visual
target for the approval UI (#33), not code the broker serves.

![Approve page on a phone, light](design/mockups/approve-iphone-light.png)

## Principles

- **The decision comes first.** The fingerprint, the access line, the
  read-only or can-modify badge and the Approve / Deny buttons are the most
  prominent things on the approve page. Approve and Deny have the same size;
  neither looks pre-chosen.
- **Colourful but calm.** One colour family (cobalt) with one accent
  (sunflower) used sparingly: the mascot's plume and keyhole, live indicators.
  The accent never carries text.
- **Phone first, any shape.** The owner approves on a phone, including a
  foldable used folded or unfolded, in either orientation. Desktop works too.
- **Nothing external.** The broker's content security policy allows no
  external fonts, stylesheets, scripts or images: system fonts, CSS from the
  broker, the mascot as inline SVG.

## Tokens

| Token | Light | Dark | Use |
|---|---|---|---|
| `--ground` | `#F3F6FD` | `#0B1530` | Page background |
| `--surface` | `#FFFFFF` | `#142348` | Cards, header, decision panel |
| `--ink` | `#0F1E3D` | `#EAF0FF` | Body text |
| `--muted` | `#4A5A7C` | `#A5B4D8` | Labels, secondary text |
| `--line` | `#DDE5F5` | `#22346A` | Borders, dividers |
| `--primary` | `#2557D6` | `#8FB0FF` | Approve button, fingerprint frame, links |
| `--on-primary` | `#FFFFFF` | `#0B1530` | Text on `--primary` |
| `--soft` | `#E3EBFC` | `#1B2D5C` | Chips, segmented control track, read-only badge |
| `--soft-ink` | `#1D45AB` | `#C9D7FF` | Text on `--soft` |
| `--raised` | `#FFFFFF` | `#2B4180` | Selected segment's fill, lifted above its `--soft` track; its `--primary` border carries the 3:1 |
| `--accent` | `#F5B800` | `#F5B800` | Mascot plume and keyhole, live dot; never text |
| `--accent-edge` | `#9A6B00` | `#F5B800` | Edge of the live dot, so it keeps 3:1 against a light card |
| `--warn-bg` / `--warn-ink` / `--warn-line` | `#FFF1D6` / `#7A3300` / `#C25100` | `#3A2306` / `#FFD08A` / `#E08A2C` | "Can modify" badge; the grants page's warning that audit log entries are waiting |
| `--deny` | `#B42318` | `#FF8A80` | Deny and Revoke buttons; a sensitive GitHub permission and its note |
| `--fp-bg` | `#F7F9FF` | `#101D40` | Fingerprint box |

Dark mode follows `prefers-color-scheme`. (The reference pages switch with a
`dark` class on `<html>` so both modes can be captured.) All text pairs meet
WCAG AA contrast in both modes.

## Type and shape

- **Fonts**: `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`; and
  `ui-monospace, SFMono-Regular, Menlo, monospace` for fingerprints, access
  lines and ids.
- **Headings**: bold, `letter-spacing: -0.025em`; page title 29 px (21–23 px on
  short screens).
- **Labels**: 12 px, bold, uppercase, `letter-spacing: 0.06em`, `--muted`.
- **Radii**: cards 18 px, buttons 14 px, chips and pills fully rounded.
- **Borders**: 1 px `--line`; almost no shadows (only the selected segment).
- **Touch targets**: at least 44 px high.

## Components

- **Header**: mascot (38 px) and the `warden` wordmark; navigation (Pending,
  Active grants, History, Automatic approvals, Enroll a passkey) inline from 720 px, behind a menu
  button below. Its two `<nav>` landmarks have different labels, "Main" and
  "Main menu".
- **Status chip**: pill on `--soft`, an icon and short text ("Pending ·
  expires in 9 min", "Approved").
- **Card**: `--surface`, label / value fields.
- **Badges**: read-only (lock icon, `--soft` with a `--primary` border) and
  can modify (warning icon, `--warn-*`), always with text, never colour alone.
- **Repository count notice** (`.notice-count`): a pill on `--soft` / `--soft-ink`,
  without border or icon, saying how many repositories a GitHub token request
  covers. It informs and is never a warning: the one orange badge stays the push
  warning.
- **Also live** (`.also-live`): a panel on `--soft`, without icon, listing the agent's
  other grants on a GitHub token request's repositories, which approving leaves as they
  are: repositories, permissions (extras and sensitive ones marked as below) and the end's
  date and time, all in `--soft-ink`. It informs and is never a warning, and nothing in it
  acts on those grants.
- **Extra GitHub permissions** (`code.perm`): the permissions a token request or
  grant holds beyond the owner's default are marked in the permission list, never
  by colour alone. A read extra (`.extra-read`) has a dotted underline, a write
  extra (`.extra-write`) is bold with a solid underline, and the count ("N beyond
  the default") follows the list. A sensitive permission (`.sensitive`) is in
  `--deny`, bold, with a double underline, and wins over the read and write marks.
  The sensitive note (`.sensitive-note`) under the list has a 1.5 px `--deny`
  frame, a warning icon and the heading "Sensitive permissions", then one fixed
  line for each: the permission and what it can do. It uses no new colour.
- **Repository headline** (`.repos.headline`): the single repository of a GitHub token
  request, at 17 px / 600 like the agent's name; several repositories are a list.
- **Fingerprint box**: dashed 2 px `--primary` frame, with the fingerprint's
  five words in monospace and bold, and under them its hex form in small `--muted`
  text, for an agent or an older CLI that shows only hex. The words wrap only at
  their hyphens, and take at most three lines.
- **Fingerprint elsewhere** (pending cards, grants, history): the words, then the
  hex. The words wrap only at their hyphens.
- **Grant duration** uses a fieldset with a legend, an editable text field
  initialized to the agent's request and three preset buttons for 15 minutes,
  1 day and 30 days. The current preset uses `aria-pressed` and a 2 px
  `--primary` border with 3:1 contrast against its track and fill.
- **Buttons**: Approve filled `--primary`; Deny and Revoke with a 2 px
  `--deny` outline and `--deny` text; secondary actions with a 2 px `--line`
  outline.
- **Pending card**: a card per request with the agent (a heading, for moving between
  cards with a screen reader), the access (and its badge), the goal, any stated session
  and link, then fingerprint,
  asked window and expiry in `--muted`. Approve… and Deny fill the bottom side by
  side, the same size at every width. A card that ends keeps its place and size,
  dimmed no further than its text keeps 4.5:1, with its buttons disabled.
- **Stated session and link**: what the agent says about itself. Always worded as
  stated by the agent, never as checked. A link is `--primary` text at least 44 px
  high, showing its real host, in the details and never beside Approve. It is the one
  way a page points away from warden, and opens in a new tab. The release approval
  page adds one more, to GitHub's comparison of the commit with the previous release,
  worded the same way and placed in the details.
- **Release facts**: the commit, the changelog section and the steps are read from
  GitHub by the broker and labelled so. The changelog is a `<pre>` that wraps and
  scrolls inside the card, with every character escaped; control, direction-changing
  and invisible characters (zero-width, soft hyphen, line and paragraph separators,
  tag characters) other than the line feed and the tab are written out as `\u{..}`.
  A section cut at 16 KiB says so. The release steps note that the grant can
  end early when its last step is done. On the
  grants page a release card lists its steps as "used" or "not yet": a step is used
  once warden has started it, even if it then failed, and the card points to the
  audit log for the result of each.
- **Live indicator**: `--accent` dot with a 2 px `--accent-edge` ring, plus
  `--soft-ink` text ("1 session open"). Under it, the live area of a grant
  card lists what is open, across the card below a `--line` divider.

## Mascot

A small knight in a round helmet: brave, not scary. [`design/mascot.svg`](design/mascot.svg)
is the master. Helmet and body in `--primary` cobalt, visor in ink, plume and
keyhole badge in `--accent`. It appears at 38 px in the header and at about
160 px on finished and empty states (approved, denied, nothing to approve). It
is inlined in the page (no image request), carries `aria-hidden="true"` where
it is decoration, and never animates in a way that delays the decision
(respect `prefers-reduced-motion`).

<img src="design/mascot.svg" alt="The warden mascot" width="120">

## Layout

| Screen | Approve page layout |
|---|---|
| Under 600 px wide (phones, a folded foldable in portrait) | One column. The decision panel (grant window, Approve, Deny) is pinned to the bottom, so it is always reachable; the details scroll above it. |
| 600 px wide and up (an unfolded foldable, tablets, desktop, a folded foldable in landscape) | Two columns: details on the left; fingerprint and decision panel on the right. The 64 px gap between them falls on the hinge of an unfolded foldable. |
| 1000 px wide and up | Approve and Deny side by side. |
| Up to 700 px tall | Compact spacing and type. On short two-column screens, Approve and Deny sit side by side. |

The page uses `viewport-fit=cover` and pads with `env(safe-area-inset-*)`.
Agent-controlled text (goals, agent names, session labels) wraps and stays in `<bdi>`; it
never pushes the fingerprint or the buttons off screen. Lists such as
Pending and Active grants are cards on a phone, not wide tables.

### Foldables

Foldable phones such as the iPhone Duo are first-class targets. Its CSS
viewport is not published; the sizes below assume a 3× scale from its panel resolutions
(outer 1398 × 2034, inner 2670 × 1878) and must be checked on the device:

| State | Viewport (CSS px) |
|---|---|
| Folded, portrait | 466 × 678 |
| Folded, landscape | 678 × 466 |
| Unfolded, portrait | 626 × 890 |
| Unfolded, landscape | 890 × 626 |

| Folded, portrait | Folded, landscape |
|---|---|
| ![](design/mockups/approve-duo-closed-portrait.png) | ![](design/mockups/approve-duo-closed-landscape.png) |

| Unfolded, portrait | Unfolded, landscape |
|---|---|
| ![](design/mockups/approve-duo-open-portrait.png) | ![](design/mockups/approve-duo-open-landscape.png) |

## Screenshots

A pull request that adds or changes a page of the approval UI includes
screenshots of every page it touches at these sizes, in light and dark:

- Small phone: 320 × 568 (no horizontal scroll)
- Phone: 390 × 844
- Foldable: 466 × 678, 678 × 466, 626 × 890, 890 × 626
- Desktop: 1280 × 800

Other examples: [approve, dark](design/mockups/approve-iphone-dark.png),
[approve, desktop dark](design/mockups/approve-desktop-dark.png),
[approved](design/mockups/approved-iphone-light.png),
[approved, folded landscape dark](design/mockups/approved-duo-closed-landscape-dark.png),
[active grants](design/mockups/grants-iphone-light.png),
[active grants, desktop dark](design/mockups/grants-desktop-dark.png).
