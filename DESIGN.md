---
name: Tessera
description: A passkey-only identity provider as a dark mosaic console; a passkey is half of a broken Roman token.
colors:
  ground: "#0b0d0e"
  panel: "#121516"
  panel-inset: "#0f1213"
  hover-surface: "#181c1d"
  hairline: "#232829"
  control-border: "#6a7370"
  ink: "#e9ece8"
  muted: "#8a918d"
  verde: "#4f9a76"
  verde-hover: "#62b08a"
  verde-ink: "#06110b"
  verde-tint: "#12251c"
  verde-line: "#24493a"
  danger: "#e06a5a"
  danger-tint: "#2a1613"
  danger-line: "#5a2a23"
  ochre: "#c58f2a"
  pompeii: "#9b3b2b"
  selection-tint: "#1f3d2f"
typography:
  display:
    fontFamily: "Hanken Grotesk, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
    fontSize: "1.875rem"
    fontWeight: 600
    lineHeight: 1.12
    letterSpacing: "-0.02em"
  headline:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  title:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 600
    letterSpacing: "-0.01em"
  body:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.55
  display-mobile:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "1.625rem"
    fontWeight: 600
    lineHeight: 1.12
    letterSpacing: "-0.02em"
  small:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.55
  label:
    fontFamily: "Hanken Grotesk, system-ui, sans-serif"
    fontSize: "0.8125rem"
    fontWeight: 500
  data:
    fontFamily: "JetBrains Mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.75rem"
    fontWeight: 400
    lineHeight: 1.5
rounded:
  tag: "4px"
  checkbox: "5px"
  control: "8px"
  card: "12px"
  scrollbar-thumb: "10px"
spacing:
  s1: "4px"
  s2: "8px"
  s3: "12px"
  s4: "16px"
  s5: "24px"
  s6: "32px"
  s7: "48px"
components:
  button-primary:
    backgroundColor: "{colors.verde}"
    textColor: "{colors.verde-ink}"
    rounded: "{rounded.control}"
    height: "40px"
    padding: "0 16px"
  button-primary-hover:
    backgroundColor: "{colors.verde-hover}"
  button-primary-lg:
    height: "52px"
  button-secondary:
    backgroundColor: "transparent"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    height: "40px"
    padding: "0 16px"
  button-secondary-hover:
    backgroundColor: "{colors.hover-surface}"
  button-danger:
    textColor: "{colors.danger}"
    rounded: "{rounded.control}"
  button-danger-hover:
    backgroundColor: "{colors.danger-tint}"
  button-quiet:
    textColor: "{colors.muted}"
    height: "32px"
    padding: "0 8px"
  card:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    rounded: "{rounded.card}"
    padding: "24px"
  data-panel:
    backgroundColor: "{colors.panel-inset}"
    padding: "18px 28px"
  input:
    backgroundColor: "{colors.panel-inset}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    height: "40px"
    padding: "0 12px"
  notice:
    backgroundColor: "{colors.verde-tint}"
    rounded: "{rounded.control}"
    padding: "12px 16px"
  alert:
    backgroundColor: "{colors.danger-tint}"
    textColor: "{colors.danger}"
    rounded: "{rounded.control}"
    padding: "12px 16px"
  tag:
    textColor: "{colors.ink}"
    rounded: "{rounded.tag}"
---

# Design System: Tessera ID

## Overview

**Creative North Star: "The Broken Token"**

A Roman tessera was a token split in two and shown as proof of identity. A passkey is the member's half; the sign-in page shows the whole token and asks them to show theirs. The system is a dark console: near-black ground, quiet panels separated by hairlines, one action colour, and a small mosaic mark that is the only place warm Roman colour appears.

Density is calm. The member surface is a single centered column with one job per screen; the admin surface is the same language, wider and denser (hairline tables, mono data, no nested cards). Type is a humanist grotesque for words and a monospace strictly for data. Depth comes from tonal steps between ground, panel and inset panel, not from glow or gradient.

**Key Characteristics:**
- Dark only (`color-scheme: dark`); one action colour (verde) on a near-black ink.
- Roman colours (ochre, marble, pompeii, deep verde tile) live only inside the mosaic token.
- Mono is for data: hosts, ids, scopes, dates, secrets, URLs.
- Hairline separation, tonal panels, no gradients, no glow, no inline styles.
- All fonts self-hosted (CSP is `default-src 'self'`).

## Colors

A near-black green-neutral ground with one cool-green action colour; warm Roman hues are reserved for the mark.

### Primary
- **Verde Action** (`#4f9a76`): the single action colour. Primary buttons, focus rings, caret, checked checkbox, active admin sub-nav underline, hover accent on links (`verde-hover` `#62b08a`). Text on it is **Verde Ink** (`#06110b`).
- **Verde Tint / Line** (`#12251c` / `#24493a`): background and border of success notices only.

### Secondary
- **Signal Coral** (`#e06a5a`): danger text and outline on dark (alerts, destructive buttons, danger zone); tinted backgrounds `#2a1613`, border `#5a2a23`.

### Neutral
- **Console Ground** (`#0b0d0e`): page background and scrollbar track.
- **Panel** (`#121516`): cards, table wrappers, active sub-nav tab.
- **Inset Panel** (`#0f1213`): inputs, the data panel, tables inside cards, pressed state.
- **Hover Surface** (`#181c1d`): row, card and ghost-button hover.
- **Hairline** (`#232829`): card borders, table rules, dividers.
- **Control Border** (`#6a7370`): input, checkbox and button outlines (3:1 on panels), scrollbar thumb.
- **Selection Tint** (`#1f3d2f`): `::selection` background, with ink text.
- **Ink** (`#e9ece8`): primary text. **Muted** (`#8a918d`): labels, leads, secondary links, placeholders.

### Mosaic (inside the mark only)
- **Ochre** (`#c58f2a`) and **Pompeii** (`#9b3b2b`) as token edges; marble (`#d9d5ca`) left body and deep verde tile (`#3f6a55`) right body. These four live in `public/logo*.svg` and `src/logo.ts`; only ochre and pompeii are also declared as CSS custom properties, and neither is used by any UI element.

### Named Rules
**The One Action Rule.** Verde is the only colour that means "do this". If a second coloured element competes with the primary button, it is wrong.
**The Mark-Only Warmth Rule.** Ochre, marble and pompeii never colour UI chrome, text, borders or illustrations; they appear in the token and nowhere else.
**The Tokens-In-One-Place Rule.** Colour, radius, spacing and font values are declared once in `:root` of `public/app.css`; components reference them.

## Typography

**Display / Body Font:** Hanken Grotesk (400, 500, 600; fallback system-ui, Segoe UI, Roboto)
**Data Font:** JetBrains Mono (400 only; fallback ui-monospace stack)

**Character:** Hanken is friendly and plain, tight at heading sizes; the monospace marks "this is a literal value you could copy". Body text uses tabular numerals throughout.

### Hierarchy
- **Display** (600, 1.875rem, 1.12, -0.02em): the card heading on sign-in, link and secret pages ("Show your half.").
- **Display, mobile** (600, 1.625rem, 1.12, -0.02em): the same heading under 600px.
- **Headline** (600, 1.5rem, 1.2, -0.02em): page h1 on account and admin.
- **Title** (600, 1.0625rem, -0.01em): h2 section headings and "Create user" style form headings.
- **Body** (400, 15px, 1.55): all running text; leads are Muted.
- **Small** (400, 0.875rem, 1.55): secondary text step: top nav links, band line, quiet buttons, `.check` labels, notices and alerts, table cells, field labels.
- **Label** (500, 0.8125rem, Muted): table headers, field labels, data-panel keys, helper text; sentence case.
- **Data** (mono 400, 0.75rem to 0.8125rem): host in the top row, ids, scopes, dates, URIs, secrets, textarea contents.
- **Stat** (600, 2rem, 1.1): overview counts.

### Named Rules
**The Mono-For-Data Rule.** Monospace is only for literal values (hosts, ids, scopes, dates, URLs, secrets, code). Never for headings, buttons, nav or decoration.
**The Self-Hosted Rule.** Fonts ship as woff2 in `public/fonts/` with their OFL licences; no remote font host.

## Layout

Single column, centered. `.shell` is 508px max (a 460px content column plus 24px padding each side) for sign-in, link, error and secret pages, vertically centered with `margin: auto`. `.shell.wide` is 1008px max (960px content) for account and admin, top-aligned. Spacing scale is 4, 8, 12, 16, 24, 32, 48; card body padding is 24px 28px 28px, bands and data panel use 28px side padding. Top row: 28px-tall mini mark and "Tessera" left, host in mono right (signed-in: user name, "Your passkeys", "Admin", quiet "Sign out").

Stats use `repeat(auto-fit, minmax(180px, 1fr))` at 16px gap; forms are a 12px-gap stack capped at 520px.

Responsive: breakpoints 600px and 420px. At 600px padding drops to 16px, the header becomes two rows (mark + sign-out, then links), and tables become label-above-value lists via `data-label`. At 420px the data panel stacks label above value. No horizontal scroll at 360px.

## Elevation & Depth

Tonal layering. Ground, panel, inset panel and hover surface are the four depth steps, separated by 1px hairlines. The only shadow is a soft ambient drop under the narrow member card (`box-shadow: 0 30px 70px -40px #000`), removed on wide admin cards, which are flat. No glow, no gradient, no hard offset shadows.

### Named Rules
**The Tonal Depth Rule.** Raise a surface by stepping its tone and adding a hairline, not by adding shadow. The single ambient card drop is the ceiling.
**The No Nested Cards Rule.** A card never contains another card; inner groupings use the inset panel, a hairline, or a table wrapper.

## Shapes

Soft-square. Controls, notices and inner table wrappers have 8px corners; cards and outer table wrappers 12px; checkboxes 5px; scope tags 4px; the custom scrollbar thumb is fully rounded (10px) with a 2px ground-coloured inset, and text selection uses Selection Tint. Focus outlines are 2px verde with 3px offset. The mosaic mark is built of 10px tiles with 1.5px corner radius on a 12px grid and splits into a left half (`.tl`) and right half (`.tr`) with a crack between them.

## Components

### Buttons
- **Shape:** 8px radius, 40px min height, 16px side padding, weight 500; `btn-lg` is 52px at weight 600; `btn-block` is full width.
- **Primary:** verde fill, verde-ink text, weight 600. Hover lightens to verde-hover; active dims brightness to 0.92.
- **Secondary (default):** transparent with a control-border outline, ink text; hover fills with hover surface and brightens the border to muted.
- **Danger:** transparent, coral text, `danger-line` border; hover fills danger tint and border goes coral.
- **Quiet:** text-only, muted, 32px high; hover turns ink with underline. Used for sign-out and low-weight actions.
- **States:** every button has hover, active, focus-visible (2px verde, 3px offset), disabled (0.5 opacity, not-allowed) and `busy` (14px spinner before the label).

### Cards / Containers
- 12px radius, panel fill, 1px hairline, 24px padding; `flush` variant removes padding for the band + body + data-panel stack. Link cards (`a.card`) take hover surface and control-border on hover.

### Inputs / Fields
- Inset panel fill, control-border outline, 8px radius, 40px high, 12px side padding. Hover brightens border to muted; focus-visible outlines verde and turns the border verde. Textareas use mono 0.8125rem. Readonly text is Muted; secrets use mono with `user-select: all`.
- Checkbox is custom: 18px, 5px radius, verde fill when checked, tick drawn with `clip-path` (data: images are blocked by CSP). Label is `.check`, muted, turns ink on hover.
- Labels sit above fields (`.field`, label style, 4px gap).

### Notices
- Success notice: verde tint fill, verde line border, ink text. Error alert: danger tint fill, coral text and border. Both 8px radius, 12px 16px padding.

### Tables
- Hairline rows, no zebra; header in Label style, 12px 16px cell padding, row hover to hover surface, mono for ids/dates. Wrapper has hairline border and radius; inside a card the wrapper uses the inset fill and 8px radius.

### Navigation
- Top nav: muted links, ink on hover and `aria-current`. Admin sub-nav: pill links (8px radius), active tab takes panel fill with a 2px verde inset underline, over a hairline rule.

### Data panel
- Inset-fill block at the bottom of the sign-in card: a two-column grid (96px keys in Label, values in mono), separated from the body by a hairline. Scopes render as `tag` chips (4px radius, hairline border). Rows: Application, Returns to, Shares, Protection.

### Mosaic token (signature)
- Inline SVG generated by `scripts/gen-logo.mjs` into `src/logo.ts` (`LOGO_SVG`, `LOGO_MINI_SVG`); do not hand-edit. The mark appears once per screen: the mini token at 28px next to "Tessera" in the top row (also the favicon); cards carry no token (owner decision 2026-12-03, the doubled mark felt redundant). `LOGO_SVG` (full token) stays available for larger contexts such as docs. After a successful passkey ceremony `passkey.js` adds `joined` to the top-row mark and its `.tr` half translates 8px left (one tile step plus the split) over 420ms (`cubic-bezier(0.16, 1, 0.3, 1)`), then navigates after 460ms. Under `prefers-reduced-motion` there is no movement and navigation is immediate.

### Motion
- Transitions are 0.12s to 0.15s on colour, border and background; the one expressive move is the token join. A global `prefers-reduced-motion` rule disables transitions and animations.

## Do's and Don'ts

### Do:
- **Do** reference `:root` tokens in `public/app.css`; add a token before adding a literal.
- **Do** use verde for exactly one primary action per view.
- **Do** put literal values (hosts, ids, scopes, dates, secrets, URIs) in JetBrains Mono, and everything else in Hanken Grotesk.
- **Do** give every interactive element hover, focus-visible (2px verde, 3px offset), active and disabled states.
- **Do** keep copy plain and passkey-only; show which app asks and what it receives before the button.
- **Do** keep pages free of inline styles and inline scripts; shapes that need images use inline SVG or `clip-path`.

### Don't:
- **Don't** use the Roman colours outside the mosaic token.
- **Don't** use gradients, glow, gradient text or hard offset shadows.
- **Don't** nest cards, or add a second action colour.
- **Don't** load fonts, scripts or images from another origin.
- **Don't** rebuild the generic centered white login card with a blue button.
- **Don't** hand-edit `public/logo*.svg`, `public/favicon.svg` or `src/logo.ts`; regenerate with `node scripts/gen-logo.mjs`.
