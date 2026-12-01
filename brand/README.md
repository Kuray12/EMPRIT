# EMPRIT brand assets

**Source of truth:** `brand/source/emprit-logo-official.png` (official artwork: bird emblem, EMPRIT
wordmark with cyan "E", tagline, on graphite). Do not edit derived files by hand.

## Regenerating assets

```bash
python brand/build_assets.py      # requires Pillow
```

The script keys out the artwork's background (including its grain), keeps dark areas *inside* the
emblem (the eye mask) opaque, crops each element and never changes proportions. Outputs:

| File | Use |
| --- | --- |
| `frontend/public/brand/emprit-emblem.png` | Sidebar (expanded/collapsed), sign-in gate, loading indicator |
| `frontend/public/brand/emprit-wordmark.png` | Sidebar, sign-in top bar |
| `frontend/public/brand/emprit-logo-full.png` | Full logo (emblem + wordmark + tagline), reports |
| `frontend/public/brand/emprit-emblem-mono-light.png` / `-mono-dark.png` | Monochrome variants |
| `frontend/public/favicon-32.png`, `apple-touch-icon.png`, `icon-512.png` | Browser / application icons (emblem on graphite) |

React components: `frontend/src/components/Brand.tsx` (`Emblem`, `Wordmark`, `LogoHorizontal`, `EmblemLoader`).

## Usage rules

- The emblem is white/silver and is designed for a graphite ground. Surfaces that carry the logo
  (sidebar, sign-in gate) use the `.force-dark` palette in both themes; do not place the colour
  emblem on white — use `emprit-emblem-mono-dark.png` there.
- Scale by height only; never stretch, recolour or add effects.
- A vector (SVG) master would allow crisper large renderings and print; request one from the designer
  when available and swap it into `build_assets.py`.

## Colour tokens

| Token | Hex | Use |
| --- | --- | --- |
| Deep graphite | `#0B1118` | App background |
| Dark surface | `#111923` | Panels, sidebar |
| Elevated surface | `#17222E` | Menus, inputs on surface |
| Border | `#263443` | Dividers, panel borders |
| Primary text | `#EAF0F6` | |
| Secondary text | `#93A4B5` | |
| EMPRIT cyan | `#35C8E8` | Primary action, focus, active nav, logo accent |
| Muted cyan | `#1C829D` | Secondary accent |
