# Penpot Design System Package — ZeroTrust Twin v2

This folder holds the **Penpot-native design system** for the **Architectural Porcelain (Light)** v2 frontend preview running on `http://localhost:3102` (side-by-side with the existing dark frontend on `http://localhost:3100`).

## Contents
- **`tokens.json`** — W3C DTCG design tokens (`paper`, `surface`, `ink`, `accent`, `status`, `radius`, `spacing`, `typography`).
- **`component-sheet.svg`** — Editable vector artboard containing Buttons, Status Indicators, Segmented Navigation, Check Row Card, Metric & Progress Card, Code Change Inspector, and Color Tokens.
- **`desktop-overview.svg`** — Full `1440×900` Master-Detail Overview artboard.

## Import into Penpot (2 Steps)
1. Open [design.penpot.app](https://design.penpot.app) (or your self-hosted Penpot instance) and create a new file.
2. **Import Tokens:** Open the **Design Tokens** tab → click **Import** → select `tokens.json`.
3. **Import Artboards:** Drag & drop `component-sheet.svg` and `desktop-overview.svg` directly onto the Penpot canvas — every rectangle, border, badge, and text layer stays editable as native vector layers.

## Why Separate From `services/web`
Per Founder instruction, `services/web` (`:3100`) remains untouched until you compare both versions and explicitly approve replacing it.
