# Baochip Dabao (`v3c`) Snap-Fit Case for `hwca`

Parametric, support-free, tool-free snap-fit 3D-printable enclosure designed directly against the official [`baochip/dabao`](https://github.com/baochip/dabao) `dabao_v3c.step` model (`0.000 mm³` interference verified via FreeCAD 3D boolean check).

## Features
- **Exterior dimensions:** `26.0 × 45.0 × 11.7 mm` (~8.0 cm³ / ~10 g total filament).
- **Bare-board fit:** Drops straight onto 4 integral M2 locating pins (`H1`–`H4`, `Ø1.88 mm` into `Ø2.20 mm` PCB holes), supported along both flat edges plus solid pedestals directly under `BOOT` and `RESET` (zero PCB flex), and trapped vertically by 4 solid `Ø2.80 mm` lid hold-down posts.
- **Tool-free snap-fit clamshell:** 4 perimeter 45°-ramped snap beads on the lid skirts flex the bottom tray's `41.5 mm` long XY walls (zero Z-layer delamination tension) and click into matching inner-wall detent grooves. Includes a subtle back-seam thumbnail pry notch.
- **Compliant flexure buttons (`BOOT` & `RESET`):** `0.80 mm` cantilever arms with flush tactile dimples and chamfered plungers hovering `0.35 mm` above each `TS-1187A` switch (~100 gf flex in PLA / ~65 gf in PETG + crisp switch click, zero accidental pre-load even on thick-spec FR4).
- **Universal USB-C port:** Front wall sits `0.315 mm` proud of the USB-C shell mouth with a `0.35 mm` chamfer flush to the metal lip and `0.305+ mm` shell clearance so thick USB-C cable overmolds click completely home.
- **Flush under-chassis Velcro / zip-tie tunnel:** `13.4 × 2.0 mm` beveled pass-through channel under the PCB belly (fits a 12 mm Velcro One-Wrap strap or 1–2 standard zip-ties; 45° ceiling bevels shrink the bridge to `12.2 mm`).
- **Debossed top labels:** `HWCA`, `BOOT`, and `RST` recessed `0.40 mm` into the top face (printed face-down on the build plate).

## Files
- [`build_case.py`](./build_case.py) — Parametric FreeCAD generator (supports optional `DABAO_STEP=...` collision verification and `RENDER_DIR=...` preview rendering).
- [`dabao-hwca-plate.stl`](./dabao-hwca-plate.stl) — Both parts pre-oriented side-by-side ready to drop onto PrusaSlicer.
- [`dabao-hwca-bottom.stl`](./dabao-hwca-bottom.stl) — Bottom tray only (prints flat on base).
- [`dabao-hwca-lid.stl`](./dabao-hwca-lid.stl) — Top lid only (pre-flipped face-down so top labels sit on the build plate).
- [`dabao-hwca-case.step`](./dabao-hwca-case.step) — Assembled CAD STEP model (for remixing in FreeCAD/Fusion/Onshape).

## Print Settings (100% Support-Free)
- **Material:** PLA or PETG *(avoid carbon-fiber / ESD-conductive filament; PETG gives slightly softer flexure buttons and extra snap-fit longevity)*.
- **Nozzle / Layer height:** `0.40 mm` nozzle, **`0.20 mm` layer height** (so `0.40 mm` debossed labels = 2 layers and `0.80 mm` flexure arms = 4 layers).
- **Perimeters / Infill:** 3 perimeters (`Arachne` perimeter generator recommended for crisp `BOOT`/`HWCA`/`RST` text), 20% gyroid/rectilinear infill, **supports OFF**, brim OFF.
- **Seam:** Aligned or Rear (keeps the front USB-C face and top bevel clean).

## Regenerating Locally
```bash
flatpak run --filesystem="$PWD" --command=FreeCADCmd org.freecad.FreeCAD build_case.py
```
