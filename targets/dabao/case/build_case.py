#!/usr/bin/env python3
"""Parametric 3D-printable snap-fit enclosure for Baochip Dabao (v3c) running hwca.

Run via FreeCADCmd (Flatpak or system FreeCAD):
  flatpak run --filesystem="$PWD" --command=FreeCADCmd org.freecad.FreeCAD build_case.py

Or with optional STEP collision check and PNG preview rendering:
  DABAO_STEP=/path/to/dabao_v3c.step RENDER_DIR=/tmp/preview \\
    flatpak run --filesystem="$PWD" --filesystem=/tmp --command=FreeCADCmd org.freecad.FreeCAD build_case.py

Coordinate convention (assembled, board-centered):
  X = 0 : PCB centerline (KiCad X = 132.000 mm); PCB spans [-10.50, +10.50]
  Y = 0 : PCB center     (KiCad Y =  80.000 mm, STEP Y = -80.000 mm); PCB spans [-20.50, +20.50]
          +Y is the USB-C end; -Y is the RESET button end.
  Z = 0 : PCB bottom copper/soldermask plane; PCB top is Z = +1.60 mm.

Print orientation (100% support-free, 0.20 mm layer height, 0.40 mm nozzle, PLA or PETG):
  - dabao-hwca-bottom.stl : prints flat on base (Z_BOT_OUT on bed).
  - dabao-hwca-lid.stl    : exported ALREADY FLIPPED upside-down (top label face on bed).
"""

import math
import os
import struct
import zlib

import FreeCAD as App
import Mesh
import MeshPart
import Part

V = App.Vector

# ---------------------------------------------------------------------------
# Exact Baochip Dabao v3c geometry (extracted from baochip/dabao dabao_v3c.step)
# ---------------------------------------------------------------------------
PCB_W = 21.00
PCB_L = 41.00
PCB_T = 1.60

# Four M2 mounting holes (diameter 2.20 mm) in board-centered coordinates
MOUNT_HOLES = [
    (-6.200, +18.525),  # H1 (top-left, USB end)
    (+6.200, +18.525),  # H2 (top-right, USB end)
    (-6.200, -18.500),  # H3 (bottom-left, RESET end)
    (+6.200, -18.500),  # H4 (bottom-right, RESET end)
]

# USB-C receptacle J1 (HRO TYPE-C-31-M-12): X=[-4.445,+4.495], Y=[+14.085,+21.685], Z=[0.610,4.770]
USBC_CX = +0.025
USBC_W = 8.940
USBC_Y_TIP = 21.685
USBC_Z_TOP = 4.770

# Tactile switches (XKB TS-1187A): actuator top Z = 3.135 mm
SW_BOOT = (-4.000, +9.200)   # SW2
SW_RESET = (+0.025, -17.350)  # SW1
SW_Z_TOP = 3.135

# ---------------------------------------------------------------------------
# Parametric enclosure dimensions (mm)
# ---------------------------------------------------------------------------
PCB_XY_CLEAR = 0.25          # per-side XY clearance around PCB
X_IN = PCB_W / 2.0 + PCB_XY_CLEAR      # 10.75
Y_BACK_IN = -(PCB_L / 2.0 + PCB_XY_CLEAR)   # -20.75
Y_FRONT_IN = +(PCB_L / 2.0 + PCB_XY_CLEAR)  # +20.75

WALL_SIDE = 2.25
WALL_BACK = 2.25
WALL_FRONT = 1.25            # outer front face at +22.00 (0.315 mm past USB-C lip, chamfered flush -> universal plug fit)

X_OUT = X_IN + WALL_SIDE           # 13.00 -> 26.00 mm total width
Y_BACK_OUT = Y_BACK_IN - WALL_BACK # -23.00
Y_FRONT_OUT = Y_FRONT_IN + WALL_FRONT  # +22.25 -> 45.25 mm total length

Z_SPLIT = 5.10               # inner lid ceiling (0.33 mm above USB-C shell top 4.77 mm)
LID_ROOF = 1.80
Z_TOP_OUT = Z_SPLIT + LID_ROOF     # +6.90 mm
Z_BOT_OUT = -4.80            # total height = 11.70 mm

CORNER_R = 2.60              # exterior vertical corner radius
OUTER_BEVEL = 0.70           # 45 deg exterior top/bottom chamfer (print-friendly, comfy)

# Bottom tray internal floor & support
FLOOR_BELLY_Z = -0.45        # air relief under PCB belly
USBC_FILLET_Z = -1.00        # deeper relief under USB-C through-hole shield leg solder fillets
PIN_DIA = 1.88               # locating pin diameter for 2.20 mm M2 holes (0.32 mm FDM clearance)
PIN_H = 1.45                 # rises from Z=0.00 to Z=+1.45 (sits 0.15 mm below PCB top -> zero interference with solid lid posts)
PIN_CHAMFER = 0.30
BOSS_DIA = 3.00              # clears USB-C shield legs while supporting around M2 holes
SIDE_RAIL_W = 1.25           # flat support ledge under bare castellated side edges

# Under-chassis Velcro / zip-tie pass-through tunnel (fits 12 mm Velcro One-Wrap or 1-2 zip-ties)
STRAP_Y_MIN = -8.20
STRAP_Y_MAX = +5.20          # 13.40 mm wide full-height section
STRAP_Z_BOT = -3.40          # 1.40 mm solid retaining bridge underneath (-4.80..-3.40)
STRAP_Z_MID = -2.00          # 1.40 mm full-width vertical section
STRAP_Z_TOP = -1.40          # 0.60 mm 45-deg roof chamfer -> 12.2 mm flat bridge, 2.0 mm center height
STRAP_BEVEL = 0.45           # side entry lead-in chamfer

# USB-C port opening
USBC_SLOT_W = 9.80           # 0.43 mm clearance per side around 8.94 mm metal shell
USBC_SLOT_Z_MIN = 1.30       # cleanly clears lower lip of USB-C receptacle
USBC_CHAMFER = 0.35          # exterior lead-in chamfer flush to USB-C metal mouth

# Snap-fit joint (4 perimeter beads flexing tray's 41.5 mm long XY walls -> zero Z-layer tension)
SNAP_YS = (-10.00, +8.00)
SNAP_GROOVE_W = 7.20         # Y width of detent groove in tray wall
SNAP_BEAD_W = 6.40           # Y width of matching bead on lid skirt
SNAP_GROOVE_DEPTH = 0.50     # groove cuts from X_IN=10.75 to 11.25
SNAP_BEAD_OUT_X = 11.03      # 0.28 mm radial interference over X_IN=10.75 (crisp click in both PLA and PETG)
SNAP_Z_CENTER = 3.60         # Z center of snap bead / groove
SNAP_Z_HALF = 0.55           # 45 deg top/bottom ramps -> 1.10 mm total groove height

LID_SKIRT_CLEAR = 0.15       # XY running clearance between lid inner skirt and tray inner wall
LID_SKIRT_OUT_X = X_IN - LID_SKIRT_CLEAR   # 10.60
LID_SKIRT_T = 1.40           # X=[9.20, 10.60] -> 2.0+ mm clear of every SMD component (all |X| <= 7.20)
LID_SKIRT_Z_BOT = 2.45       # 0.85 mm clear of PCB top (Z=1.60)

# Corner PCB hold-down posts (solid Ø2.80 mm cylinders on lid underside -> 0.305 mm clear of USB-C, zero thin tubes)
HOLD_OUT_DIA = 2.80
HOLD_Z_BOT = 1.85            # 0.25 mm above nominal 1.60 mm PCB top (accommodates 1.60 ± 0.16 mm FR4 tolerance)

# Compliant flexure buttons (BOOT & RESET)
FLEX_THICK = 0.80            # Z=[6.10, 6.90] (4 layers @ 0.20 mm -> ~85 gf PLA / ~55 gf PETG)
FLEX_Z_UNDER = Z_TOP_OUT - FLEX_THICK  # +6.10
FLEX_SLOT = 0.75             # through-cut gap (never fuses with 0.40 mm nozzle)
FLEX_BEAM_W = 3.60
PLUNGER_GAP = 0.35           # static air gap above switch actuator (3.135 mm) -> tolerates FR4+paste stack-up with zero pre-load
PLUNGER_Z_BOT = SW_Z_TOP + PLUNGER_GAP  # +3.285
PLUNGER_DIA = 3.30
PLUNGER_CHAMFER = 0.45

# Debossed top typography
LABEL_DEPTH = 0.40           # 2 layers @ 0.20 mm -> crisp face-down on build plate
FONT_CANDIDATES = [
    "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
    "/app/share/fonts/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
]


def find_font():
    for p in FONT_CANDIDATES:
        if os.path.isfile(p):
            return p
    raise FileNotFoundError(f"Could not find DejaVuSans-Bold.ttf in {FONT_CANDIDATES}")


def rounded_rect_face(x0, x1, y0, y1, r, z=0.0):
    """Build a planar rounded rectangle Face in the XY plane at height z."""
    if r <= 1e-4:
        pts = [V(x0, y0, z), V(x1, y0, z), V(x1, y1, z), V(x0, y1, z), V(x0, y0, z)]
        return Part.Face(Part.makePolygon(pts))
    edges = []
    # Bottom edge
    edges.append(Part.makeLine(V(x0 + r, y0, z), V(x1 - r, y0, z)))
    # Bottom-right arc
    edges.append(Part.makeCircle(r, V(x1 - r, y0 + r, z), V(0, 0, 1), 270, 360))
    # Right edge
    edges.append(Part.makeLine(V(x1, y0 + r, z), V(x1, y1 - r, z)))
    # Top-right arc
    edges.append(Part.makeCircle(r, V(x1 - r, y1 - r, z), V(0, 0, 1), 0, 90))
    # Top edge
    edges.append(Part.makeLine(V(x1 - r, y1, z), V(x0 + r, y1, z)))
    # Top-left arc
    edges.append(Part.makeCircle(r, V(x0 + r, y1 - r, z), V(0, 0, 1), 90, 180))
    # Left edge
    edges.append(Part.makeLine(V(x0, y1 - r, z), V(x0, y0 + r, z)))
    # Bottom-left arc
    edges.append(Part.makeCircle(r, V(x0 + r, y0 + r, z), V(0, 0, 1), 180, 270))
    wire = Part.Wire(edges)
    return Part.Face(wire)


def rounded_prism(x0, x1, y0, y1, z0, z1, r, bevel_bot=0.0, bevel_top=0.0):
    """Build a rounded rectangular prism with optional 45-degree bottom/top chamfers (lofted, zero OCCT fillet bugs)."""
    sections = []
    if bevel_bot > 0:
        sections.append(rounded_rect_face(x0 + bevel_bot, x1 - bevel_bot, y0 + bevel_bot, y1 - bevel_bot, max(0.2, r - bevel_bot), z0).OuterWire)
        sections.append(rounded_rect_face(x0, x1, y0, y1, r, z0 + bevel_bot).OuterWire)
    else:
        sections.append(rounded_rect_face(x0, x1, y0, y1, r, z0).OuterWire)

    if bevel_top > 0:
        sections.append(rounded_rect_face(x0, x1, y0, y1, r, z1 - bevel_top).OuterWire)
        sections.append(rounded_rect_face(x0 + bevel_top, x1 - bevel_top, y0 + bevel_top, y1 - bevel_top, max(0.2, r - bevel_top), z1).OuterWire)
    else:
        sections.append(rounded_rect_face(x0, x1, y0, y1, r, z1).OuterWire)

    return Part.makeLoft(sections, True, True)


def make_box(x0, x1, y0, y1, z0, z1):
    return Part.makeBox(x1 - x0, y1 - y0, z1 - z0, V(x0, y0, z0))


def make_stadium_prism(x0, x1, y0, y1, z0, z1):
    """Rounded rectangle whose corner radius equals half the shorter XY dimension (capsule/stadium)."""
    r = min((x1 - x0) / 2.0, (y1 - y0) / 2.0) - 0.001
    return rounded_rect_face(x0, x1, y0, y1, r, z0).extrude(V(0, 0, z1 - z0))


def make_snap_wedge_x(side, y_center, y_width, x_base, x_peak, z_center, z_half, flat_z=0.14):
    """Build a 45-deg ramped prism along Y on left (side=-1) or right (side=+1) wall.

    x_base is closer to center; x_peak is farther outward (|x_peak| > |x_base|).
    """
    y0 = y_center - y_width / 2.0
    y1 = y_center + y_width / 2.0
    s = float(side)
    # Cross-section in XZ plane at y=y0, extruded along +Y
    pts = [
        V(s * x_base, y0, z_center - z_half),
        V(s * x_peak, y0, z_center - flat_z / 2.0),
        V(s * x_peak, y0, z_center + flat_z / 2.0),
        V(s * x_base, y0, z_center + z_half),
        V(s * x_base, y0, z_center - z_half),
    ]
    face = Part.Face(Part.makePolygon(pts))
    return face.extrude(V(0, y1 - y0, 0))


def make_text_cutout(text, font_path, height, cx, cy, z_top, depth, tracking=0.15):
    """Create a 3D solid for debossed text centered at (cx, cy), cutting down from z_top by depth."""
    wire_groups = Part.makeWireString(text, font_path, height, tracking)
    faces = []
    for grp in wire_groups:
        if not grp:
            continue
        # Sort wires by descending bounding-box area so outer contour is first and holes are inner wires
        grp_sorted = sorted(
            grp,
            key=lambda w: w.BoundBox.XLength * w.BoundBox.YLength,
            reverse=True,
        )
        # Group nested wires cleanly: handle glyphs with multiple disjoint islands (e.g. 'i') or holes ('O','B','A')
        outer_and_holes = []
        for w in grp_sorted:
            placed = False
            bb = w.BoundBox
            for item in outer_and_holes:
                obb = item[0].BoundBox
                if (bb.XMin >= obb.XMin - 1e-3 and bb.XMax <= obb.XMax + 1e-3
                        and bb.YMin >= obb.YMin - 1e-3 and bb.YMax <= obb.YMax + 1e-3):
                    item.append(w)
                    placed = True
                    break
            if not placed:
                outer_and_holes.append([w])
        for wires in outer_and_holes:
            try:
                f = Part.Face(wires)
                if f.Area < 0:
                    f.reverse()
                faces.append(f)
            except Exception:
                # Fallback: boolean subtract holes from outer face
                f = Part.Face(wires[0])
                for hw in wires[1:]:
                    f = f.cut(Part.Face(hw))
                faces.append(f)

    if not faces:
        raise RuntimeError(f"makeWireString produced no faces for {text!r}")

    solids = [f.extrude(V(0, 0, depth + 0.15)) for f in faces]
    comp = Part.makeCompound(solids)
    bb = comp.BoundBox
    dx = cx - (bb.XMin + bb.XMax) / 2.0
    dy = cy - (bb.YMin + bb.YMax) / 2.0
    dz = (z_top - depth) - bb.ZMin
    comp.translate(V(dx, dy, dz))
    return comp


def build_bottom_tray():
    """Build the monolithic bottom tray (Z=[-4.80, +5.10]) with M2 pins, strap tunnel, and snap grooves."""
    # 1. Outer body (chamfered bottom edge, crisp square top seam at Z_SPLIT)
    body = rounded_prism(
        -X_OUT, +X_OUT,
        Y_BACK_OUT, Y_FRONT_OUT,
        Z_BOT_OUT, Z_SPLIT,
        CORNER_R,
        bevel_bot=OUTER_BEVEL,
        bevel_top=0.0,
    )

    # 2. Main internal PCB cavity (down to Z=FLOOR_BELLY_Z = -0.45)
    cavity = make_box(-X_IN, +X_IN, Y_BACK_IN, Y_FRONT_IN, FLOOR_BELLY_Z, Z_SPLIT + 1.0)
    body = body.cut(cavity)

    # 3. Deeper clearance pocket under USB-C shield leg solder fillets (Z=-1.00)
    usbc_pocket = make_box(-5.60, +5.60, +13.50, Y_FRONT_IN, USBC_FILLET_Z, FLOOR_BELLY_Z + 0.1)
    body = body.cut(usbc_pocket)

    # 4. USB-C port U-cutout through front wall (open at Z_SPLIT so PCB drops straight in)
    usbc_x0 = USBC_CX - USBC_SLOT_W / 2.0
    usbc_x1 = USBC_CX + USBC_SLOT_W / 2.0
    usbc_cut = make_box(usbc_x0, usbc_x1, Y_FRONT_IN - 0.5, Y_FRONT_OUT + 1.0, USBC_SLOT_Z_MIN, Z_SPLIT + 1.0)
    body = body.cut(usbc_cut)

    # Exterior 45-deg lead-in chamfer around USB-C U-opening (left, right, bottom edges)
    c = USBC_CHAMFER
    s_inner = Part.Face(Part.makePolygon([
        V(usbc_x0, Y_FRONT_OUT - c, USBC_SLOT_Z_MIN),
        V(usbc_x1, Y_FRONT_OUT - c, USBC_SLOT_Z_MIN),
        V(usbc_x1, Y_FRONT_OUT - c, Z_SPLIT + 0.05),
        V(usbc_x0, Y_FRONT_OUT - c, Z_SPLIT + 0.05),
        V(usbc_x0, Y_FRONT_OUT - c, USBC_SLOT_Z_MIN),
    ])).OuterWire
    s_outer = Part.Face(Part.makePolygon([
        V(usbc_x0 - c, Y_FRONT_OUT + 0.02, USBC_SLOT_Z_MIN - c),
        V(usbc_x1 + c, Y_FRONT_OUT + 0.02, USBC_SLOT_Z_MIN - c),
        V(usbc_x1 + c, Y_FRONT_OUT + 0.02, Z_SPLIT + 0.05),
        V(usbc_x0 - c, Y_FRONT_OUT + 0.02, Z_SPLIT + 0.05),
        V(usbc_x0 - c, Y_FRONT_OUT + 0.02, USBC_SLOT_Z_MIN - c),
    ])).OuterWire
    body = body.cut(Part.makeLoft([s_inner, s_outer], True, True))

    # 5. Add PCB support ledges (left/right edges, top at Z=0.00)
    left_rail = make_box(-X_IN, -X_IN + SIDE_RAIL_W, Y_BACK_IN, Y_FRONT_IN, FLOOR_BELLY_Z - 0.2, 0.0)
    right_rail = make_box(X_IN - SIDE_RAIL_W, X_IN, Y_BACK_IN, Y_FRONT_IN, FLOOR_BELLY_Z - 0.2, 0.0)
    body = body.fuse(left_rail).fuse(right_rail)

    # 6. Direct under-button support pedestals (zero PCB flex when pressing BOOT or RESET)
    for bx, by in (SW_BOOT, SW_RESET):
        ped = Part.makeCylinder(2.40, 0.0 - (FLOOR_BELLY_Z - 0.2), V(bx, by, FLOOR_BELLY_Z - 0.2))
        body = body.fuse(ped)

    # 7. Four M2 corner bosses (Z<=0.00) + chamfered locating pins (Z=0.00..+2.20)
    for hx, hy in MOUNT_HOLES:
        boss = Part.makeCylinder(BOSS_DIA / 2.0, 0.0 - (USBC_FILLET_Z - 0.2), V(hx, hy, USBC_FILLET_Z - 0.2))
        pin_cyl = Part.makeCylinder(PIN_DIA / 2.0, PIN_H - PIN_CHAMFER, V(hx, hy, 0.0))
        pin_tip = Part.makeCone(
            PIN_DIA / 2.0,
            PIN_DIA / 2.0 - PIN_CHAMFER,
            PIN_CHAMFER,
            V(hx, hy, PIN_H - PIN_CHAMFER),
        )
        body = body.fuse(boss).fuse(pin_cyl).fuse(pin_tip)

    # 8. Four inner-wall snap-fit detent grooves (45-deg ramped, 100% support-free)
    for side in (-1, +1):
        for sy in SNAP_YS:
            groove = make_snap_wedge_x(
                side=side,
                y_center=sy,
                y_width=SNAP_GROOVE_W,
                x_base=X_IN - 0.15,
                x_peak=X_IN + SNAP_GROOVE_DEPTH,
                z_center=SNAP_Z_CENTER,
                z_half=SNAP_Z_HALF,
                flat_z=0.20,
            )
            body = body.cut(groove)

    # 9. Flush under-chassis transverse Velcro / zip-tie tunnel (with 45-deg ceiling chamfers)
    chamf_y = STRAP_Z_TOP - STRAP_Z_MID  # 0.60 mm -> 45-deg roof bevel
    tunnel_pts = [
        V(-X_OUT - 1.0, STRAP_Y_MIN, STRAP_Z_BOT),
        V(-X_OUT - 1.0, STRAP_Y_MAX, STRAP_Z_BOT),
        V(-X_OUT - 1.0, STRAP_Y_MAX, STRAP_Z_MID),
        V(-X_OUT - 1.0, STRAP_Y_MAX - chamf_y, STRAP_Z_TOP),
        V(-X_OUT - 1.0, STRAP_Y_MIN + chamf_y, STRAP_Z_TOP),
        V(-X_OUT - 1.0, STRAP_Y_MIN, STRAP_Z_MID),
        V(-X_OUT - 1.0, STRAP_Y_MIN, STRAP_Z_BOT),
    ]
    tunnel = Part.Face(Part.makePolygon(tunnel_pts)).extrude(V(2.0 * X_OUT + 2.0, 0, 0))
    body = body.cut(tunnel)

    # Flared side entry bevels on left and right tunnel openings
    b = STRAP_BEVEL
    for side in (-1, +1):
        x_in_f = side * (X_OUT - b)
        x_out_f = side * (X_OUT + 0.1)
        w_in = Part.Face(Part.makePolygon([
            V(x_in_f, STRAP_Y_MIN, STRAP_Z_BOT),
            V(x_in_f, STRAP_Y_MAX, STRAP_Z_BOT),
            V(x_in_f, STRAP_Y_MAX, STRAP_Z_MID),
            V(x_in_f, STRAP_Y_MAX - chamf_y, STRAP_Z_TOP),
            V(x_in_f, STRAP_Y_MIN + chamf_y, STRAP_Z_TOP),
            V(x_in_f, STRAP_Y_MIN, STRAP_Z_MID),
            V(x_in_f, STRAP_Y_MIN, STRAP_Z_BOT),
        ])).OuterWire
        w_out = Part.Face(Part.makePolygon([
            V(x_out_f, STRAP_Y_MIN - b, STRAP_Z_BOT - b),
            V(x_out_f, STRAP_Y_MAX + b, STRAP_Z_BOT - b),
            V(x_out_f, STRAP_Y_MAX + b, STRAP_Z_MID + b * 0.4),
            V(x_out_f, STRAP_Y_MAX - chamf_y + b * 0.4, STRAP_Z_TOP + b),
            V(x_out_f, STRAP_Y_MIN + chamf_y - b * 0.4, STRAP_Z_TOP + b),
            V(x_out_f, STRAP_Y_MIN - b, STRAP_Z_MID + b * 0.4),
            V(x_out_f, STRAP_Y_MIN - b, STRAP_Z_BOT - b),
        ])).OuterWire
        body = body.cut(Part.makeLoft([w_in, w_out], True, True))

    # 10. Subtle back-seam thumbnail pry notch (6 mm wide, 0.7 mm deep 45-deg bevel)
    pry_pts = [
        V(-3.0, Y_BACK_OUT - 0.1, Z_SPLIT + 0.1),
        V(-3.0, Y_BACK_OUT + 0.85, Z_SPLIT + 0.1),
        V(-3.0, Y_BACK_OUT - 0.1, Z_SPLIT - 0.85),
        V(-3.0, Y_BACK_OUT - 0.1, Z_SPLIT + 0.1),
    ]
    pry = Part.Face(Part.makePolygon(pry_pts)).extrude(V(6.0, 0, 0))
    body = body.cut(pry)

    return body.removeSplitter()


def build_top_lid(font_path):
    """Build the snap-fit top lid (Z=[+5.10, +6.90] + internal clips, sleeves & flexure buttons)."""
    # 1. Outer roof cap (flat seam at Z_SPLIT, chamfered outer top edge at Z_TOP_OUT)
    lid = rounded_prism(
        -X_OUT, +X_OUT,
        Y_BACK_OUT, Y_FRONT_OUT,
        Z_SPLIT, Z_TOP_OUT,
        CORNER_R,
        bevel_bot=0.0,
        bevel_top=OUTER_BEVEL,
    )

    # 2. Inner registration skirts along left & right walls (X in [9.20, 10.60], Y in [-17.0, +16.0])
    #    Completely outside all SMD components (max |X| <= 7.20) and clear of corner hold-down posts.
    for side in (-1, +1):
        x0 = (LID_SKIRT_OUT_X - LID_SKIRT_T) if side > 0 else -LID_SKIRT_OUT_X
        x1 = LID_SKIRT_OUT_X if side > 0 else -(LID_SKIRT_OUT_X - LID_SKIRT_T)
        skirt = make_box(x0, x1, -15.50, +14.50, LID_SKIRT_Z_BOT, Z_SPLIT + 0.2)
        # 45-deg lead-in bevel at bottom outer edge of skirt for effortless lid insertion
        bevel_pts = [
            V(side * (LID_SKIRT_OUT_X - 0.45), -15.60, LID_SKIRT_Z_BOT - 0.05),
            V(side * (LID_SKIRT_OUT_X + 0.10), -15.60, LID_SKIRT_Z_BOT - 0.05),
            V(side * (LID_SKIRT_OUT_X + 0.10), -15.60, LID_SKIRT_Z_BOT + 0.50),
            V(side * (LID_SKIRT_OUT_X - 0.45), -15.60, LID_SKIRT_Z_BOT - 0.05),
        ]
        skirt = skirt.cut(Part.Face(Part.makePolygon(bevel_pts)).extrude(V(0, 30.20, 0)))
        lid = lid.fuse(skirt)

        # Two matching snap-fit beads per side (45-deg ramped, zero overhangs upside-down!)
        for sy in SNAP_YS:
            bead = make_snap_wedge_x(
                side=side,
                y_center=sy,
                y_width=SNAP_BEAD_W,
                x_base=LID_SKIRT_OUT_X - 0.20,
                x_peak=SNAP_BEAD_OUT_X,
                z_center=SNAP_Z_CENTER,
                z_half=0.50,
                flat_z=0.14,
            )
            lid = lid.fuse(bead)

    # 3. Four solid corner PCB hold-down posts over H1..H4 (100% solid, 0.305 mm clear of USB-C)
    for hx, hy in MOUNT_HOLES:
        post = Part.makeCylinder(HOLD_OUT_DIA / 2.0, Z_SPLIT + 0.2 - HOLD_Z_BOT, V(hx, hy, HOLD_Z_BOT))
        post_flare = Part.makeCone(HOLD_OUT_DIA / 2.0, HOLD_OUT_DIA / 2.0 + 0.35, 0.45, V(hx, hy, Z_SPLIT - 0.45))
        lid = lid.fuse(post).fuse(post_flare)

    # 4. Compliant flexure button: BOOT (SW2 at (-4.00, +9.20), horizontal cantilever rooted at X=+5.50)
    bx, by = SW_BOOT
    boot_pad_r = 2.50
    boot_root_x = +5.50
    boot_half_w = FLEX_BEAM_W / 2.0  # 1.80
    # 4a. Recess underside of roof to FLEX_THICK (0.80 mm) across the flexure zone
    boot_recess = make_stadium_prism(
        bx - boot_pad_r - FLEX_SLOT - 0.2,
        boot_root_x + 0.4,
        by - boot_pad_r - FLEX_SLOT - 0.2,
        by + boot_pad_r + FLEX_SLOT + 0.2,
        Z_SPLIT - 0.2,
        FLEX_Z_UNDER,
    )
    lid = lid.cut(boot_recess)

    # 4b. Through U-slot around BOOT pad + beam (leaves solid hinge bridge at X >= boot_root_x)
    # Build solid shape of BOOT pad+arm, expand by FLEX_SLOT, subtract pad+arm, trim off hinge side!
    boot_arm_outer = make_box(bx, boot_root_x, by - boot_half_w - FLEX_SLOT, by + boot_half_w + FLEX_SLOT, Z_SPLIT - 0.5, Z_TOP_OUT + 0.5)
    boot_pad_outer = Part.makeCylinder(boot_pad_r + FLEX_SLOT, Z_TOP_OUT - Z_SPLIT + 1.0, V(bx, by, Z_SPLIT - 0.5))
    boot_slot_outer = boot_arm_outer.fuse(boot_pad_outer)

    boot_arm_inner = make_box(bx, boot_root_x + 0.5, by - boot_half_w, by + boot_half_w, Z_SPLIT - 0.6, Z_TOP_OUT + 0.6)
    boot_pad_inner = Part.makeCylinder(boot_pad_r, Z_TOP_OUT - Z_SPLIT + 1.2, V(bx, by, Z_SPLIT - 0.6))
    boot_slot_inner = boot_arm_inner.fuse(boot_pad_inner)

    boot_slot = boot_slot_outer.cut(boot_slot_inner)
    # Rounded stress-relief ends at top/bottom of slot termination (X = boot_root_x)
    for sgn in (-1, +1):
        sr_y = by + sgn * (boot_half_w + FLEX_SLOT / 2.0)
        boot_slot = boot_slot.fuse(Part.makeCylinder(FLEX_SLOT / 2.0, Z_TOP_OUT - Z_SPLIT + 1.0, V(boot_root_x, sr_y, Z_SPLIT - 0.5)))
    lid = lid.cut(boot_slot)

    # 4c. BOOT plunger nub (from beam underside Z=6.10 down to Z=3.285, with base flare & tip chamfer)
    boot_plunger = Part.makeCylinder(PLUNGER_DIA / 2.0, FLEX_Z_UNDER + 0.2 - (PLUNGER_Z_BOT + PLUNGER_CHAMFER), V(bx, by, PLUNGER_Z_BOT + PLUNGER_CHAMFER))
    boot_tip = Part.makeCone(
        PLUNGER_DIA / 2.0 - PLUNGER_CHAMFER,
        PLUNGER_DIA / 2.0,
        PLUNGER_CHAMFER,
        V(bx, by, PLUNGER_Z_BOT),
    )
    boot_root_flare = Part.makeCone(PLUNGER_DIA / 2.0, PLUNGER_DIA / 2.0 + 0.50, 0.50, V(bx, by, FLEX_Z_UNDER - 0.50))
    lid = lid.fuse(boot_plunger).fuse(boot_tip).fuse(boot_root_flare)

    # 4d. Subtle tactile ring dimple on top surface of BOOT pad (0.25 mm deep)
    boot_dimple = Part.makeCone(1.55, 1.80, 0.25, V(bx, by, Z_TOP_OUT - 0.25))
    lid = lid.cut(boot_dimple)

    # 5. Compliant flexure button: RESET (SW1 at (+0.025, -17.35), vertical cantilever rooted at Y=-8.35)
    rx, ry = SW_RESET
    rst_pad_r = 2.30
    rst_root_y = -8.35
    rst_half_w = FLEX_BEAM_W / 2.0  # 1.80

    # 5a. Recess underside of roof to FLEX_THICK (0.80 mm) across RESET flexure zone
    rst_recess = make_stadium_prism(
        rx - rst_pad_r - FLEX_SLOT - 0.2,
        rx + rst_pad_r + FLEX_SLOT + 0.2,
        ry - rst_pad_r - FLEX_SLOT - 0.2,
        rst_root_y + 0.4,
        Z_SPLIT - 0.2,
        FLEX_Z_UNDER,
    )
    lid = lid.cut(rst_recess)

    # 5b. Through U-slot around RESET pad + beam (hinge rooted at Y >= rst_root_y)
    rst_arm_outer = make_box(rx - rst_half_w - FLEX_SLOT, rx + rst_half_w + FLEX_SLOT, ry, rst_root_y, Z_SPLIT - 0.5, Z_TOP_OUT + 0.5)
    rst_pad_outer = Part.makeCylinder(rst_pad_r + FLEX_SLOT, Z_TOP_OUT - Z_SPLIT + 1.0, V(rx, ry, Z_SPLIT - 0.5))
    rst_slot_outer = rst_arm_outer.fuse(rst_pad_outer)

    rst_arm_inner = make_box(rx - rst_half_w, rx + rst_half_w, ry, rst_root_y + 0.5, Z_SPLIT - 0.6, Z_TOP_OUT + 0.6)
    rst_pad_inner = Part.makeCylinder(rst_pad_r, Z_TOP_OUT - Z_SPLIT + 1.2, V(rx, ry, Z_SPLIT - 0.6))
    rst_slot_inner = rst_arm_inner.fuse(rst_pad_inner)

    rst_slot = rst_slot_outer.cut(rst_slot_inner)
    for sgn in (-1, +1):
        sr_x = rx + sgn * (rst_half_w + FLEX_SLOT / 2.0)
        rst_slot = rst_slot.fuse(Part.makeCylinder(FLEX_SLOT / 2.0, Z_TOP_OUT - Z_SPLIT + 1.0, V(sr_x, rst_root_y, Z_SPLIT - 0.5)))
    lid = lid.cut(rst_slot)

    # 5c. RESET plunger nub
    rst_plunger = Part.makeCylinder(PLUNGER_DIA / 2.0, FLEX_Z_UNDER + 0.2 - (PLUNGER_Z_BOT + PLUNGER_CHAMFER), V(rx, ry, PLUNGER_Z_BOT + PLUNGER_CHAMFER))
    rst_tip = Part.makeCone(
        PLUNGER_DIA / 2.0 - PLUNGER_CHAMFER,
        PLUNGER_DIA / 2.0,
        PLUNGER_CHAMFER,
        V(rx, ry, PLUNGER_Z_BOT),
    )
    rst_root_flare = Part.makeCone(PLUNGER_DIA / 2.0, PLUNGER_DIA / 2.0 + 0.50, 0.50, V(rx, ry, FLEX_Z_UNDER - 0.50))
    lid = lid.fuse(rst_plunger).fuse(rst_tip).fuse(rst_root_flare)

    # 5d. Subtle tactile dimple on top surface of RESET pad
    rst_dimple = Part.makeCone(1.40, 1.65, 0.25, V(rx, ry, Z_TOP_OUT - 0.25))
    lid = lid.cut(rst_dimple)

    # 6. Debossed top labels (0.40 mm deep into Z_TOP_OUT = +6.90, sized cleanly for 0.4 mm nozzle)
    lbl_hwca = make_text_cutout("HWCA", font_path, 4.4, 0.0, -1.20, Z_TOP_OUT, LABEL_DEPTH, tracking=0.25)
    lbl_boot = make_text_cutout("BOOT", font_path, 2.9, -3.20, +16.60, Z_TOP_OUT, LABEL_DEPTH, tracking=0.18)
    lbl_rst = make_text_cutout("RST", font_path, 2.6, +7.85, -17.35, Z_TOP_OUT, LABEL_DEPTH, tracking=0.12)
    lid = lid.cut(lbl_hwca).cut(lbl_boot).cut(lbl_rst)

    return lid.removeSplitter()


def export_stl(shape, path, linear_deflection=0.03, angular_deflection=0.15):
    mesh = MeshPart.meshFromShape(
        Shape=shape,
        LinearDeflection=linear_deflection,
        AngularDeflection=angular_deflection,
        Relative=False,
    )
    mesh.write(path)
    return mesh


def verify_against_step(bottom, lid, step_path):
    """Run exact 3D boolean interference verification against official dabao_v3c.step."""
    board = Part.read(step_path)
    board.translate(V(-132.0, +80.0, 0.0))  # align to board-centered coordinates

    vol_bot_board = bottom.common(board).Volume
    vol_lid_board = lid.common(board).Volume
    vol_bot_lid = bottom.common(lid).Volume

    # Minimum distance between lid plungers and SW1/SW2
    sw1 = board.Solids[20]
    sw2 = board.Solids[22]
    usbc = board.Solids[10]
    d_sw1 = lid.distToShape(sw1)[0]
    d_sw2 = lid.distToShape(sw2)[0]
    d_usbc_bot = bottom.distToShape(usbc)[0]
    d_usbc_lid = lid.distToShape(usbc)[0]

    print("=== 3D INTERFERENCE VERIFICATION (vs official dabao_v3c.step) ===")
    print(f"  bottom ∩ board volume : {vol_bot_board:.6f} mm^3  (want 0.000000)")
    print(f"  lid    ∩ board volume : {vol_lid_board:.6f} mm^3  (want 0.000000)")
    print(f"  bottom ∩ lid   volume : {vol_bot_lid:.6f} mm^3  (expected ~0.5..3 mm^3 at 4 snap beads only)")
    print(f"  min dist lid <-> SW1 (RESET): {d_sw1:.3f} mm  (target {PLUNGER_GAP:.3f} mm)")
    print(f"  min dist lid <-> SW2 (BOOT) : {d_sw2:.3f} mm  (target {PLUNGER_GAP:.3f} mm)")
    print(f"  min dist bottom <-> USB-C   : {d_usbc_bot:.3f} mm  (> 0.25 mm)")
    print(f"  min dist lid    <-> USB-C   : {d_usbc_lid:.3f} mm  (> 0.25 mm)")

    if vol_bot_board > 1e-3:
        raise RuntimeError(f"COLLISION: bottom tray intersects Dabao board ({vol_bot_board:.4f} mm^3)!")
    if vol_lid_board > 1e-3:
        raise RuntimeError(f"COLLISION: top lid intersects Dabao board ({vol_lid_board:.4f} mm^3)!")
    return board


# ---------------------------------------------------------------------------
# Pure-Python software z-buffer renderer (zero external deps, crisp visual check)
# ---------------------------------------------------------------------------
def write_png(path, w, h, rgb_bytes):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    raw = bytearray()
    stride = w * 3
    for y in range(h):
        raw.append(0)
        raw.extend(rgb_bytes[y * stride:(y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)


def render_views(shapes_with_colors, out_path, azim_deg, elev_deg, w=900, h=700, ortho_pad=1.18):
    """Render flat-shaded Lambertian orthographic PNG of [(Part.Shape, (r,g,b)), ...]."""
    az = math.radians(azim_deg)
    el = math.radians(elev_deg)
    # Camera basis vectors (right, up, view_dir pointing FROM target TO camera)
    vx = math.cos(el) * math.cos(az)
    vy = math.cos(el) * math.sin(az)
    vz = math.sin(el)
    # Right vector = normalize(cross(world_up, view))
    ux, uy, uz = (0.0, 0.0, 1.0) if abs(vz) < 0.99 else (0.0, 1.0, 0.0)
    rx = uy * vz - uz * vy
    ry = uz * vx - ux * vz
    rz = ux * vy - uy * vx
    rl = math.hypot(rx, ry, rz)
    rx, ry, rz = rx / rl, ry / rl, rz / rl
    # True up = cross(view, right)
    tx = vy * rz - vz * ry
    ty = vz * rx - vx * rz
    tz = vx * ry - vy * rx

    # Two directional lights (key + soft fill)
    l1 = (0.45 * rx + 0.55 * tx + 0.70 * vx, 0.45 * ry + 0.55 * ty + 0.70 * vy, 0.45 * rz + 0.55 * tz + 0.70 * vz)
    l1n = math.hypot(*l1)
    l1 = (l1[0] / l1n, l1[1] / l1n, l1[2] / l1n)
    l2 = (-0.60 * rx - 0.30 * tx + 0.74 * vx, -0.60 * ry - 0.30 * ty + 0.74 * vy, -0.60 * rz - 0.30 * tz + 0.74 * vz)
    l2n = math.hypot(*l2)
    l2 = (l2[0] / l2n, l2[1] / l2n, l2[2] / l2n)

    # Tessellate and project vertices
    tris = []
    umin = vmin = 1e9
    umax = vmax = -1e9
    for shp, col in shapes_with_colors:
        verts, facets = shp.tessellate(0.08)
        proj = []
        for p in verts:
            pu = p.x * rx + p.y * ry + p.z * rz
            pv = p.x * tx + p.y * ty + p.z * tz
            pd = p.x * vx + p.y * vy + p.z * vz
            proj.append((pu, pv, pd, p.x, p.y, p.z))
            if pu < umin: umin = pu
            if pu > umax: umax = pu
            if pv < vmin: vmin = pv
            if pv > vmax: vmax = pv
        for i0, i1, i2 in facets:
            p0, p1, p2 = proj[i0], proj[i1], proj[i2]
            # Face normal in world space
            ax, ay, az_ = p1[3] - p0[3], p1[4] - p0[4], p1[5] - p0[5]
            bx_, by_, bz_ = p2[3] - p0[3], p2[4] - p0[4], p2[5] - p0[5]
            nx = ay * bz_ - az_ * by_
            ny = az_ * bx_ - ax * bz_
            nz = ax * by_ - ay * bx_
            nl = math.hypot(nx, ny, nz)
            if nl < 1e-12:
                continue
            nx, ny, nz = nx / nl, ny / nl, nz / nl
            # Back-face cull in screen space
            area2 = (p1[0] - p0[0]) * (p2[1] - p0[1]) - (p1[1] - p0[1]) * (p2[0] - p0[0])
            if area2 == 0:
                continue
            if area2 < 0:
                nx, ny, nz = -nx, -ny, -nz
            nd1 = max(0.0, nx * l1[0] + ny * l1[1] + nz * l1[2])
            nd2 = max(0.0, nx * l2[0] + ny * l2[1] + nz * l2[2])
            shade = min(1.0, 0.24 + 0.62 * nd1 + 0.22 * nd2)
            cr = int(min(255, col[0] * shade))
            cg = int(min(255, col[1] * shade))
            cb = int(min(255, col[2] * shade))
            tris.append((p0[0], p0[1], p0[2], p1[0], p1[1], p1[2], p2[0], p2[1], p2[2], cr, cg, cb))

    uc = 0.5 * (umin + umax)
    vc = 0.5 * (vmin + vmax)
    span = max((umax - umin) / w, (vmax - vmin) / h) * ortho_pad
    scale = 1.0 / span

    buf = bytearray([245, 246, 248] * (w * h))
    zbuf = [-1e9] * (w * h)

    hw = w * 0.5
    hh = h * 0.5
    for u0, v0, d0, u1, v1, d1, u2, v2, d2, cr, cg, cb in tris:
        x0 = (u0 - uc) * scale + hw
        y0 = hh - (v0 - vc) * scale
        x1 = (u1 - uc) * scale + hw
        y1 = hh - (v1 - vc) * scale
        x2 = (u2 - uc) * scale + hw
        y2 = hh - (v2 - vc) * scale

        den = (y1 - y2) * (x0 - x2) + (x2 - x1) * (y0 - y2)
        if abs(den) < 1e-6:
            continue
        inv_den = 1.0 / den
        ix0 = max(0, int(min(x0, x1, x2)))
        ix1 = min(w - 1, int(max(x0, x1, x2)) + 1)
        iy0 = max(0, int(min(y0, y1, y2)))
        iy1 = min(h - 1, int(max(y0, y1, y2)) + 1)

        a0, b0 = (y1 - y2) * inv_den, (x2 - x1) * inv_den
        a1, b1 = (y2 - y0) * inv_den, (x0 - x2) * inv_den

        for py in range(iy0, iy1 + 1):
            pyf = py + 0.5
            row = py * w
            dy2 = pyf - y2
            w0_base = b0 * dy2
            w1_base = b1 * dy2
            for px in range(ix0, ix1 + 1):
                dx2 = (px + 0.5) - x2
                l0 = a0 * dx2 + w0_base
                if l0 < -1e-5:
                    continue
                l1_ = a1 * dx2 + w1_base
                if l1_ < -1e-5:
                    continue
                l2_ = 1.0 - l0 - l1_
                if l2_ < -1e-5:
                    continue
                depth = l0 * d0 + l1_ * d1 + l2_ * d2
                idx = row + px
                if depth > zbuf[idx]:
                    zbuf[idx] = depth
                    p3 = idx * 3
                    buf[p3] = cr
                    buf[p3 + 1] = cg
                    buf[p3 + 2] = cb

    write_png(out_path, w, h, buf)


def main():
    out_dir = os.path.dirname(os.path.abspath(__file__))
    font_path = find_font()
    print(f"Using font: {font_path}")

    print("Building bottom tray...")
    bottom = build_bottom_tray()
    print(f"  bottom valid={bottom.isValid()}, solid_vol={bottom.Volume:.2f} mm^3, BB={bottom.BoundBox}")

    print("Building top lid...")
    lid = build_top_lid(font_path)
    print(f"  lid    valid={lid.isValid()}, solid_vol={lid.Volume:.2f} mm^3, BB={lid.BoundBox}")

    board = None
    step_path = os.environ.get("DABAO_STEP", "")
    if step_path and os.path.isfile(step_path):
        board = verify_against_step(bottom, lid, step_path)

    # Export STEP (assembled)
    step_out = os.path.join(out_dir, "dabao-hwca-case.step")
    Part.makeCompound([bottom, lid]).exportStep(step_out)
    print(f"Exported assembled STEP: {step_out}")

    # Export bottom STL (as-is, Z_BOT_OUT on print bed -> translate so ZMin = 0)
    bot_print = bottom.copy()
    bot_print.translate(V(0, 0, -bot_print.BoundBox.ZMin))
    bot_stl = os.path.join(out_dir, "dabao-hwca-bottom.stl")
    export_stl(bot_print, bot_stl)
    print(f"Exported bottom STL (print-ready): {bot_stl}")

    # Export lid STL (flipped 180 deg around Y so Z_TOP_OUT lies flat on print bed at Z=0!)
    lid_print = lid.copy()
    lid_print.rotate(V(0, 0, 0), V(0, 1, 0), 180.0)
    lid_print.translate(V(0, 0, -lid_print.BoundBox.ZMin))
    lid_stl = os.path.join(out_dir, "dabao-hwca-lid.stl")
    export_stl(lid_print, lid_stl)
    print(f"Exported lid STL (print-ready, face-down): {lid_stl}")

    # Export combined build-plate STL (both parts side-by-side ready to drop onto PrusaSlicer!)
    lid_plate = lid_print.copy()
    lid_plate.translate(V(32.0, 0, 0))
    plate_stl = os.path.join(out_dir, "dabao-hwca-plate.stl")
    export_stl(Part.makeCompound([bot_print, lid_plate]), plate_stl)
    print(f"Exported combined build-plate STL: {plate_stl}")

    render_dir = os.environ.get("RENDER_DIR", "")
    if render_dir:
        os.makedirs(render_dir, exist_ok=True)
        c_bot = (78, 92, 112)
        c_lid = (210, 215, 222)
        c_pcb = (34, 118, 62)

        print(f"Rendering verification PNGs to {render_dir}...")
        # 1. Assembled isometric (upright text view + USB-C visible on upper-right)
        items = [(bottom, c_bot), (lid, c_lid)]
        if board is not None:
            items.append((board, c_pcb))
        render_views(items, os.path.join(render_dir, "01-assembled-iso.png"), -42, 38)

        # 2. Top-down face (angled slightly so debossed labels cast crisp contrast)
        render_views([(lid, c_lid)], os.path.join(render_dir, "02-lid-top.png"), -90, 74, w=700, h=960)

        # 3. Lid underside (plunger nubs, hold-down sleeves, snap beads)
        render_views([(lid, c_lid)], os.path.join(render_dir, "03-lid-underside.png"), 42, -38)

        # 4. Bottom tray interior (with & without PCB)
        render_views([(bottom, c_bot)], os.path.join(render_dir, "04-bottom-interior.png"), 42, 42)
        if board is not None:
            render_views([(bottom, c_bot), (board, c_pcb)], os.path.join(render_dir, "05-bottom-with-board.png"), 42, 38)

        # 5. Front USB-C view + underside strap tunnel view
        render_views(items, os.path.join(render_dir, "06-front-usbc.png"), 82, 12)
        render_views([(bottom, c_bot)], os.path.join(render_dir, "07-bottom-strap-tunnel.png"), 18, -28)

        # 6. Cross-section through X=0 (shows RESET plunger, USB-C, strap tunnel, hold-down clearance)
        cut_box_x = make_box(0.0, 25.0, -35.0, 35.0, -15.0, 15.0)
        sec_items = [(bottom.cut(cut_box_x), c_bot), (lid.cut(cut_box_x), c_lid)]
        if board is not None:
            sec_items.append((board.cut(cut_box_x), c_pcb))
        render_views(sec_items, os.path.join(render_dir, "08-section-x0.png"), 0, 6)

        # 7. Cross-section through Y=+9.20 (BOOT button plunger + snap beads + PCB + strap)
        cut_box_y = make_box(-25.0, 25.0, -35.0, SW_BOOT[1], -15.0, 15.0)
        sec_y = [(bottom.cut(cut_box_y), c_bot), (lid.cut(cut_box_y), c_lid)]
        if board is not None:
            sec_y.append((board.cut(cut_box_y), c_pcb))
        render_views(sec_y, os.path.join(render_dir, "09-section-boot.png"), -90, 8)
        print("All renders complete!")


if __name__ in ("__main__", "build_case"):
    main()
