#!/usr/bin/env python3
"""
fractal_forest.py — grow animated L-system fractal trees in your terminal.

No dependencies beyond the standard library. Each run generates a
procedurally different tree (random species: rules, branch angle, and
recursion depth) and renders it as colored ASCII, then makes it sway
in a gentle wind loop until you Ctrl+C.

Usage:
    python3 fractal_forest.py                  # random tree, animated
    python3 fractal_forest.py --seed 42         # reproducible tree
    python3 fractal_forest.py --static          # draw once, no animation
    python3 fractal_forest.py --iterations 5    # force complexity
    python3 fractal_forest.py --species willow  # pick a preset: oak, willow, pine, coral
"""

import argparse
import math
import os
import random
import shutil
import sys
import time

RESET = "\033[0m"
HIDE_CURSOR = "\033[?25l"
SHOW_CURSOR = "\033[?25h"
CLEAR = "\033[H\033[J"

# --- L-system species presets: (axiom, rules, default angle, default iterations) ---
SPECIES = {
    "oak":    ("F",      {"F": "F[+F]F[-F]F"},           25, 4),
    "willow": ("X",       {"X": "F[+X][-X]FX", "F": "FF"}, 20, 5),
    "pine":   ("F",       {"F": "F[+F][-F][F]"},           15, 4),
    "coral":  ("F",       {"F": "F[++F][--F]F"},           28, 4),
}

# color ramp from trunk (brown) to canopy (green shades) by branch depth
DEPTH_COLORS = [
    "\033[38;5;94m",   # brown - trunk
    "\033[38;5;100m",  # olive
    "\033[38;5;70m",   # dark green
    "\033[38;5;34m",   # green
    "\033[38;5;40m",   # bright green
    "\033[38;5;46m",   # leaf green
    "\033[38;5;82m",   # light leaf
]


def lsystem_expand(axiom, rules, iterations):
    s = axiom
    for _ in range(iterations):
        s = "".join(rules.get(c, c) for c in s)
    return s


def render_tree(instructions, angle_deg, width, height, sway=0.0):
    """Turtle-interpret the L-system string onto a character grid."""
    grid = [[" " for _ in range(width)] for _ in range(height)]
    colors = [[None for _ in range(width)] for _ in range(height)]

    x, y = width / 2.0, height - 1.0
    heading = -90.0  # pointing up
    step = 1.3
    stack = []
    depth = 0

    def plot(px, py, d):
        ix, iy = int(round(px)), int(round(py))
        if 0 <= ix < width and 0 <= iy < height:
            ch = "#" if d <= 1 else ("*" if d < len(DEPTH_COLORS) - 1 else ".")
            grid[iy][ix] = ch
            colors[iy][ix] = DEPTH_COLORS[min(d, len(DEPTH_COLORS) - 1)]

    for c in instructions:
        if c == "F":
            rad = math.radians(heading)
            nx = x + step * math.cos(rad)
            ny = y + step * math.sin(rad) * 0.55  # squash for terminal char aspect ratio
            # draw intermediate points so lines aren't dotty
            steps = max(1, int(step))
            for i in range(steps + 1):
                t = i / steps
                plot(x + (nx - x) * t, y + (ny - y) * t, depth)
            x, y = nx, ny
        elif c == "+":
            heading += angle_deg + sway
        elif c == "-":
            heading -= angle_deg + sway
        elif c == "[":
            stack.append((x, y, heading, depth))
            depth += 1
        elif c == "]":
            x, y, heading, depth = stack.pop()

    return grid, colors


def paint(grid, colors):
    lines = []
    for row, crow in zip(grid, colors):
        buf = []
        last_color = None
        for ch, col in zip(row, crow):
            if ch == " ":
                if last_color is not None:
                    buf.append(RESET)
                    last_color = None
                buf.append(" ")
            else:
                if col != last_color:
                    buf.append(col)
                    last_color = col
                buf.append(ch)
        buf.append(RESET)
        lines.append("".join(buf))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Grow an animated fractal tree in your terminal.")
    parser.add_argument("--seed", type=int, default=None, help="random seed, for a reproducible tree")
    parser.add_argument("--species", choices=SPECIES.keys(), default=None, help="pick a preset species")
    parser.add_argument("--iterations", type=int, default=None, help="L-system recursion depth (complexity)")
    parser.add_argument("--static", action="store_true", help="draw once and exit, no wind animation")
    parser.add_argument("--fps", type=float, default=12.0, help="animation frames per second")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    species_name = args.species or rng.choice(list(SPECIES.keys()))
    axiom, rules, base_angle, base_iters = SPECIES[species_name]
    iterations = args.iterations or base_iters
    # a little organic jitter on the branch angle per-run
    angle = base_angle + rng.uniform(-4, 4)

    instructions = lsystem_expand(axiom, rules, iterations)

    term_size = shutil.get_terminal_size(fallback=(80, 40))
    width, height = term_size.columns, max(10, term_size.lines - 3)

    print(f"species: {species_name}   iterations: {iterations}   angle: {angle:.1f}°   "
          f"branches: {instructions.count('F')}")

    if args.static:
        grid, colors = render_tree(instructions, angle, width, height)
        print(paint(grid, colors))
        return

    try:
        sys.stdout.write(HIDE_CURSOR)
        t = 0.0
        frame_delay = 1.0 / max(args.fps, 1e-3)
        while True:
            sway = math.sin(t) * 3.0  # gentle wind sway in degrees
            grid, colors = render_tree(instructions, angle, width, height, sway=sway)
            sys.stdout.write(CLEAR)
            sys.stdout.write(paint(grid, colors))
            sys.stdout.write(f"\n{species_name} swaying in the wind — Ctrl+C to stop\n")
            sys.stdout.flush()
            time.sleep(frame_delay)
            t += 0.25
    except KeyboardInterrupt:
        pass
    finally:
        sys.stdout.write(SHOW_CURSOR + RESET + "\n")


if __name__ == "__main__":
    main()
