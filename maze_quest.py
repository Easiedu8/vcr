#!/usr/bin/env python3
"""
maze_quest.py — a randomly generated maze you can either walk yourself
or watch an algorithm solve, live, in your terminal.

Every maze is generated fresh with a randomized depth-first "backtracker"
carve, guaranteeing exactly one path between any two cells (a perfect
maze — no loops, no isolated pockets). You then choose to:

  1) Play it yourself   — move with arrow keys / WASD, race the clock
  2) Watch BFS solve it — breadth-first search, guaranteed shortest path
  3) Watch DFS solve it — depth-first search, explores deep and greedy
  4) Watch A* solve it  — heuristic-guided search, usually the fastest

During a solve, frontier cells (queued but unexplored) and visited
cells (already checked) are color-coded live, so you can actually see
each algorithm's search pattern — BFS spreading evenly like a ripple,
DFS tunneling down one corridor at a time, A* beelining toward the goal.

No dependencies beyond the standard library (uses `curses`, which
ships with macOS/Linux Python — not available on native Windows
without `windows-curses`, but works fine in WSL).

Usage:
    python3 maze_quest.py
    python3 maze_quest.py --seed 42          # reproducible maze
    python3 maze_quest.py --rows 15 --cols 25  # override maze size
"""

import argparse
import curses
import heapq
import random
import time
from collections import deque

DIRS = [(-1, 0), (1, 0), (0, -1), (0, 1)]  # up, down, left, right


# ---------------------------------------------------------------- maze gen

def generate_maze(rows, cols, rng):
    """Randomized DFS backtracker. Returns a set of frozenset({cellA, cellB})
    pairs — each pair is a carved passage between adjacent cells."""
    visited = [[False] * cols for _ in range(rows)]
    passages = set()
    stack = [(0, 0)]
    visited[0][0] = True
    while stack:
        r, c = stack[-1]
        neighbors = []
        for dr, dc in DIRS:
            nr, nc = r + dr, c + dc
            if 0 <= nr < rows and 0 <= nc < cols and not visited[nr][nc]:
                neighbors.append((nr, nc))
        if neighbors:
            nr, nc = rng.choice(neighbors)
            passages.add(frozenset({(r, c), (nr, nc)}))
            visited[nr][nc] = True
            stack.append((nr, nc))
        else:
            stack.pop()
    return passages


def build_char_grid(rows, cols, passages):
    """Double-resolution ASCII grid: (2*rows+1) x (2*cols+1). Odd/odd
    indices are cells, everything else is wall unless a passage carves it."""
    grid = [["#"] * (2 * cols + 1) for _ in range(2 * rows + 1)]
    for r in range(rows):
        for c in range(cols):
            grid[2 * r + 1][2 * c + 1] = " "
    for pair in passages:
        (r1, c1), (r2, c2) = tuple(pair)
        grid[r1 + r2 + 1][c1 + c2 + 1] = " "
    return grid


def neighbors_of(cell, passages):
    r, c = cell
    for dr, dc in DIRS:
        nb = (r + dr, c + dc)
        if frozenset({cell, nb}) in passages:
            yield nb


def manhattan(a, b):
    return abs(a[0] - b[0]) + abs(a[1] - b[1])


# ---------------------------------------------------------------- solvers

def solve(algo, start, goal, passages):
    """Generator yielding ('visit', cell), ('frontier', cell), or
    ('done', path) events — lets the caller animate the search live."""
    came_from = {start: None}
    cost_so_far = {start: 0}
    if algo == "bfs":
        frontier = deque([start])
    elif algo == "dfs":
        frontier = [start]
    else:  # astar
        frontier = [(manhattan(start, goal), 0, start)]

    while frontier:
        if algo == "bfs":
            current = frontier.popleft()
        elif algo == "dfs":
            current = frontier.pop()
        else:
            _, _, current = heapq.heappop(frontier)

        yield ("visit", current)

        if current == goal:
            path = []
            c = current
            while c is not None:
                path.append(c)
                c = came_from[c]
            path.reverse()
            yield ("done", path)
            return

        for nb in neighbors_of(current, passages):
            new_cost = cost_so_far[current] + 1
            if nb not in cost_so_far or new_cost < cost_so_far[nb]:
                cost_so_far[nb] = new_cost
                came_from[nb] = current
                if algo == "bfs" or algo == "dfs":
                    frontier.append(nb)
                else:
                    heapq.heappush(frontier, (new_cost + manhattan(nb, goal), new_cost, nb))
                yield ("frontier", nb)

    yield ("fail", None)


# ---------------------------------------------------------------- rendering

COLOR_WALL = 1
COLOR_PLAYER = 2
COLOR_GOAL = 3
COLOR_TRAIL = 4
COLOR_FRONTIER = 5
COLOR_PATH = 6
COLOR_CURRENT = 7


def init_colors():
    curses.start_color()
    curses.init_pair(COLOR_WALL, curses.COLOR_WHITE, curses.COLOR_BLACK)
    curses.init_pair(COLOR_PLAYER, curses.COLOR_YELLOW, curses.COLOR_BLACK)
    curses.init_pair(COLOR_GOAL, curses.COLOR_GREEN, curses.COLOR_BLACK)
    curses.init_pair(COLOR_TRAIL, curses.COLOR_CYAN, curses.COLOR_BLACK)
    curses.init_pair(COLOR_FRONTIER, curses.COLOR_MAGENTA, curses.COLOR_BLACK)
    curses.init_pair(COLOR_PATH, curses.COLOR_YELLOW, curses.COLOR_BLACK)
    curses.init_pair(COLOR_CURRENT, curses.COLOR_RED, curses.COLOR_BLACK)


def draw_maze(win, grid, overlay, origin=(1, 1)):
    """overlay: dict {(r, c) cell-coords: (char, color_pair)}"""
    oy, ox = origin
    for gy, row in enumerate(grid):
        for gx, ch in enumerate(row):
            win.addch(oy + gy, ox + gx, ch, curses.color_pair(COLOR_WALL) if ch == "#" else curses.A_NORMAL)
    for (r, c), (ch, color) in overlay.items():
        win.addch(oy + 2 * r + 1, ox + 2 * c + 1, ch, curses.color_pair(color) | curses.A_BOLD)


def fit_size(stdscr, rows, cols):
    """Shrink maze dimensions if the terminal is too small to display it."""
    max_y, max_x = stdscr.getmaxyx()
    avail_rows = (max_y - 5) // 2
    avail_cols = (max_x - 3) // 2
    return max(4, min(rows, avail_rows)), max(4, min(cols, avail_cols))


# ---------------------------------------------------------------- modes

def play_mode(stdscr, rows, cols, passages):
    grid = build_char_grid(rows, cols, passages)
    start, goal = (0, 0), (rows - 1, cols - 1)
    player = start
    trail = {start}
    moves = 0
    t0 = time.time()

    stdscr.nodelay(False)
    stdscr.keypad(True)
    key_moves = {
        curses.KEY_UP: (-1, 0), ord("w"): (-1, 0), ord("W"): (-1, 0),
        curses.KEY_DOWN: (1, 0), ord("s"): (1, 0), ord("S"): (1, 0),
        curses.KEY_LEFT: (0, -1), ord("a"): (0, -1), ord("A"): (0, -1),
        curses.KEY_RIGHT: (0, 1), ord("d"): (0, 1), ord("D"): (0, 1),
    }

    while True:
        stdscr.erase()
        overlay = {c: (".", COLOR_TRAIL) for c in trail}
        overlay[goal] = ("X", COLOR_GOAL)
        overlay[player] = ("@", COLOR_PLAYER)
        draw_maze(stdscr, grid, overlay)
        elapsed = time.time() - t0
        stdscr.addstr(0, 1, f"Reach the green X   |   moves: {moves}   time: {elapsed:0.1f}s   (q to quit)")
        stdscr.refresh()

        if player == goal:
            stdscr.addstr(len(grid) + 2, 1, f"Solved in {moves} moves, {elapsed:0.1f}s! "
                                             f"Press any key to continue.")
            stdscr.refresh()
            stdscr.getch()
            return

        key = stdscr.getch()
        if key in (ord("q"), ord("Q")):
            return
        if key in key_moves:
            dr, dc = key_moves[key]
            nxt = (player[0] + dr, player[1] + dc)
            if nxt in neighbors_of(player, passages):
                player = nxt
                trail.add(player)
                moves += 1


def solve_mode(stdscr, rows, cols, passages, algo, delay_ms=15):
    grid = build_char_grid(rows, cols, passages)
    start, goal = (0, 0), (rows - 1, cols - 1)
    overlay = {}
    visited_count = 0
    stdscr.nodelay(True)

    gen = solve(algo, start, goal, passages)
    result_path = None
    for event, payload in gen:
        key = stdscr.getch()
        if key in (ord("q"), ord("Q")):
            return

        if event == "visit":
            overlay[payload] = (".", COLOR_TRAIL)
            overlay[payload] = ("o", COLOR_CURRENT)
            visited_count += 1
        elif event == "frontier":
            if payload not in overlay:
                overlay[payload] = ("+", COLOR_FRONTIER)
        elif event == "done":
            result_path = payload
        elif event == "fail":
            pass

        stdscr.erase()
        ov = dict(overlay)
        ov[goal] = ("X", COLOR_GOAL)
        ov[start] = ("S", COLOR_PLAYER)
        draw_maze(stdscr, grid, ov)
        stdscr.addstr(0, 1, f"Algorithm: {algo.upper()}   visited: {visited_count}   (q to skip)")
        stdscr.refresh()
        curses.napms(delay_ms)

    if result_path:
        stdscr.nodelay(False)
        for cell in result_path:
            if cell not in (start, goal):
                overlay[cell] = ("*", COLOR_PATH)
            stdscr.erase()
            ov = dict(overlay)
            ov[goal] = ("X", COLOR_GOAL)
            ov[start] = ("S", COLOR_PLAYER)
            draw_maze(stdscr, grid, ov)
            stdscr.addstr(0, 1, f"Algorithm: {algo.upper()}   path length: {len(result_path)}")
            stdscr.refresh()
            curses.napms(20)
        stdscr.addstr(len(grid) + 2, 1,
                       f"{algo.upper()} solved it: visited {visited_count} cells, "
                       f"path length {len(result_path)}. Press any key to continue.")
        stdscr.nodelay(False)
        stdscr.refresh()
        stdscr.getch()


# ---------------------------------------------------------------- menu / main

def choose(stdscr, title, options):
    """options: list of (key_char, label). Returns the chosen key_char."""
    stdscr.nodelay(False)
    stdscr.erase()
    stdscr.addstr(1, 2, title, curses.A_BOLD)
    for i, (k, label) in enumerate(options):
        stdscr.addstr(3 + i, 4, f"[{k}] {label}")
    stdscr.addstr(4 + len(options), 2, "Press the key for your choice...")
    stdscr.refresh()
    valid = {k.lower() for k, _ in options}
    while True:
        ch = stdscr.getch()
        if ch == -1:
            continue
        c = chr(ch).lower() if 0 <= ch < 256 else ""
        if c in valid:
            return c


def run_mode_menu(stdscr, rows, cols, passages):
    """Loop the play/solve menu on one maze until the user asks for a new
    maze or quits. Returns 'new' or 'quit'."""
    while True:
        mode = choose(stdscr, f"MAZE QUEST — {rows}x{cols} maze", [
            ("1", "Play it yourself"),
            ("2", "Watch BFS solve (shortest path, ripples outward)"),
            ("3", "Watch DFS solve (tunnels deep, one corridor at a time)"),
            ("4", "Watch A* solve (heuristic-guided, usually fastest)"),
            ("n", "Generate a new maze"),
            ("q", "Quit"),
        ])
        if mode == "q":
            return "quit"
        elif mode == "n":
            return "new"
        elif mode == "1":
            play_mode(stdscr, rows, cols, passages)
        elif mode == "2":
            solve_mode(stdscr, rows, cols, passages, "bfs")
        elif mode == "3":
            solve_mode(stdscr, rows, cols, passages, "dfs")
        elif mode == "4":
            solve_mode(stdscr, rows, cols, passages, "astar")


def main(stdscr, args):
    curses.curs_set(0)
    init_colors()
    rng = random.Random(args.seed)

    while True:
        rows, cols = fit_size(stdscr, args.rows, args.cols)
        passages = generate_maze(rows, cols, rng)
        if run_mode_menu(stdscr, rows, cols, passages) == "quit":
            return


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Play or watch an algorithm solve a random maze.")
    parser.add_argument("--seed", type=int, default=None, help="random seed for a reproducible maze")
    parser.add_argument("--rows", type=int, default=15, help="maze rows (auto-shrinks to fit terminal)")
    parser.add_argument("--cols", type=int, default=25, help="maze columns (auto-shrinks to fit terminal)")
    cli_args = parser.parse_args()
    curses.wrapper(main, cli_args)
