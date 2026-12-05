# Phase 4 — Scorecard Engine (guide §3 / FR-8):
# Final = (S + E + M + A + H) / 5
# S: 100 - severity penalties (Critical 25, High 15, Medium 8, Low 3)
# M: Maintainability Index via radon (py) / lizard (js, java)
# E: 100 - complexity + anti-pattern penalties (CC>15: -5, O(n^2)/unbuffered I/O: -10)
# A: file size, circular imports, class coupling, layer separation
# H: guarded inputs / total entry points * 100
