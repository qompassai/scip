; Q2: unsafe blocks. tree-sitter-rust 0.24 names this node
; `unsafe_block` (not unsafe_expression). unsafe fn / unsafe impl /
; unsafe trait carry `unsafe` as a modifier on other node kinds and
; are not captured. This query runs in spans mode: the counter also
; sums the lines each captured block spans (end_row - start_row + 1).
(unsafe_block) @cap
