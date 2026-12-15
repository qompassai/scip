; Q3: impl blocks — every impl_item node, at any nesting depth
; (including inside function bodies). Impls inside macro token trees
; produce no impl_item node and are excluded by construction.
(impl_item) @cap
