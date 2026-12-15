; Q5: Nix function definitions — every function_expression node
; (covers `x: ...`, `{ ... }: ...`, and both @-pattern forms
; `x@{ ... }: ...` and `{ ... }@x: ...`; the grammar uses this
; single node kind for all lambda forms, which is exactly why the
; kind-shaped query cannot silently miss the @-pattern forms the
; way a text pattern can — the bake-off's Divergence 2).
(function_expression) @cap
