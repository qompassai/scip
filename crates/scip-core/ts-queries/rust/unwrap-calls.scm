; Q1: `.unwrap()` method-call expressions.
; A call_expression whose function is a field_expression whose field
; name is exactly "unwrap". UFCS (Option::unwrap(x)) is a call whose
; function is a scoped_identifier, not a field_expression: excluded.
; Comments, strings, and macro token trees contain no call_expression
; nodes and count 0 by construction.
(
  (call_expression
    function: (field_expression
      field: (field_identifier) @method)) @cap
  (#eq? @method "unwrap")
)
