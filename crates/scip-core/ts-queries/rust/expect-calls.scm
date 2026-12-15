; Q4: `.expect(...)` method-call expressions. Same shape as Q1 with
; field name exactly "expect".
(
  (call_expression
    function: (field_expression
      field: (field_identifier) @method)) @cap
  (#eq? @method "expect")
)
