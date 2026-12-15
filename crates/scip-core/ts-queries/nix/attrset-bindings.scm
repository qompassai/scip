; Q6: attribute-set bindings — `binding` nodes whose binding_set is
; owned by an attrset_expression or a rec_attrset_expression.
; tree-sitter-nix also uses `binding` under a let_expression's
; binding_set; those are deliberately NOT counted (definitional
; choice, stated in the fixture). `inherit` is a distinct node kind
; and never matches.
[
  (attrset_expression
    (binding_set
      (binding) @cap))
  (rec_attrset_expression
    (binding_set
      (binding) @cap))
]
