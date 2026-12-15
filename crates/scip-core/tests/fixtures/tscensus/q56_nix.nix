# FIXTURE Q5/Q6 — tree-sitter-nix.
# Q5 hand count of function definitions = 3.
#   Definition: function_expression nodes (lambda forms: `x: ...`,
#   `{ ... }: ...`, `x@{ ... }: ...`). The file-level argument pattern
#   counts: this whole file is one function_expression.
# Q6 hand count of attribute-set bindings = 11.
#   Definition: `binding` nodes whose binding_set is owned by an
#   attrset_expression or rec_attrset_expression. Outer set: name,
#   nested, list, fn, recset, fromList, text, withLet = 8; plus inner
#   (nested set), z (rec set), q (set in a list) = 11. `let` bindings
#   (binding under a let_expression's binding_set) and `inherit` are
#   NOT counted — including the let inside the withLet value below,
#   whose binding sits under an attrset binding's value and must still
#   not count. Definitional choice, stated here because the grammar
#   uses `binding` for both.
{ pkgs, lib }:
let
  a = 1; # let binding: NOT a Q6 count
  f = x: x + 1; # function_expression #2; let binding, not Q6
in
{
  name = "x"; # outer binding
  nested = {
    inner = 2; # binding in nested attrset
  };
  list = [ 1 2 ]; # outer binding
  fn = y: y * 2; # outer binding; function_expression #3
  recset = rec {
    z = 3; # binding in rec attrset
  };
  fromList = [
    {
      q = 9; # binding: attrset inside a list is still an attrset
    }
  ];
  withLet = let
    b = 1; # let binding under an attrset value: NOT a Q6 count
  in
  b; # withLet itself IS an outer binding
  inherit (pkgs) hello; # inherit: NOT a binding node, 0
  # ghost = 1; in a comment: 0
  text = "ghost = 2; in a string: 0"; # outer binding
}
