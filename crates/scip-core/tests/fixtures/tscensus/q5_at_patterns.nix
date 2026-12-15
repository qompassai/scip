# FIXTURE Q5-AT — hand counts: Q5 function definitions = 5;
# Q6 attribute-set bindings = 5.
# The @-pattern lambda forms below (a, b, c) are the forms the
# ast-grep CLI pattern `$A: $$$B` silently missed on the real tree
# in the 2026-12-15 bake-off (233 counted vs 237 true): its $A does
# not bind the composite `name@{formals}` / `{formals}@name`
# parameter as one unit. The estate counter counts by node kind
# (function_expression), which covers every lambda form by
# construction; this fixture pins that coverage so a future query
# change cannot lose it silently — the bake-off's Divergence 2,
# inverted into a regression test.
{
  a = inputs@{ nixpkgs, ... }: nixpkgs; # 1 @-pattern, name-first
  b = { ... }@attrs: attrs; # 2 @-pattern, set-first
  c = { pkgs, lib, ... }@args: args; # 3 @-pattern, set-first, named formals
  d = x: x; # 4 plain lambda
  e = { lib }: lib; # 5 plain formals lambda
}
