// FIXTURE Q1 — hand count of `.unwrap()` method-call expressions = 10.
// Definition: a call_expression whose function is a field_expression with
// field name exactly `unwrap`. Token trees (macro bodies), comments, and
// string literals contain no call_expression nodes and count 0.

fn pair(a: i32, b: i32) -> i32 { a + b }

fn main() {
    let opt = Some(3);
    let res: Result<i32, ()> = Ok(4);
    let nested: Option<Option<i32>> = Some(Some(5));
    let v = vec![Some(6)];

    let _a = Some(1).unwrap();              // 1
    let _b = opt.unwrap();                  // 2
    let _c = res.unwrap();                  // 3
    let _d = nested.unwrap().unwrap();      // 4, 5 (chained)
    let _e = pair(opt.unwrap(), res.unwrap()); // 6, 7 (nested args)
    let _f = (opt).unwrap();                // 8 (parenthesised receiver)
    let _g = v.into_iter().next().unwrap(); // 9 (chained receiver)
    let _h = (|| opt.unwrap())();           // 10 (closure body)

    // Adversarial — all must count 0:
    // ghost.unwrap() in a comment
    let _s1 = "ghost.unwrap() in a string";
    let _s2 = r#"ghost.unwrap() in a raw string"#;
    let _i = opt.unwrap_or(0);              // different method name
    let _j = opt.unwrap_err_or_default();   // name with unwrap prefix only
    let unwrap = 42;                        // variable named unwrap
    let _k = unwrap + 1;                    // not a call
    println!("{}", opt.unwrap_or(9));       // macro token tree + wrong name
    let _u = Option::unwrap(opt);          // UFCS: call, not a method call
}

macro_rules! unwrap_it {
    () => {
        ghost.unwrap()  // inside macro definition token tree: 0
    };
}
