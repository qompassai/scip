// FIXTURE Q4 — hand count of `.expect(...)` method-call expressions = 5.
// Same definitional rule as Q1 with field name exactly `expect`.

fn main() {
    let opt = Some(1);
    let res: Result<i32, ()> = Ok(2);

    let _a = opt.expect("a");                    // 1
    let _b = res.expect("b");                    // 2
    let _c = Some(3).expect("c");                // 3
    let _d = opt.map(|x| x + 1).expect("d");     // 4 chained receiver
    let _e = (|| res.expect("e"))();             // 5 closure body

    // Adversarial — all must count 0:
    // ghost.expect("in a comment")
    let _s = "ghost.expect(\"in a string\")";
    let _f = opt.expect_or_default();            // different method name
    fn expect() {}                               // a fn named expect, not a call
    let _g = expect;                             // path reference, not a call
}
