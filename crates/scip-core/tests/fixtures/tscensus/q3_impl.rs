// FIXTURE Q3 — hand count of `impl` blocks = 5.
// Definition: an impl_item node anywhere in the parse tree (including
// inside a function body). Impls inside macro token trees count 0.

struct Foo;
struct Bar<T>(T);
trait Speak { fn speak(&self); }

impl Foo {}                              // 1 inherent
impl Speak for Foo {                     // 2 trait impl
    fn speak(&self) {}
}
impl<T> Bar<T> {                         // 3 generic inherent
    fn get(&self) -> &T { &self.0 }
}
impl Default for Foo {                   // 4 trait impl with body
    fn default() -> Self { Foo }
}

fn container() {
    struct Local;
    impl Local {                         // 5 impl inside a fn body
        fn hi(&self) {}
    }
    let _l = Local;
    let _s = "impl Phantom {} in a string";  // 0
    // impl Commented {} in a comment        // 0
}

macro_rules! make_impl {
    () => {
        impl Foo { fn ghost(&self) {} }  // token tree: 0
    };
}
