// Host-side smoke check: compile every pattern the reader uses and run one input through each entry
// point. Used while porting; not part of the shipped artifact.
#[path = "../engine.rs"] mod engine;
#[path = "../json.rs"] mod json;
#[path = "../core.rs"] mod core;
#[path = "../parsers.rs"] mod parsers;

fn main() {
    let all = parsers::All { parsers: parsers::P::new(), core: core::Engine::new(), pats: core::Pats::new() };
    println!("patterns compiled");
    let r = parsers::parse_source(&all, "RSA-1024\nECDSA P-256\n");
    println!("list mode {} items {}", r.mode, r.items.len());
    let c = all.core.classify("RSA-1024");
    println!("classify {} {}", c.status, c.cls);
}
