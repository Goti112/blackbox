mod ebpf; mod fswatch; mod logs; mod model; mod procfs; mod recorder; mod redact; mod store; mod util;
fn main(){
    let c=recorder::Config{dir:std::env::args().nth(1).unwrap().into(),interval_ms:1000,limits:Default::default(),watch:vec![],logs:vec![],no_ebpf:std::env::args().nth(2).is_some(),quiet:false};
    if std::env::var("DUMP").is_ok(){ let d=store::load(&c.dir,0,i64::MAX,&|_|true).unwrap(); for e in d.events{ if !matches!(e.k,model::Kind::Snapshot{..}){println!("{}",serde_json::to_string(&e).unwrap());}} println!("series {} corrupt {}",d.series.len(),d.corrupt); return;}
    recorder::run(c).unwrap();
}
