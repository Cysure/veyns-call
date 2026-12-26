//! Proves the Rust engine reads and writes the same signatures and keys as the old Node engine,
//! so an identity created by the old app keeps working.
use palmwire_engine::pq;
use serde_json::Value;

#[test]
fn keys_signatures_and_canonical_json_match_the_old_engine() {
    let f: Value = serde_json::from_str(include_str!("fixtures/js-compat.json")).unwrap();
    let seed = pq::unb64(f["seed"].as_str().unwrap()).unwrap();
    let keys = pq::keys_from_seed(&seed);
    assert_eq!(keys.sig_pub, f["keys"]["sigPub"].as_str().unwrap(), "same public key from the same seed");
    assert_eq!(keys.sig_sec, f["keys"]["sigSec"].as_str().unwrap(), "same expanded secret key");
    assert_eq!(pq::canonical_json(&f["payload"]), f["canonical"].as_str().unwrap());
    assert!(pq::verify(&keys.sig_pub, "call", &f["payload"], f["sig"].as_str().unwrap()), "a signature from the old engine verifies");
    let mine = pq::sign(f["keys"]["sigSec"].as_str().unwrap(), "call", &f["payload"]);
    assert!(pq::verify(&keys.sig_pub, "call", &f["payload"], &mine), "the old secret key signs in Rust");
}
