// SPDX-License-Identifier: MPL-2.0
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::{Engine, engine::general_purpose::STANDARD};
use lipt::{config::{Config, now}, personal};
use serde_json::{Value, json};
use std::{ffi::OsString, fs};

fn signed(key: &PqdsaKeyPair, generation: u64, expires: i64, port: u16) -> Vec<u8> {
    let body = json!({"version":2,"generation":generation,"expires":expires,"routes":[
        {"ip":"1.1.1.1","name":"lipt-gateway.test","mode":"tcp","alpn":"h2","port":port}
    ]}).to_string();
    let mut sig=vec![0; ML_DSA_65_SIGNING.signature_len()];
    key.sign(&[b"LIPT/2 profile\0".as_slice(),body.as_bytes()].concat(), &mut sig).unwrap();
    json!({"body":body,"sig":STANDARD.encode(sig)}).to_string().into_bytes()
}

#[test]
fn file_import_survives_reopen_and_rejects_untrusted_updates() {
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let stranger = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let expires=now().unwrap()+300;
    let initial=signed(&key,1,expires,24443);
    let config=json!({"role":"client","packet_fd":3,"cert":"","token":"",
        "public_h2":true,"internet":true,"issuer":STANDARD.encode(key.public_key().as_ref()),
        "profile":STANDARD.encode(&initial)});
    let mut cfg: Config=serde_json::from_value(config.clone()).unwrap();
    let dir=tempfile::tempdir().unwrap();
    let cache=dir.path().join("app/routes.liptprofile");
    let file=dir.path().join("import.liptprofile");
    let args=[OsString::from("import"),file.as_os_str().to_owned()];
    let update=signed(&key,2,expires,24444);
    fs::write(&file,&update).unwrap();
    personal::manage(&mut cfg,&args,&cache).unwrap();
    personal::manage(&mut cfg,&args,&cache).unwrap();
    let mut restarted:Config=serde_json::from_value(config).unwrap();
    personal::select(&mut restarted,&cache).unwrap();
    assert_eq!(STANDARD.decode(restarted.profile).unwrap(),update);
    let mut extra:Value=serde_json::from_slice(&update).unwrap();
    extra["token"]="unused test field".into();
    let mut tampered:Value=serde_json::from_slice(&update).unwrap();
    tampered["body"]=tampered["body"].as_str().unwrap().replace("24444","24443").into();
    for invalid in [initial, signed(&key,2,expires,24443),signed(&stranger,3,expires,24443),
        signed(&key,3,now().unwrap()-3,24443),tampered.to_string().into_bytes(),
        extra.to_string().into_bytes(),br#"{"role":"gateway","token":"test"}"#.to_vec(),vec![0;32769]] {
        fs::write(&file,invalid).unwrap();
        assert!(personal::manage(&mut cfg,&args,&cache).is_err());
        assert_eq!(fs::read(&cache).unwrap(),update);
    }
}
