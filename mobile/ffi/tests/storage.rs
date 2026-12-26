//! The phone's storage calls over the bindings' own types.
#![allow(clippy::unwrap_used, reason = "a test stops where it fails")]

use budlum_mobile_ffi::storage::{
    storage_get, storage_put, storage_read, StorageDevice, StorageError, StorageProgress,
    StoragePut,
};
use std::sync::{Arc, Mutex};

// The chain in memory the client's own tests run against.
#[path = "../../../crates/bud-client/tests/support/mod.rs"]
#[allow(dead_code, reason = "the client's tests use the rest")]
mod support;

use bud_client::blocking::Device as _;

#[derive(Default)]
struct App {
    chain: support::Chain,
    stages: Mutex<Vec<String>>,
}

impl StorageDevice for App {
    fn call(&self, method: String, params: String) -> Result<String, StorageError> {
        let params = serde_json::from_str(&params).unwrap();
        self.chain
            .call(&method, &params)
            .map(|v| v.to_string())
            .map_err(|reason| StorageError::Failed { reason })
    }

    fn register(&self, registration: String) -> Result<(), StorageError> {
        let answer: serde_json::Value = serde_json::from_str(&registration).unwrap();
        let record = serde_json::from_value(answer["record"].clone()).unwrap();
        self.chain.include(&record, &[]);
        Ok(())
    }

    fn progress(&self, progress: StorageProgress) {
        self.stages.lock().unwrap().push(progress.stage);
    }
}

#[test]
fn a_phone_stores_a_file_and_reads_it_back() {
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let content = support::noise(150_000);
    std::fs::write(at("video"), &content).unwrap();
    let app: Arc<App> = Arc::default();
    let put = |key: Option<Vec<u8>>| {
        storage_put(
            app.clone(),
            at("video"),
            at("."),
            StoragePut {
                class: "kale".to_owned(),
                days: 30,
                salt: key.as_ref().map(|_| vec![4; 32]),
                key,
                registered: false,
                sources: None,
            },
        )
        .unwrap()
    };
    let open = put(None);
    assert_eq!(open.undelivered, 0);
    let len = storage_get(app.clone(), open.object.clone(), None, at("copy")).unwrap();
    assert_eq!(len, content.len() as u64);
    assert_eq!(std::fs::read(at("copy")).unwrap(), content);
    let range = storage_read(app.clone(), open.object.clone(), 1_000, 9_000).unwrap();
    assert_eq!(range, content.get(1_000..9_000).unwrap());
    assert!(storage_read(app.clone(), open.object, 0, 9 << 20).is_err());

    let sealed = put(Some(vec![5; 32]));
    let wrong = storage_get(
        app.clone(),
        sealed.object.clone(),
        Some(vec![6; 32]),
        at("no"),
    );
    assert!(wrong.is_err());
    assert!(!std::path::Path::new(&at("no")).exists());
    assert!(!std::path::Path::new(&at("no.part")).exists());
    storage_get(app.clone(), sealed.object, Some(vec![5; 32]), at("own")).unwrap();
    assert_eq!(std::fs::read(at("own")).unwrap(), content);
    let stages = app.stages.lock().unwrap();
    // An open file is drawn as a film first, a sealed one never is.
    assert_eq!(stages.first().map(String::as_str), Some("filming"));
    assert!(stages.iter().any(|s| s == "coding"));
}
