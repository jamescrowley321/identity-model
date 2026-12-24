//! Rust runner for the shared pure-logic vectors (`spec/vectors/*.json`).
//!
//! A pure-logic vector names an `input.operation` and has no `http` or
//! `http_sequence`: it runs in-process and its `expect.result` is checked.
//! HTTP vectors in the same files run in `live::spec_http_vectors` against
//! the node-oidc fixture.
//! The Python and Go runners execute the same vectors.

use std::collections::{BTreeMap, HashSet};

use rs_identity_model::token::s256_challenge;
use rs_identity_model::{
    IdentityError, PkceChallenge, StateError, authorization_url, validate_state,
};
use serde_json::{Value, json};

const VECTORS_DIR: &str = "../spec/vectors";
/// Capabilities rs-identity-model does not implement; their vectors are
/// skipped rather than failing as "no runner".
const NOT_IMPLEMENTED: &[&str] = &["dpop"]; // #675

/// A runner gets the vector label, its `input` and its `expect`.
type OperationRunner = fn(&str, &Value, &Value);

/// Operations that check a reject outcome themselves; every other operation
/// must expect accept.
const REJECTING: &[&str] = &["authorization_url", "validate_state"];

/// The dispatch table is also the source of truth for the skip guard.
fn operation_runner(operation: &str) -> Option<OperationRunner> {
    match operation {
        "generate_code_verifier" => Some(|label, _input, expect| {
            let result = &expect["result"];
            let min = result["min_length"].as_u64().expect("min_length");
            let max = result["max_length"].as_u64().expect("max_length");
            let alphabet = result["alphabet"].as_str().expect("alphabet");
            let samples = result["distinct_samples"]
                .as_u64()
                .expect("distinct_samples");
            assert!(samples >= 2, "{label}: distinct_samples = {samples}");
            let mut seen = HashSet::new();
            for _ in 0..samples {
                let verifier = PkceChallenge::generate().expect("generate").code_verifier;
                let len = verifier.len() as u64;
                assert!((min..=max).contains(&len), "{label}: verifier length {len}");
                assert!(
                    verifier.chars().all(|c| alphabet.contains(c)),
                    "{label}: verifier {verifier:?} outside the alphabet"
                );
                assert!(
                    seen.insert(verifier.clone()),
                    "{label}: verifier {verifier:?} generated twice"
                );
            }
        }),
        "s256_challenge" => Some(|label, input, expect| {
            let result = &expect["result"];
            let verifier = input["code_verifier"].as_str().expect("code_verifier");
            assert_eq!(
                Some(&json!(s256_challenge(verifier))),
                result.get("code_challenge"),
                "{label}: code_challenge"
            );
        }),
        "authorization_url" => Some(run_authorization_url),
        "validate_state" => Some(run_validate_state),
        _ => None,
    }
}

/// ACG-007 / ACG-008 against `authorization_url`.
fn run_authorization_url(label: &str, input: &Value, expect: &Value) {
    let text = |name: &str| input[name].as_str().map(str::to_string);
    let mut builder = authorization_url(
        &text("authorization_endpoint").expect("authorization_endpoint"),
        &text("client_id").expect("client_id"),
        &text("redirect_uri").expect("redirect_uri"),
    );
    if let Some(scope) = text("scope") {
        builder = builder.scope(&scope);
    }
    if let Some(response_type) = text("response_type") {
        builder = builder.response_type(&response_type);
    }
    if let Some(state) = text("state") {
        builder = builder.state(&state);
    }
    if let Some(nonce) = text("nonce") {
        builder = builder.nonce(&nonce);
    }
    let challenge = text("code_challenge");
    let method = text("code_challenge_method");
    if challenge.is_some() || method.is_some() {
        builder = builder.code_challenge(
            challenge.as_deref().unwrap_or_default(),
            method.as_deref().unwrap_or_default(),
        );
    }
    for (name, value) in input["extra_params"].as_object().into_iter().flatten() {
        let value = value
            .as_str()
            .unwrap_or_else(|| panic!("{label}: extra_params.{name} is not a string"));
        builder = builder.extra_param(name, value);
    }
    let result = builder.build();

    if expect["outcome"] == "reject" {
        let err = result.expect_err(&format!("{label}: built a URL, want a refusal"));
        match expect["error"].as_str() {
            Some("protocol_parameter") => {
                let IdentityError::ProtocolParameter { reason, parameter } = &err else {
                    panic!("{label}: {err:?}, want IdentityError::ProtocolParameter");
                };
                assert_eq!(
                    (reason.to_string(), parameter.as_str()),
                    (
                        expect["reason"].as_str().expect("reason").to_string(),
                        expect["parameter"].as_str().expect("parameter")
                    ),
                    "{label}"
                );
            }
            Some("invalid_argument") => assert!(
                matches!(err, IdentityError::Configuration(_)),
                "{label}: {err:?}, want IdentityError::Configuration"
            ),
            other => panic!("{label}: unknown expected error {other:?}"),
        }
        return;
    }
    let url = result.unwrap_or_else(|e| panic!("{label}: {e:?}"));
    let mut parsed = url::Url::parse(&url).unwrap_or_else(|e| panic!("{label}: {url}: {e}"));
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    let params: BTreeMap<String, String> = pairs.iter().cloned().collect();
    assert_eq!(
        params.len(),
        pairs.len(),
        "{label}: repeated parameter in {url}"
    );
    parsed.set_query(None);
    assert_eq!(
        json!({"endpoint": parsed.to_string(), "params": params}),
        expect["result"],
        "{label}"
    );
}

/// ACG-009 against `validate_state`. A null received state is `""` in Rust.
fn run_validate_state(label: &str, input: &Value, expect: &Value) {
    let received = input["received"].as_str().unwrap_or_default();
    let expected = input["expected"].as_str().expect("expected");
    let got = validate_state(received, expected);
    let want = match expect["error"].as_str() {
        None => Ok(()),
        Some("missing_state") => Err(IdentityError::State(StateError::Missing)),
        Some("state_mismatch") => Err(IdentityError::State(StateError::Mismatch)),
        Some(other) => panic!("{label}: unknown expected error {other:?}"),
    };
    assert_eq!(
        expect["outcome"] == "accept",
        want.is_ok(),
        "{label}: outcome"
    );
    assert_eq!(got, want, "{label}");
}

fn assert_skip_has_no_runner(capability: &str, spec: &Value) {
    for case in spec["tests"].as_array().expect("tests") {
        for vector in case["vectors"].as_array().into_iter().flatten() {
            if vector.get("http").is_some() || vector.get("http_sequence").is_some() {
                continue;
            }
            if let Some(operation) = vector["input"]["operation"].as_str() {
                assert!(
                    operation_runner(operation).is_none(),
                    "{capability}: operation {operation:?} has a runner; remove it from NOT_IMPLEMENTED"
                );
            }
        }
    }
}

#[test]
#[should_panic(expected = "remove it from NOT_IMPLEMENTED")]
fn implemented_logic_cannot_be_skipped() {
    assert_skip_has_no_runner(
        "dpop",
        &json!({"tests": [{"vectors": [{"input": {"operation": "s256_challenge"}}]}]}),
    );
}

#[test]
fn spec_logic_vectors() {
    let mut files: Vec<_> = std::fs::read_dir(VECTORS_DIR)
        .expect("read spec/vectors")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let mut executed = 0;
    for file in files {
        let capability = file
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("file name");
        let spec: Value =
            serde_json::from_str(&std::fs::read_to_string(&file).expect("read vector file"))
                .unwrap_or_else(|e| panic!("parse {}: {e}", file.display()));
        if NOT_IMPLEMENTED.contains(&capability) {
            assert_skip_has_no_runner(capability, &spec);
            continue;
        }
        let cases = spec["tests"]
            .as_array()
            .unwrap_or_else(|| panic!("{}: no tests", file.display()));
        for case in cases {
            let id = case["id"].as_str().expect("case id");
            for (idx, v) in case["vectors"].as_array().into_iter().flatten().enumerate() {
                let Some(operation) = v["input"].get("operation").and_then(Value::as_str) else {
                    continue;
                };
                // An HTTP vector that names an operation runs in spec_http_vectors.
                if v.get("http").is_some() || v.get("http_sequence").is_some() {
                    continue;
                }
                let key = v["name"]
                    .as_str()
                    .map_or_else(|| idx.to_string(), String::from);
                let label = format!("{id} ({key})");
                if !REJECTING.contains(&operation) {
                    assert_eq!(v["expect"]["outcome"], "accept", "{label}: outcome");
                }
                let runner = operation_runner(operation)
                    .unwrap_or_else(|| panic!("{label}: no runner for operation {operation:?}"));
                runner(&label, &v["input"], &v["expect"]);
                executed += 1;
            }
        }
    }
    assert!(executed > 0, "no pure-logic vectors executed");
}
