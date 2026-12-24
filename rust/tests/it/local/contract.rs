//! The Rust column of the public contract manifest (`spec/contract/*.json`)
//! checked against the crate's public API, and the configuration-error
//! contract vectors (`spec/vectors/configuration-errors.json`).
//!
//! Two tests:
//!
//! - [`contract_drift`] probes every `rust.entry_points[i]` and every input
//!   that is `required: always` or `must: true`. A `matches` item whose probe
//!   is not satisfied fails; a `diverges`/`missing` item whose probe is not
//!   satisfied is a known gap (printed with its issues); a `diverges`/`missing`
//!   item whose probe *is* satisfied fails, so the manifest must be flipped.
//! - [`contract_vectors`] runs every configuration-error vector (`empty` /
//!   `omitted`) for every case, with the case-level expectation read from the
//!   manifest's `rust` status of the input the case names.
//!
//! For a `must` input the drift probe is the configuration-error case for
//! that input (every one of its vectors), so the two tests share one runner.
//! "Refused" means `Err` before any request: HTTP clients point at a local
//! `wiremock` server that must record zero requests. A required positional
//! argument cannot be left out of a Rust call, so the `omitted` form of such
//! an input is met by the signature, pinned here by a function that calls the
//! entry point with that argument (a signature change breaks compilation).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rs_identity_model::token::s256_challenge;
use rs_identity_model::{
    AuthorizationUrlBuilder, BoxedClaimsValidator, CombineMode, DiscoveryClient, DiscoveryError,
    DpopAlgorithm, DpopKey, DpopProofOptions, DpopVerifyOptions, IdTokenNonce,
    IdTokenValidationOptions, IdentityError, Introspection, IntrospectionClient, JsonWebKeySet,
    JwksClient, PkceChallenge, ProtocolParameterReason, ProviderMetadata, RevocationClient,
    TOKEN_TYPE_ACCESS_TOKEN, TOKEN_TYPE_JWT, TokenClient, TokenClientBuilder, TokenExchangeRequest,
    TokenResponse, UserInfoClient, UserInfoResponse, ValidationOptions, authorization_url,
    combine_claims_validators, dpop_ath, jwk_thumbprint, require_claim_value, require_claims,
    require_scopes, validate_id_token, validate_token_with_jwks, verify_bound_proof, verify_proof,
};
use serde::Deserialize;
use serde_json::{Value, json};
use wiremock::MockServer;

const CONTRACT_DIR: &str = "../spec/contract";
const SCHEMA_FILE: &str = "contract.schema.json";
const CONFIGURATION_VECTORS: &str = "../spec/vectors/configuration-errors.json";

// ---------------------------------------------------------------------------
// Manifest model: the schema's shape in typed form.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capability {
    #[serde(rename = "$schema")]
    schema: Option<String>,
    capability: String,
    title: String,
    spec: Vec<Citation>,
    #[serde(default)]
    vectors: Vec<String>,
    #[serde(default)]
    notes: Vec<String>,
    python: PythonColumn,
    go: Language,
    rust: Language,
    inputs: Vec<Input>,
    errors: Vec<ErrorItem>,
    #[serde(default)]
    todo: Vec<Todo>,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Citation {
    #[serde(rename = "ref")]
    reference: String,
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PythonColumn {
    entry_points: Vec<PythonEntryPoint>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PythonEntryPoint {
    sync: String,
    aio: Option<String>,
    signature: Option<String>,
    returns: Option<String>,
    failure: Failure,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Failure {
    Raises,
    Response,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Language {
    package: Option<String>,
    entry_points: Vec<LanguageItem>,
    #[serde(default)]
    extra_entry_points: Vec<ExtraEntryPoint>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtraEntryPoint {
    name: String,
    note: Option<String>,
    #[serde(default)]
    issues: Vec<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Matches,
    Diverges,
    Missing,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LanguageItem {
    name: Option<String>,
    status: Status,
    note: Option<String>,
    #[serde(default)]
    issues: Vec<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Required {
    Always,
    Conditional,
    Optional,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    name: String,
    python: String,
    required: Required,
    condition: Option<String>,
    keyword_only: Option<bool>,
    default: Option<Value>,
    missing: String,
    empty: Option<String>,
    must: Option<bool>,
    spec: Vec<Citation>,
    go: LanguageItem,
    rust: LanguageItem,
    python_status: Option<LanguageItem>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorItem {
    kind: String,
    python: String,
    when: String,
    go: LanguageItem,
    rust: LanguageItem,
    python_status: Option<LanguageItem>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Todo {
    topic: String,
    note: String,
    #[serde(default)]
    issues: Vec<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    id: String,
    rule: String,
    spec: Vec<Citation>,
    #[serde(default)]
    vectors: Vec<String>,
    python_status: Option<LanguageItem>,
    go: LanguageItem,
    rust: LanguageItem,
}

/// Collects shape violations (the schema keywords serde cannot express:
/// minLength, minItems, minimum, pattern, if/then).
struct Shape<'a> {
    file: &'a str,
    problems: Vec<String>,
}

impl Shape<'_> {
    fn fail(&mut self, path: &str, what: &str) {
        self.problems.push(format!("{}: {path}: {what}", self.file));
    }

    fn text(&mut self, path: &str, value: &str) {
        if value.is_empty() {
            self.fail(path, "must not be empty");
        }
    }

    fn opt_text(&mut self, path: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.text(path, value);
        }
    }

    fn issues(&mut self, path: &str, issues: &[u64]) {
        if issues.contains(&0) {
            self.fail(path, "issue numbers start at 1");
        }
    }

    fn citations(&mut self, path: &str, citations: &[Citation]) {
        for (i, c) in citations.iter().enumerate() {
            self.text(&format!("{path}/{i}/ref"), &c.reference);
            if c.url.as_deref().is_some_and(|u| !u.contains("://")) {
                self.fail(&format!("{path}/{i}/url"), "not a URI");
            }
        }
    }

    fn item(&mut self, path: &str, item: &LanguageItem) {
        self.opt_text(&format!("{path}/name"), item.name.as_deref());
        self.opt_text(&format!("{path}/note"), item.note.as_deref());
        self.issues(&format!("{path}/issues"), &item.issues);
        if item.status != Status::Matches && item.note.is_none() {
            self.fail(path, "a diverges/missing item needs a note");
        }
    }

    fn language(&mut self, path: &str, language: &Language) {
        if language.entry_points.is_empty() {
            self.fail(&format!("{path}/entry_points"), "needs at least one item");
        }
        for (i, item) in language.entry_points.iter().enumerate() {
            self.item(&format!("{path}/entry_points/{i}"), item);
        }
        for (i, extra) in language.extra_entry_points.iter().enumerate() {
            let at = format!("{path}/extra_entry_points/{i}");
            self.text(&format!("{at}/name"), &extra.name);
            self.opt_text(&format!("{at}/note"), extra.note.as_deref());
            self.issues(&format!("{at}/issues"), &extra.issues);
        }
        self.opt_text(&format!("{path}/package"), language.package.as_deref());
    }
}

/// `^[a-z0-9]+(-[a-z0-9]+)*$` (or with `_` as the separator).
fn is_slug(value: &str, separator: char) -> bool {
    !value.is_empty()
        && value.split(separator).all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
}

/// `^<prefix>[A-Za-z_][A-Za-z0-9_]*$`.
fn is_dotted_name(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|name| {
        name.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// `^[A-Z]+-[0-9]{3}$`.
fn is_vector_id(value: &str) -> bool {
    value.split_once('-').is_some_and(|(prefix, number)| {
        !prefix.is_empty()
            && prefix.chars().all(|c| c.is_ascii_uppercase())
            && number.len() == 3
            && number.chars().all(|c| c.is_ascii_digit())
    })
}

impl Capability {
    fn check_shape(&self, shape: &mut Shape<'_>) {
        shape.opt_text("$schema", self.schema.as_deref());
        if !is_slug(&self.capability, '-') {
            shape.fail("capability", "not a lowercase slug");
        }
        shape.text("title", &self.title);
        if self.spec.is_empty() {
            shape.fail("spec", "needs at least one citation");
        }
        shape.citations("spec", &self.spec);
        for (i, v) in self.vectors.iter().enumerate() {
            let ok = v
                .strip_prefix("spec/vectors/")
                .and_then(|f| f.strip_suffix(".json"))
                .is_some_and(|stem| is_slug(stem, '-'));
            if !ok {
                shape.fail(&format!("vectors/{i}"), "not a spec/vectors/*.json path");
            }
        }
        for (i, n) in self.notes.iter().enumerate() {
            shape.text(&format!("notes/{i}"), n);
        }
        if self.python.entry_points.is_empty() {
            shape.fail("python/entry_points", "needs at least one item");
        }
        for (i, ep) in self.python.entry_points.iter().enumerate() {
            let at = format!("python/entry_points/{i}");
            if !is_dotted_name(&ep.sync, "py_identity_model.") {
                shape.fail(&format!("{at}/sync"), "not a py_identity_model name");
            }
            if ep
                .aio
                .as_deref()
                .is_some_and(|aio| !is_dotted_name(aio, "py_identity_model.aio."))
            {
                shape.fail(&format!("{at}/aio"), "not a py_identity_model.aio name");
            }
            // `signature` and `returns` are free strings (no minLength).
            let _free_text = (&ep.signature, &ep.returns);
            match ep.failure {
                Failure::Raises | Failure::Response => {}
            }
        }
        shape.language("go", &self.go);
        shape.language("rust", &self.rust);
        let mut input_names = BTreeSet::new();
        for input in &self.inputs {
            let at = format!("inputs/{}", input.name);
            if !input_names.insert(input.name.as_str()) {
                shape.fail(
                    &at,
                    "duplicate input: a later status would hide the earlier one",
                );
            }
            shape.text(&format!("{at}/name"), &input.name);
            shape.text(&format!("{at}/python"), &input.python);
            shape.text(&format!("{at}/missing"), &input.missing);
            shape.opt_text(&format!("{at}/empty"), input.empty.as_deref());
            if matches!(input.required, Required::Conditional) && input.condition.is_none() {
                shape.fail(&at, "a conditional input needs a condition");
            }
            // `condition`, `keyword_only` and `default` carry no constraint.
            let _unconstrained = (&input.condition, input.keyword_only, &input.default);
            if input.must == Some(true) && input.spec.is_empty() {
                shape.fail(&format!("{at}/spec"), "a must input needs a citation");
            }
            shape.citations(&format!("{at}/spec"), &input.spec);
            shape.item(&format!("{at}/go"), &input.go);
            shape.item(&format!("{at}/rust"), &input.rust);
            if let Some(p) = &input.python_status {
                shape.item(&format!("{at}/python_status"), p);
            }
        }
        for error in &self.errors {
            let at = format!("errors/{}", error.kind);
            if !is_slug(&error.kind, '_') {
                shape.fail(&format!("{at}/kind"), "not a snake_case kind");
            }
            shape.text(&format!("{at}/python"), &error.python);
            shape.text(&format!("{at}/when"), &error.when);
            shape.item(&format!("{at}/go"), &error.go);
            shape.item(&format!("{at}/rust"), &error.rust);
            if let Some(p) = &error.python_status {
                shape.item(&format!("{at}/python_status"), p);
            }
        }
        for (i, todo) in self.todo.iter().enumerate() {
            shape.text(&format!("todo/{i}/topic"), &todo.topic);
            shape.text(&format!("todo/{i}/note"), &todo.note);
            shape.issues(&format!("todo/{i}/issues"), &todo.issues);
        }
        for rule in &self.rules {
            let at = format!("rules/{}", rule.id);
            if !is_slug(&rule.id, '_') {
                shape.fail(&format!("{at}/id"), "not a snake_case id");
            }
            shape.text(&format!("{at}/rule"), &rule.rule);
            shape.citations(&format!("{at}/spec"), &rule.spec);
            for v in &rule.vectors {
                if !is_vector_id(v) {
                    shape.fail(
                        &format!("{at}/vectors"),
                        &format!("{v:?} is not a vector id"),
                    );
                }
            }
            shape.item(&format!("{at}/go"), &rule.go);
            shape.item(&format!("{at}/rust"), &rule.rust);
            if let Some(p) = &rule.python_status {
                shape.item(&format!("{at}/python_status"), p);
            }
        }
    }
}

/// Loads every manifest file (the schema excepted), strictly, keyed by
/// capability. Panics on any decode or shape problem.
fn load_manifest() -> BTreeMap<String, Capability> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(CONTRACT_DIR)
        .expect("read spec/contract")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter(|p| p.file_name().is_some_and(|n| n != SCHEMA_FILE))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no manifest files in {CONTRACT_DIR}");
    let mut problems = Vec::new();
    let mut manifest = BTreeMap::new();
    for file in files {
        let label = file.display().to_string();
        let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {label}: {e}"));
        let capability: Capability =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("decode {label}: {e}"));
        let mut shape = Shape {
            file: &label,
            problems: Vec::new(),
        };
        capability.check_shape(&mut shape);
        problems.extend(shape.problems);
        let stem = file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if stem != capability.capability {
            problems.push(format!(
                "{label}: capability {:?} does not match the file name",
                capability.capability
            ));
        }
        if let Some(dup) = manifest.insert(capability.capability.clone(), capability) {
            problems.push(format!("duplicate capability {:?}", dup.capability));
        }
    }
    assert!(
        problems.is_empty(),
        "manifest shape:\n  {}",
        problems.join("\n  ")
    );
    manifest
}

fn is_checked_input(input: &Input) -> bool {
    matches!(input.required, Required::Always) || input.must == Some(true)
}

// ---------------------------------------------------------------------------
// Configuration-error vectors model.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorFile {
    capability: String,
    spec: String,
    spec_url: String,
    notes: String,
    tests: Vec<VectorCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VectorCase {
    id: String,
    title: String,
    given: String,
    when: String,
    then: String,
    references: Vec<String>,
    contract: ContractRef,
    vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractRef {
    capability: String,
    input: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    name: String,
    mode: Mode,
    expect: Expect,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Empty,
    Omitted,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expect {
    outcome: Outcome,
    error: ExpectedError,
    request_sent: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Reject,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ExpectedError {
    Configuration,
}

/// Loads the configuration-error vectors, keyed `"<capability>/inputs/<name>"`.
fn load_vectors() -> BTreeMap<String, VectorCase> {
    let text = std::fs::read_to_string(CONFIGURATION_VECTORS)
        .unwrap_or_else(|e| panic!("read {CONFIGURATION_VECTORS}: {e}"));
    parse_vectors(&text)
}

/// Parses configuration-errors.json, refusing a vacuous or ambiguous case: a
/// duplicate case id, input or vector name would let a later result overwrite
/// an earlier failure.
fn parse_vectors(text: &str) -> BTreeMap<String, VectorCase> {
    let file: VectorFile = serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("decode {CONFIGURATION_VECTORS}: {e}"));
    assert_eq!(file.capability, "configuration-errors");
    for (field, value) in [
        ("spec", &file.spec),
        ("spec_url", &file.spec_url),
        ("notes", &file.notes),
    ] {
        assert!(!value.is_empty(), "configuration-errors: empty {field}");
    }
    let mut cases = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for case in file.tests {
        let id = case.id.clone();
        assert!(is_vector_id(&id), "{id}: not a vector id");
        assert!(ids.insert(id.clone()), "duplicate case id {id}");
        for (field, value) in [
            ("title", &case.title),
            ("given", &case.given),
            ("when", &case.when),
            ("then", &case.then),
        ] {
            assert!(!value.is_empty(), "{id}: empty {field}");
        }
        assert!(!case.references.is_empty(), "{id}: no references");
        assert!(!case.vectors.is_empty(), "{id}: no vectors");
        let mut names = BTreeSet::new();
        for v in &case.vectors {
            assert!(
                names.insert(v.name.as_str()),
                "{id}: duplicate vector {:?}",
                v.name
            );
            let Expect {
                outcome: Outcome::Reject,
                error: ExpectedError::Configuration,
                request_sent,
            } = &v.expect;
            assert!(!request_sent, "{id} ({}): expects a request", v.name);
        }
        let key = input_key(&case.contract.capability, &case.contract.input);
        if let Some(previous) = cases.insert(key.clone(), case) {
            panic!("{key}: two cases ({} and {id})", previous.id);
        }
    }
    cases
}

fn input_key(capability: &str, input: &str) -> String {
    format!("{capability}/inputs/{input}")
}

// ---------------------------------------------------------------------------
// Probes.
// ---------------------------------------------------------------------------

/// `Ok` = the contract property holds; `Err` says why it does not.
type Check = Result<(), String>;
type ProbeFuture = Pin<Box<dyn Future<Output = Check> + Send>>;
type Runner = fn() -> ProbeFuture;

#[derive(Clone, Copy)]
enum Probe {
    /// Observes the property at run time (or pins a signature that meets it).
    Runtime(Runner),
    /// Cannot be observed at run time; allowed only for diverges/missing.
    Static(&'static str),
    /// A `must` input: the configuration-error case for it (all its vectors).
    Case,
}

struct EntryProbe {
    key: &'static str,
    /// The manifest `name` this probe was written for.
    name: Option<&'static str>,
    probe: Probe,
}

struct InputProbe {
    key: &'static str,
    probe: Probe,
}

struct VectorProbe {
    key: &'static str,
    mode: Mode,
    run: Runner,
}

const ISSUER: &str = "https://op.example.com";
const CLIENT_ID: &str = "contract-client";
const CLIENT_SECRET: &str = "contract-secret";
const REDIRECT_URI: &str = "https://rp.example.com/cb";
/// RFC 7636 Appendix B verifier (43 unreserved characters).
const CODE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const NONCE: &str = "n-0S6_WzA2Mj";
const SUBJECT: &str = "248289761001";
const RESOURCE_URI: &str = "https://rs.example.com/resource";

/// Signature pins: each calls an entry point with its required positional
/// arguments, so changing an argument's presence or type breaks compilation.
mod signature {
    use super::*;

    pub async fn exchange_code(c: &TokenClient) -> rs_identity_model::Result<TokenResponse> {
        c.exchange_code("code", REDIRECT_URI, Some(CODE_VERIFIER))
            .await
    }

    pub async fn client_credentials(c: &TokenClient) -> rs_identity_model::Result<TokenResponse> {
        c.client_credentials(None).await
    }

    pub async fn token_exchange(c: &TokenClient) -> rs_identity_model::Result<TokenResponse> {
        let request = TokenExchangeRequest::new("subject", TOKEN_TYPE_ACCESS_TOKEN)
            .actor_token("actor", TOKEN_TYPE_JWT);
        c.token_exchange(&request).await
    }

    pub async fn discover(c: &DiscoveryClient) -> Result<ProviderMetadata, DiscoveryError> {
        c.discover(ISSUER).await
    }

    pub async fn jwks_fetch(c: &JwksClient) -> rs_identity_model::Result<JsonWebKeySet> {
        c.fetch("https://op.example.com/jwks").await
    }

    pub async fn introspect(c: &IntrospectionClient) -> rs_identity_model::Result<Introspection> {
        c.introspect("token", None).await
    }

    pub async fn validate_id_token(
        jwks: &JwksClient,
        base: &ValidationOptions,
        profile: &IdTokenValidationOptions,
        nonce: &IdTokenNonce,
    ) -> rs_identity_model::Result<rs_identity_model::Claims> {
        rs_identity_model::validate_id_token(
            "token",
            jwks,
            "https://op.example.com/jwks",
            base,
            profile,
            nonce,
        )
        .await
    }

    pub async fn revoke(c: &RevocationClient) -> rs_identity_model::Result<()> {
        c.revoke("token", None).await
    }

    pub async fn userinfo(c: &UserInfoClient) -> rs_identity_model::Result<UserInfoResponse> {
        c.fetch("access-token", SUBJECT).await
    }

    pub fn authorization_url_call(
        authorization_endpoint: &str,
        client_id: &str,
        redirect_uri: &str,
    ) -> AuthorizationUrlBuilder {
        authorization_url(authorization_endpoint, client_id, redirect_uri)
    }
}

/// A probe met by a signature pin (the pin compiling is the evidence).
fn pinned<F>(_signature: F) -> ProbeFuture {
    Box::pin(async { Ok(()) })
}

fn boxed(check: impl Future<Output = Check> + Send + 'static) -> ProbeFuture {
    Box::pin(check)
}

fn all_of(checks: impl IntoIterator<Item = Check>) -> Check {
    let failures: Vec<String> = checks.into_iter().filter_map(Result::err).collect();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// A refusal the library does not type yet: never satisfied. An error the
/// caller can only tell apart by message (`Validation(String)`, a catch-all
/// `Other`, or any error at all) is not the typed configuration error the
/// contract requires (spec/contract/README.md), so an item probed with this
/// stays a known gap until its story adds a dedicated variant and moves the
/// probe to it.
fn untyped<E>(_: &E) -> bool {
    false
}

fn configuration(e: &IdentityError) -> bool {
    matches!(e, IdentityError::Configuration(_))
}

fn id_token_issuer_required(e: &IdentityError) -> bool {
    matches!(e, IdentityError::IdTokenIssuerRequired)
}

fn id_token_nonce_required(e: &IdentityError) -> bool {
    matches!(e, IdentityError::IdTokenNonceRequired)
}

fn id_token_client_id_required(e: &IdentityError) -> bool {
    matches!(e, IdentityError::IdTokenClientIdRequired)
}

fn not_absolute_redirect_uri(e: &IdentityError) -> bool {
    matches!(
        e,
        IdentityError::ProtocolParameter { reason: ProtocolParameterReason::NotAbsoluteUri, parameter }
            if parameter == "redirect_uri"
    )
}

fn malformed_token(e: &IdentityError) -> bool {
    matches!(e, IdentityError::MalformedToken(_))
}

/// Refused with no network involved (builders, pure functions).
fn refused<T, E: fmt::Debug>(what: &str, result: Result<T, E>, variant: fn(&E) -> bool) -> Check {
    match result {
        Ok(_) => Err(format!("{what}: accepted")),
        Err(e) if !variant(&e) => Err(format!(
            "{what}: refused with {e:?}, not the typed error the contract requires"
        )),
        Err(_) => Ok(()),
    }
}

/// Refused and `server` saw no request.
async fn refused_before_request<T, E: fmt::Debug>(
    server: &MockServer,
    what: &str,
    result: Result<T, E>,
    variant: fn(&E) -> bool,
) -> Check {
    let sent = server
        .received_requests()
        .await
        .expect("wiremock records requests")
        .len();
    match result {
        Ok(_) => Err(format!("{what}: accepted ({sent} request(s) sent)")),
        Err(e) if sent > 0 => Err(format!("{what}: {e:?}, but after {sent} request(s)")),
        Err(e) if !variant(&e) => Err(format!(
            "{what}: refused before any request, but with {e:?}, not the typed error the contract requires"
        )),
        Err(_) => Ok(()),
    }
}

fn token_builder(server: &MockServer) -> TokenClientBuilder {
    TokenClient::builder()
        .token_endpoint(format!("{}/token", server.uri()))
        .allow_http(true)
}

fn confidential_client(server: &MockServer) -> TokenClient {
    token_builder(server)
        .client_id(CLIENT_ID)
        .client_secret(CLIENT_SECRET)
        .build()
        .expect("confidential token client")
}

fn metadata() -> ProviderMetadata {
    serde_json::from_value(json!({
        "issuer": ISSUER,
        "authorization_endpoint": "https://op.example.com/authorize",
        "token_endpoint": "https://op.example.com/token",
        "jwks_uri": "https://op.example.com/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }))
    .expect("provider metadata")
}

/// A compact JWS with an allowed `alg` and a `kid`, so validation proceeds to
/// key resolution (a JWKS request) unless a configuration check stops it first.
fn id_token() -> String {
    let segment = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    format!(
        "{}.{}.{}",
        segment(json!({"alg": "RS256", "kid": "contract-key", "typ": "JWT"})),
        segment(json!({
            "iss": ISSUER, "sub": SUBJECT, "aud": CLIENT_ID, "nonce": NONCE,
            "iat": 1_700_000_000, "exp": 4_000_000_000_i64,
        })),
        URL_SAFE_NO_PAD.encode("signature"),
    )
}

/// Runs `validate_id_token` against a JWKS URI on a fresh server and checks it
/// is refused before the JWKS request.
async fn id_token_refused(
    what: &str,
    base: ValidationOptions,
    profile: IdTokenValidationOptions,
    nonce: IdTokenNonce,
    variant: fn(&IdentityError) -> bool,
) -> Check {
    let server = MockServer::start().await;
    let jwks = JwksClient::builder().allow_http(true).build();
    let jwks_uri = format!("{}/jwks", server.uri());
    let result = validate_id_token(&id_token(), &jwks, &jwks_uri, &base, &profile, &nonce).await;
    refused_before_request(&server, what, result, variant).await
}

fn userinfo_client(server: &MockServer) -> UserInfoClient {
    UserInfoClient::builder()
        .userinfo_endpoint(format!("{}/userinfo", server.uri()))
        .allow_http(true)
        .build()
        .expect("userinfo client")
}

// --- entry points -----------------------------------------------------------

fn ep_exchange_code() -> ProbeFuture {
    pinned(signature::exchange_code)
}

fn ep_client_credentials() -> ProbeFuture {
    pinned(signature::client_credentials)
}

fn ep_token_exchange() -> ProbeFuture {
    pinned(signature::token_exchange)
}

fn ep_discover() -> ProbeFuture {
    pinned(signature::discover)
}

fn ep_jwks_fetch() -> ProbeFuture {
    pinned(signature::jwks_fetch)
}

fn ep_introspect() -> ProbeFuture {
    pinned(signature::introspect)
}

fn ep_revoke() -> ProbeFuture {
    pinned(signature::revoke)
}

fn ep_userinfo() -> ProbeFuture {
    pinned(signature::userinfo)
}

fn ep_combine_claims_validators() -> ProbeFuture {
    let built = combine_claims_validators(Vec::<BoxedClaimsValidator>::new(), CombineMode::All);
    boxed(async move {
        built
            .map(drop)
            .map_err(|e| format!("All with no members: {e:?}"))
    })
}

fn ep_require_claims() -> ProbeFuture {
    let built = require_claims(["sub"]).map(drop);
    boxed(async move { built.map_err(|e| format!("require_claims([sub]): {e:?}")) })
}

fn ep_require_claim_value() -> ProbeFuture {
    let _validator = require_claim_value("tenant", "contract");
    boxed(async { Ok(()) })
}

fn ep_require_scopes() -> ProbeFuture {
    let built = require_scopes(["read"]).map(drop);
    boxed(async move { built.map_err(|e| format!("require_scopes([read]): {e:?}")) })
}

/// DPoP key algorithms beyond ES256/RS256 that Python 5.0 generates.
fn ep_dpop_generate() -> ProbeFuture {
    boxed(async {
        all_of(["ES384", "ES512", "PS256", "EdDSA"].map(|alg| {
            alg.parse::<DpopAlgorithm>()
                .and_then(DpopKey::generate)
                .map(drop)
                .map_err(|e| format!("{alg}: {e:?}"))
        }))
    })
}

fn ep_dpop_proof() -> ProbeFuture {
    boxed(async {
        let key = DpopKey::generate(DpopAlgorithm::Es256).map_err(|e| format!("{e:?}"))?;
        key.proof("POST", RESOURCE_URI, &DpopProofOptions::new())
            .map(drop)
            .map_err(|e| format!("proof: {e:?}"))
    })
}

/// A replayed proof (same jti) must be rejected the second time.
fn ep_dpop_verify() -> ProbeFuture {
    boxed(async {
        let key = DpopKey::generate(DpopAlgorithm::Es256).map_err(|e| format!("{e:?}"))?;
        let jkt = key.thumbprint().map_err(|e| format!("{e:?}"))?;
        let access_token = "dpop-bound-token";
        let options = DpopProofOptions::new().access_token(access_token);
        let proof = key
            .proof("GET", RESOURCE_URI, &options)
            .map_err(|e| format!("proof: {e:?}"))?;
        let verify = DpopVerifyOptions::new();
        let unbound = [
            verify_proof(&proof, "GET", RESOURCE_URI, &verify).map(drop),
            verify_proof(&proof, "GET", RESOURCE_URI, &verify).map(drop),
        ];
        let bound = [
            verify_bound_proof(&proof, "GET", RESOURCE_URI, access_token, &jkt, &verify).map(drop),
            verify_bound_proof(&proof, "GET", RESOURCE_URI, access_token, &jkt, &verify).map(drop),
        ];
        let replay = |name: &str, [first, second]: [rs_identity_model::Result<()>; 2]| {
            first.map_err(|e| format!("{name}: first presentation rejected: {e:?}"))?;
            match second {
                Ok(()) => Err(format!("{name}: replayed jti accepted")),
                Err(_) => Ok(()),
            }
        };
        all_of([
            replay("verify_proof", unbound),
            replay("verify_bound_proof", bound),
        ])
    })
}

fn ep_dpop_thumbprint() -> ProbeFuture {
    boxed(async {
        let key = DpopKey::generate(DpopAlgorithm::Es256).map_err(|e| format!("{e:?}"))?;
        let method = key.thumbprint().map_err(|e| format!("{e:?}"))?;
        let free = jwk_thumbprint(&key.public_jwk()).map_err(|e| format!("{e:?}"))?;
        if method == free {
            Ok(())
        } else {
            Err(format!(
                "DpopKey::thumbprint {method:?} != jwk_thumbprint {free:?}"
            ))
        }
    })
}

fn ep_dpop_ath() -> ProbeFuture {
    boxed(async {
        // RFC 9449 §4.2 example.
        let got = dpop_ath("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU");
        if got == "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo" {
            Ok(())
        } else {
            Err(format!("ath of the RFC 9449 example is {got:?}"))
        }
    })
}

fn ep_pkce_pair() -> ProbeFuture {
    boxed(async {
        let pair = PkceChallenge::generate().map_err(|e| format!("{e:?}"))?;
        if pair.code_challenge == s256_challenge(&pair.code_verifier)
            && pair.code_challenge_method == "S256"
        {
            Ok(())
        } else {
            Err(format!(
                "challenge does not belong to the verifier: {pair:?}"
            ))
        }
    })
}

const ENTRY_PROBES: &[EntryProbe] = &[
    EntryProbe {
        key: "authorization-code/entry_points/0",
        name: Some("TokenClient::exchange_code(code, redirect_uri, code_verifier)"),
        probe: Probe::Runtime(ep_exchange_code),
    },
    EntryProbe {
        key: "authorization-url/entry_points/0",
        name: Some(
            "authorization_url(authorization_endpoint, client_id, redirect_uri) -> AuthorizationUrlBuilder",
        ),
        probe: Probe::Runtime(ep_authorization_url),
    },
    EntryProbe {
        key: "claims-validators/entry_points/0",
        name: Some("combine_claims_validators(iter, CombineMode)"),
        probe: Probe::Runtime(ep_combine_claims_validators),
    },
    EntryProbe {
        key: "claims-validators/entry_points/1",
        name: Some("require_claims"),
        probe: Probe::Runtime(ep_require_claims),
    },
    EntryProbe {
        key: "claims-validators/entry_points/2",
        name: Some("require_claim_value"),
        probe: Probe::Runtime(ep_require_claim_value),
    },
    EntryProbe {
        key: "claims-validators/entry_points/3",
        name: Some("require_scopes"),
        probe: Probe::Runtime(ep_require_scopes),
    },
    EntryProbe {
        key: "client-authentication/entry_points/0",
        name: Some("ClientAuthMethod via TokenClientBuilder::auth_method"),
        probe: Probe::Static(
            "the set of ClientAuthMethod variants is a compile-time property of the enum",
        ),
    },
    EntryProbe {
        key: "client-credentials/entry_points/0",
        name: Some("TokenClient::client_credentials(scope)"),
        probe: Probe::Runtime(ep_client_credentials),
    },
    EntryProbe {
        key: "discovery/entry_points/0",
        name: Some("DiscoveryClient::discover(issuer_url)"),
        probe: Probe::Runtime(ep_discover),
    },
    EntryProbe {
        key: "dpop/entry_points/0",
        name: Some("DpopKey::generate(DpopAlgorithm)"),
        probe: Probe::Runtime(ep_dpop_generate),
    },
    EntryProbe {
        key: "dpop/entry_points/1",
        name: Some("DpopKey::proof(method, uri, &DpopProofOptions)"),
        probe: Probe::Runtime(ep_dpop_proof),
    },
    EntryProbe {
        key: "dpop/entry_points/2",
        name: Some("verify_proof / verify_bound_proof"),
        probe: Probe::Runtime(ep_dpop_verify),
    },
    EntryProbe {
        key: "dpop/entry_points/3",
        name: Some("jwk_thumbprint / DpopKey::thumbprint"),
        probe: Probe::Runtime(ep_dpop_thumbprint),
    },
    EntryProbe {
        key: "dpop/entry_points/4",
        name: Some("dpop_ath"),
        probe: Probe::Runtime(ep_dpop_ath),
    },
    EntryProbe {
        key: "id-token-validation/entry_points/0",
        name: Some(
            "validate_id_token(id_token, &JwksClient, jwks_uri, &ValidationOptions, &IdTokenValidationOptions, &IdTokenNonce)",
        ),
        probe: Probe::Static(
            "taking a JWKS URI instead of a discovery mode is a signature property",
        ),
    },
    EntryProbe {
        key: "introspection/entry_points/0",
        name: Some("IntrospectionClient::introspect(token, token_type_hint)"),
        probe: Probe::Runtime(ep_introspect),
    },
    EntryProbe {
        key: "jwks/entry_points/0",
        name: Some("JwksClient::fetch(uri)"),
        probe: Probe::Runtime(ep_jwks_fetch),
    },
    EntryProbe {
        key: "jwt-validation/entry_points/0",
        name: Some("validate_token(token, &JsonWebKey, &ValidationOptions)"),
        probe: Probe::Static("manual mode with a single key is a signature property"),
    },
    EntryProbe {
        key: "jwt-validation/entry_points/1",
        name: Some("validate_token_with_jwks(token, &JwksClient, jwks_uri, &ValidationOptions)"),
        probe: Probe::Static(
            "taking a JWKS URI instead of a discovery mode is a signature property",
        ),
    },
    EntryProbe {
        key: "pkce/entry_points/0",
        name: Some("PkceChallenge::generate()"),
        probe: Probe::Static("no length or method argument: generate() takes none (signature)"),
    },
    EntryProbe {
        key: "pkce/entry_points/1",
        name: Some("token::s256_challenge(verifier)"),
        probe: Probe::Static("S256-only and no crate-root re-export are compile-time properties"),
    },
    EntryProbe {
        key: "pkce/entry_points/2",
        name: Some("PkceChallenge::generate()"),
        probe: Probe::Runtime(ep_pkce_pair),
    },
    EntryProbe {
        key: "refresh-token/entry_points/0",
        name: None,
        probe: Probe::Static("no refresh token grant exists on TokenClient"),
    },
    EntryProbe {
        key: "revocation/entry_points/0",
        name: Some("RevocationClient::revoke(token, token_type_hint)"),
        probe: Probe::Runtime(ep_revoke),
    },
    EntryProbe {
        key: "token-exchange/entry_points/0",
        name: Some("TokenClient::token_exchange(&TokenExchangeRequest)"),
        probe: Probe::Runtime(ep_token_exchange),
    },
    EntryProbe {
        key: "userinfo/entry_points/0",
        name: Some("UserInfoClient::fetch(access_token, expected_sub)"),
        probe: Probe::Runtime(ep_userinfo),
    },
];

// --- inputs that are not `must` ------------------------------------------

/// TokenClientBuilder::token_endpoint left out is refused at build().
fn in_token_endpoint() -> ProbeFuture {
    let result = TokenClient::builder()
        .client_id(CLIENT_ID)
        .client_secret(CLIENT_SECRET)
        .build();
    boxed(async move { refused("token_endpoint omitted", result, configuration) })
}

/// redirect_uri is a required positional argument; '' means omitted
/// (RFC 6749 §3.2), so omission is the only check.
fn in_exchange_code_redirect_uri() -> ProbeFuture {
    pinned(signature::exchange_code)
}

/// client_id is a required positional argument; the manifest gives empty no
/// error meaning.
fn in_authorization_url_client_id() -> ProbeFuture {
    pinned(signature::authorization_url_call)
}

/// authorization_endpoint is a required positional argument. An empty one is
/// the invalid_argument error kind (IdentityError::Configuration).
fn in_authorization_url_endpoint() -> ProbeFuture {
    boxed(async {
        refused(
            "authorization_endpoint = \"\"",
            authorization_url("", CLIENT_ID, REDIRECT_URI).build(),
            configuration,
        )
    })
}

/// The builder's defaults are Python's: scope openid, response_type code.
fn ep_authorization_url() -> ProbeFuture {
    boxed(async {
        let url = signature::authorization_url_call(
            &metadata().authorization_endpoint,
            CLIENT_ID,
            REDIRECT_URI,
        )
        .build()
        .map_err(|e| format!("authorization_url: {e:?}"))?;
        let want = format!(
            "https://op.example.com/authorize?client_id={CLIENT_ID}&redirect_uri={}&scope=openid&response_type=code",
            url_encode(REDIRECT_URI)
        );
        if url == want {
            Ok(())
        } else {
            Err(format!("authorization_url built {url}, want {want}"))
        }
    })
}

fn url_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn in_claims_names() -> ProbeFuture {
    boxed(async {
        all_of([
            refused(
                "require_claims([])",
                require_claims(Vec::<String>::new()).map(drop),
                configuration,
            ),
            refused(
                "require_scopes([])",
                require_scopes(Vec::<String>::new()).map(drop),
                configuration,
            ),
        ])
    })
}

fn in_dpop_method_uri() -> ProbeFuture {
    boxed(async {
        let key = DpopKey::generate(DpopAlgorithm::Es256).map_err(|e| format!("{e:?}"))?;
        let options = DpopProofOptions::new();
        all_of([
            refused(
                "proof(method = \"\")",
                key.proof("", RESOURCE_URI, &options),
                untyped,
            ),
            refused("proof(uri = \"\")", key.proof("GET", "", &options), untyped),
        ])
    })
}

fn in_id_token_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let jwks = JwksClient::builder().allow_http(true).build();
        let jwks_uri = format!("{}/jwks", server.uri());
        let base = ValidationOptions::builder().issuer(ISSUER).build();
        let profile = IdTokenValidationOptions::builder()
            .client_id(CLIENT_ID)
            .build();
        let nonce = IdTokenNonce::Sent(NONCE.into());
        let result = validate_id_token("", &jwks, &jwks_uri, &base, &profile, &nonce).await;
        refused_before_request(&server, "id_token = \"\"", result, malformed_token).await
    })
}

fn in_jwks_address_empty() -> ProbeFuture {
    boxed(async {
        let jwks = JwksClient::builder().allow_http(true).build();
        refused("fetch(\"\")", jwks.fetch("").await, untyped)
    })
}

fn in_jwt_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let jwks = JwksClient::builder().allow_http(true).build();
        let jwks_uri = format!("{}/jwks", server.uri());
        let options = ValidationOptions::builder().issuer(ISSUER).build();
        let result = validate_token_with_jwks("", &jwks, &jwks_uri, &options).await;
        refused_before_request(&server, "token = \"\"", result, malformed_token).await
    })
}

fn in_token_client_id() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let omitted = token_builder(&server).client_secret(CLIENT_SECRET).build();
        let empty = token_builder(&server)
            .client_id("")
            .client_secret(CLIENT_SECRET)
            .build();
        all_of([
            refused_before_request(&server, "client_id omitted", omitted, configuration).await,
            refused_before_request(&server, "client_id = \"\"", empty, configuration).await,
        ])
    })
}

fn in_userinfo_address() -> ProbeFuture {
    boxed(async {
        all_of([
            refused(
                "userinfo_endpoint omitted",
                UserInfoClient::builder().build(),
                configuration,
            ),
            refused(
                "userinfo_endpoint = \"\"",
                UserInfoClient::builder().userinfo_endpoint("").build(),
                configuration,
            ),
        ])
    })
}

const INPUT_PROBES: &[InputProbe] = &[
    InputProbe {
        key: "authorization-code/inputs/address",
        probe: Probe::Runtime(in_token_endpoint),
    },
    InputProbe {
        key: "authorization-code/inputs/code",
        probe: Probe::Case,
    },
    InputProbe {
        key: "authorization-code/inputs/redirect_uri",
        probe: Probe::Runtime(in_exchange_code_redirect_uri),
    },
    InputProbe {
        key: "authorization-code/inputs/code_verifier",
        probe: Probe::Case,
    },
    InputProbe {
        key: "authorization-url/inputs/authorization_endpoint",
        probe: Probe::Runtime(in_authorization_url_endpoint),
    },
    InputProbe {
        key: "authorization-url/inputs/client_id",
        probe: Probe::Runtime(in_authorization_url_client_id),
    },
    InputProbe {
        key: "authorization-url/inputs/redirect_uri",
        probe: Probe::Case,
    },
    InputProbe {
        key: "claims-validators/inputs/names / scopes",
        probe: Probe::Runtime(in_claims_names),
    },
    InputProbe {
        key: "client-authentication/inputs/client_id",
        probe: Probe::Case,
    },
    InputProbe {
        key: "client-credentials/inputs/address",
        probe: Probe::Runtime(in_token_endpoint),
    },
    InputProbe {
        key: "client-credentials/inputs/client credential",
        probe: Probe::Case,
    },
    InputProbe {
        key: "discovery/inputs/issuer",
        probe: Probe::Case,
    },
    InputProbe {
        key: "dpop/inputs/method / uri",
        probe: Probe::Runtime(in_dpop_method_uri),
    },
    InputProbe {
        key: "dpop/inputs/replay_cache",
        probe: Probe::Static("no jti replay cache option exists"),
    },
    InputProbe {
        key: "id-token-validation/inputs/id_token",
        probe: Probe::Runtime(in_id_token_empty),
    },
    InputProbe {
        key: "id-token-validation/inputs/issuer",
        probe: Probe::Case,
    },
    InputProbe {
        key: "id-token-validation/inputs/client_id",
        probe: Probe::Case,
    },
    InputProbe {
        key: "id-token-validation/inputs/client_id empty value",
        probe: Probe::Case,
    },
    InputProbe {
        key: "id-token-validation/inputs/nonce",
        probe: Probe::Case,
    },
    InputProbe {
        key: "introspection/inputs/token",
        probe: Probe::Case,
    },
    InputProbe {
        key: "jwks/inputs/address",
        probe: Probe::Runtime(in_jwks_address_empty),
    },
    InputProbe {
        key: "jwt-validation/inputs/jwt",
        probe: Probe::Runtime(in_jwt_empty),
    },
    InputProbe {
        key: "jwt-validation/inputs/perform_disco",
        probe: Probe::Static("no discovery mode exists"),
    },
    InputProbe {
        key: "refresh-token/inputs/address",
        probe: Probe::Static("no refresh token grant exists"),
    },
    InputProbe {
        key: "refresh-token/inputs/refresh_token",
        probe: Probe::Static("no refresh token grant exists"),
    },
    InputProbe {
        key: "revocation/inputs/token",
        probe: Probe::Case,
    },
    InputProbe {
        key: "token-exchange/inputs/subject_token",
        probe: Probe::Case,
    },
    InputProbe {
        key: "token-exchange/inputs/subject_token_type",
        probe: Probe::Case,
    },
    InputProbe {
        key: "token-exchange/inputs/actor_token_type",
        probe: Probe::Case,
    },
    InputProbe {
        key: "token-exchange/inputs/client_id",
        probe: Probe::Runtime(in_token_client_id),
    },
    InputProbe {
        key: "userinfo/inputs/address",
        probe: Probe::Runtime(in_userinfo_address),
    },
    InputProbe {
        key: "userinfo/inputs/token",
        probe: Probe::Case,
    },
    InputProbe {
        key: "userinfo/inputs/expected_sub",
        probe: Probe::Case,
    },
];

// --- configuration-error vectors (the `must` inputs) ------------------------

/// CFG-001 empty.
fn cfg_discovery_issuer_empty() -> ProbeFuture {
    boxed(async {
        let client = DiscoveryClient::builder().allow_http(true).build();
        refused("discover(\"\")", client.discover("").await, untyped)
    })
}

/// CFG-001 omitted: issuer_url is a required positional argument.
fn cfg_discovery_issuer_omitted() -> ProbeFuture {
    pinned(signature::discover)
}

/// CFG-002 empty.
fn cfg_code_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = confidential_client(&server)
            .exchange_code("", REDIRECT_URI, Some(CODE_VERIFIER))
            .await;
        refused_before_request(&server, "code = \"\"", result, configuration).await
    })
}

/// CFG-002 / CFG-003 omitted code: code is a required positional argument.
fn cfg_exchange_code_positional() -> ProbeFuture {
    pinned(signature::exchange_code)
}

fn public_client(server: &MockServer) -> TokenClient {
    token_builder(server)
        .client_id(CLIENT_ID)
        .build()
        .expect("public token client")
}

/// CFG-003 empty (public client).
fn cfg_code_verifier_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = public_client(&server)
            .exchange_code("code", REDIRECT_URI, Some(""))
            .await;
        refused_before_request(&server, "code_verifier = \"\"", result, untyped).await
    })
}

/// CFG-003 omitted (public client).
fn cfg_code_verifier_omitted() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = public_client(&server)
            .exchange_code("code", REDIRECT_URI, None)
            .await;
        refused_before_request(&server, "code_verifier omitted", result, untyped).await
    })
}

/// CFG-004 empty.
fn cfg_redirect_uri_empty() -> ProbeFuture {
    boxed(async {
        let result = authorization_url(&metadata().authorization_endpoint, CLIENT_ID, "").build();
        refused("redirect_uri = \"\"", result, not_absolute_redirect_uri)
    })
}

/// CFG-004 omitted: redirect_uri is a required positional argument.
fn cfg_redirect_uri_omitted() -> ProbeFuture {
    pinned(signature::authorization_url_call)
}

/// CFG-005 empty.
fn cfg_client_id_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = token_builder(&server)
            .client_id("")
            .client_secret(CLIENT_SECRET)
            .build();
        refused_before_request(&server, "client_id = \"\"", result, configuration).await
    })
}

/// CFG-005 omitted.
fn cfg_client_id_omitted() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = token_builder(&server).client_secret(CLIENT_SECRET).build();
        refused_before_request(&server, "client_id omitted", result, configuration).await
    })
}

async fn client_credentials_with(
    server: &MockServer,
    secret: Option<&str>,
) -> Result<(), IdentityError> {
    let builder = token_builder(server).client_id(CLIENT_ID);
    let builder = match secret {
        Some(secret) => builder.client_secret(secret),
        None => builder,
    };
    builder.build()?.client_credentials(None).await.map(drop)
}

/// CFG-006 empty.
fn cfg_client_secret_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = client_credentials_with(&server, Some("")).await;
        refused_before_request(&server, "client_secret = \"\"", result, configuration).await
    })
}

/// CFG-006 omitted.
fn cfg_client_secret_omitted() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = client_credentials_with(&server, None).await;
        refused_before_request(&server, "client_secret omitted", result, configuration).await
    })
}

fn id_token_profile() -> rs_identity_model::IdTokenValidationOptionsBuilder {
    IdTokenValidationOptions::builder().client_id(CLIENT_ID)
}

/// The nonce the probe token ([`id_token`]) carries.
fn sent_nonce() -> IdTokenNonce {
    IdTokenNonce::Sent(NONCE.into())
}

/// CFG-007 empty.
fn cfg_id_token_issuer_empty() -> ProbeFuture {
    boxed(id_token_refused(
        "issuer = \"\"",
        ValidationOptions::builder().issuer("").build(),
        id_token_profile().build(),
        sent_nonce(),
        id_token_issuer_required,
    ))
}

/// CFG-007 omitted.
fn cfg_id_token_issuer_omitted() -> ProbeFuture {
    boxed(id_token_refused(
        "issuer omitted",
        ValidationOptions::builder().build(),
        id_token_profile().build(),
        sent_nonce(),
        id_token_issuer_required,
    ))
}

/// CFG-008 omitted: no client_id, and no base audience to default it from.
fn cfg_id_token_client_id_omitted() -> ProbeFuture {
    boxed(id_token_refused(
        "client_id omitted",
        ValidationOptions::builder().issuer(ISSUER).build(),
        IdTokenValidationOptions::builder().build(),
        sent_nonce(),
        id_token_client_id_required,
    ))
}

/// CFG-009 empty: client_id(""), with and without a base audience. The
/// vector says '' is refused, never read as unset, so a base audience must not
/// stand in for it.
fn cfg_id_token_client_id_empty() -> ProbeFuture {
    boxed(async {
        let profile = || IdTokenValidationOptions::builder().client_id("").build();
        id_token_refused(
            "client_id = \"\", no base audience",
            ValidationOptions::builder().issuer(ISSUER).build(),
            profile(),
            sent_nonce(),
            id_token_client_id_required,
        )
        .await?;
        id_token_refused(
            "client_id = \"\", base audience set",
            ValidationOptions::builder()
                .issuer(ISSUER)
                .audience(CLIENT_ID)
                .build(),
            profile(),
            sent_nonce(),
            id_token_client_id_required,
        )
        .await
    })
}

/// CFG-010 empty: an empty sent nonce and an empty refresh original.
fn cfg_id_token_nonce_empty() -> ProbeFuture {
    boxed(async {
        id_token_refused(
            "nonce = Sent(\"\")",
            ValidationOptions::builder().issuer(ISSUER).build(),
            id_token_profile().build(),
            IdTokenNonce::Sent(String::new()),
            id_token_nonce_required,
        )
        .await?;
        id_token_refused(
            "nonce = Refresh(\"\")",
            ValidationOptions::builder().issuer(ISSUER).build(),
            id_token_profile().build(),
            IdTokenNonce::Refresh(String::new()),
            id_token_nonce_required,
        )
        .await
    })
}

/// CFG-010 omitted: the nonce is a required `&IdTokenNonce` argument, so a
/// call without one cannot be made.
fn cfg_id_token_nonce_omitted() -> ProbeFuture {
    pinned(signature::validate_id_token)
}

/// CFG-011 empty.
fn cfg_introspection_token_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let client = IntrospectionClient::builder()
            .client_id(CLIENT_ID)
            .client_secret(CLIENT_SECRET)
            .introspection_endpoint(format!("{}/introspect", server.uri()))
            .allow_http(true)
            .build()
            .map_err(|e| format!("introspection client: {e:?}"))?;
        let result = client.introspect("", None).await;
        refused_before_request(&server, "token = \"\"", result, configuration).await
    })
}

/// CFG-011 omitted: token is a required positional argument.
fn cfg_introspection_token_omitted() -> ProbeFuture {
    pinned(signature::introspect)
}

/// CFG-012 empty.
fn cfg_revocation_token_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let client = RevocationClient::builder()
            .client_id(CLIENT_ID)
            .client_secret(CLIENT_SECRET)
            .revocation_endpoint(format!("{}/revoke", server.uri()))
            .allow_http(true)
            .build()
            .map_err(|e| format!("revocation client: {e:?}"))?;
        let result = client.revoke("", None).await;
        refused_before_request(&server, "token = \"\"", result, configuration).await
    })
}

/// CFG-012 omitted: token is a required positional argument.
fn cfg_revocation_token_omitted() -> ProbeFuture {
    pinned(signature::revoke)
}

async fn exchange_refused(
    what: &'static str,
    request: TokenExchangeRequest,
    variant: fn(&IdentityError) -> bool,
) -> Check {
    let server = MockServer::start().await;
    let result = confidential_client(&server).token_exchange(&request).await;
    refused_before_request(&server, what, result, variant).await
}

/// CFG-013 empty.
fn cfg_subject_token_empty() -> ProbeFuture {
    boxed(exchange_refused(
        "subject_token = \"\"",
        TokenExchangeRequest::new("", TOKEN_TYPE_ACCESS_TOKEN),
        untyped,
    ))
}

/// CFG-013 / CFG-014 / CFG-015 omitted: `TokenExchangeRequest::new` takes the
/// subject token and its type, and `actor_token` the actor token and its type,
/// as required positional arguments.
fn cfg_token_exchange_positional() -> ProbeFuture {
    pinned(signature::token_exchange)
}

/// CFG-014 empty.
fn cfg_subject_token_type_empty() -> ProbeFuture {
    boxed(exchange_refused(
        "subject_token_type = \"\"",
        TokenExchangeRequest::new("subject", ""),
        untyped,
    ))
}

/// CFG-015 empty.
fn cfg_actor_token_type_empty() -> ProbeFuture {
    boxed(exchange_refused(
        "actor_token_type = \"\"",
        TokenExchangeRequest::new("subject", TOKEN_TYPE_ACCESS_TOKEN).actor_token("actor", ""),
        untyped,
    ))
}

/// CFG-017 empty.
fn cfg_access_token_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = userinfo_client(&server).fetch("", SUBJECT).await;
        refused_before_request(&server, "access_token = \"\"", result, configuration).await
    })
}

/// CFG-016 empty.
fn cfg_expected_sub_empty() -> ProbeFuture {
    boxed(async {
        let server = MockServer::start().await;
        let result = userinfo_client(&server).fetch("access-token", "").await;
        refused_before_request(&server, "expected_sub = \"\"", result, configuration).await
    })
}

/// CFG-016 / CFG-017 omitted: `fetch` takes the access token and the expected
/// subject as required positional arguments.
fn cfg_userinfo_positional() -> ProbeFuture {
    pinned(signature::userinfo)
}

const VECTOR_PROBES: &[VectorProbe] = &[
    VectorProbe {
        key: "discovery/inputs/issuer",
        mode: Mode::Empty,
        run: cfg_discovery_issuer_empty,
    },
    VectorProbe {
        key: "discovery/inputs/issuer",
        mode: Mode::Omitted,
        run: cfg_discovery_issuer_omitted,
    },
    VectorProbe {
        key: "authorization-code/inputs/code",
        mode: Mode::Empty,
        run: cfg_code_empty,
    },
    VectorProbe {
        key: "authorization-code/inputs/code",
        mode: Mode::Omitted,
        run: cfg_exchange_code_positional,
    },
    VectorProbe {
        key: "authorization-code/inputs/code_verifier",
        mode: Mode::Empty,
        run: cfg_code_verifier_empty,
    },
    VectorProbe {
        key: "authorization-code/inputs/code_verifier",
        mode: Mode::Omitted,
        run: cfg_code_verifier_omitted,
    },
    VectorProbe {
        key: "authorization-url/inputs/redirect_uri",
        mode: Mode::Empty,
        run: cfg_redirect_uri_empty,
    },
    VectorProbe {
        key: "authorization-url/inputs/redirect_uri",
        mode: Mode::Omitted,
        run: cfg_redirect_uri_omitted,
    },
    VectorProbe {
        key: "client-authentication/inputs/client_id",
        mode: Mode::Empty,
        run: cfg_client_id_empty,
    },
    VectorProbe {
        key: "client-authentication/inputs/client_id",
        mode: Mode::Omitted,
        run: cfg_client_id_omitted,
    },
    VectorProbe {
        key: "client-credentials/inputs/client credential",
        mode: Mode::Empty,
        run: cfg_client_secret_empty,
    },
    VectorProbe {
        key: "client-credentials/inputs/client credential",
        mode: Mode::Omitted,
        run: cfg_client_secret_omitted,
    },
    VectorProbe {
        key: "id-token-validation/inputs/issuer",
        mode: Mode::Empty,
        run: cfg_id_token_issuer_empty,
    },
    VectorProbe {
        key: "id-token-validation/inputs/issuer",
        mode: Mode::Omitted,
        run: cfg_id_token_issuer_omitted,
    },
    VectorProbe {
        key: "id-token-validation/inputs/client_id",
        mode: Mode::Omitted,
        run: cfg_id_token_client_id_omitted,
    },
    VectorProbe {
        key: "id-token-validation/inputs/client_id empty value",
        mode: Mode::Empty,
        run: cfg_id_token_client_id_empty,
    },
    VectorProbe {
        key: "id-token-validation/inputs/nonce",
        mode: Mode::Empty,
        run: cfg_id_token_nonce_empty,
    },
    VectorProbe {
        key: "id-token-validation/inputs/nonce",
        mode: Mode::Omitted,
        run: cfg_id_token_nonce_omitted,
    },
    VectorProbe {
        key: "introspection/inputs/token",
        mode: Mode::Empty,
        run: cfg_introspection_token_empty,
    },
    VectorProbe {
        key: "introspection/inputs/token",
        mode: Mode::Omitted,
        run: cfg_introspection_token_omitted,
    },
    VectorProbe {
        key: "revocation/inputs/token",
        mode: Mode::Empty,
        run: cfg_revocation_token_empty,
    },
    VectorProbe {
        key: "revocation/inputs/token",
        mode: Mode::Omitted,
        run: cfg_revocation_token_omitted,
    },
    VectorProbe {
        key: "token-exchange/inputs/subject_token",
        mode: Mode::Empty,
        run: cfg_subject_token_empty,
    },
    VectorProbe {
        key: "token-exchange/inputs/subject_token",
        mode: Mode::Omitted,
        run: cfg_token_exchange_positional,
    },
    VectorProbe {
        key: "token-exchange/inputs/subject_token_type",
        mode: Mode::Empty,
        run: cfg_subject_token_type_empty,
    },
    VectorProbe {
        key: "token-exchange/inputs/subject_token_type",
        mode: Mode::Omitted,
        run: cfg_token_exchange_positional,
    },
    VectorProbe {
        key: "token-exchange/inputs/actor_token_type",
        mode: Mode::Empty,
        run: cfg_actor_token_type_empty,
    },
    VectorProbe {
        key: "token-exchange/inputs/actor_token_type",
        mode: Mode::Omitted,
        run: cfg_token_exchange_positional,
    },
    VectorProbe {
        key: "userinfo/inputs/token",
        mode: Mode::Empty,
        run: cfg_access_token_empty,
    },
    VectorProbe {
        key: "userinfo/inputs/token",
        mode: Mode::Omitted,
        run: cfg_userinfo_positional,
    },
    VectorProbe {
        key: "userinfo/inputs/expected_sub",
        mode: Mode::Empty,
        run: cfg_expected_sub_empty,
    },
    VectorProbe {
        key: "userinfo/inputs/expected_sub",
        mode: Mode::Omitted,
        run: cfg_userinfo_positional,
    },
];

// ---------------------------------------------------------------------------
// Shared runner and verdicts.
// ---------------------------------------------------------------------------

/// Runs every vector of `case`; one result per vector name. A vector with no
/// probe is a failure of the gate itself, reported through `problems`.
async fn run_case(
    key: &str,
    case: &VectorCase,
    problems: &mut Vec<String>,
) -> Vec<(String, Check)> {
    let mut results = Vec::new();
    for vector in &case.vectors {
        let label = format!("{} ({})", case.id, vector.name);
        let mut probes = VECTOR_PROBES
            .iter()
            .filter(|p| p.key == key && p.mode == vector.mode);
        match (probes.next(), probes.next()) {
            (Some(probe), None) => results.push((label, (probe.run)().await)),
            (None, _) => problems.push(format!(
                "{label}: no vector probe for {key} {:?}",
                vector.mode
            )),
            (Some(_), Some(_)) => problems.push(format!(
                "{label}: two vector probes for {key} {:?}",
                vector.mode
            )),
        }
    }
    results
}

fn summarize(results: &[(String, Check)]) -> Check {
    all_of(
        results
            .iter()
            .map(|(label, check)| check.clone().map_err(|why| format!("{label}: {why}"))),
    )
}

enum Observed {
    Satisfied,
    Unsatisfied(String),
    Static(&'static str),
}

/// Applies the verdict table; returns a failure message, or prints a known gap.
fn verdict(key: &str, item: &LanguageItem, observed: Observed) -> Option<String> {
    let gap = |why: &str| {
        eprintln!(
            "known gap: {key} ({:?}, issues {:?}): {} [{why}]",
            item.status,
            item.issues,
            item.note.as_deref().unwrap_or_default()
        );
        None
    };
    match (item.status, observed) {
        (Status::Matches, Observed::Satisfied) => None,
        (Status::Matches, Observed::Unsatisfied(why)) => Some(format!(
            "{key}: manifest says matches, but the code diverges: {why}"
        )),
        (Status::Matches, Observed::Static(why)) => Some(format!(
            "{key}: manifest says matches, but the probe is a static gap ({why}); write a runtime probe"
        )),
        (_, Observed::Unsatisfied(why)) => gap(&why),
        (_, Observed::Static(why)) => gap(why),
        (status, Observed::Satisfied) => Some(format!(
            "{key}: manifest says {status:?}, but the probe is now satisfied: flip the manifest to matches and drop note/issues"
        )),
    }
}

fn observed(check: Check) -> Observed {
    match check {
        Ok(()) => Observed::Satisfied,
        Err(why) => Observed::Unsatisfied(why),
    }
}

/// Checks that registry keys are unique and match the manifest keys both ways.
fn completeness(
    kind: &str,
    manifest: &BTreeSet<String>,
    registry: &[&str],
    failures: &mut Vec<String>,
) {
    let mut seen = BTreeSet::new();
    for key in registry {
        if !seen.insert(*key) {
            failures.push(format!("{key}: two {kind} probes"));
        }
        if !manifest.contains(*key) {
            failures.push(format!("{key}: stale {kind} probe (no manifest item)"));
        }
    }
    for key in manifest {
        if !seen.contains(key.as_str()) {
            failures.push(format!("{key}: manifest {kind} has no probe (add one)"));
        }
    }
}

#[tokio::test]
async fn contract_drift() {
    let manifest = load_manifest();
    let cases = load_vectors();
    let mut failures = Vec::new();

    // Entry points.
    let mut entry_items = BTreeMap::new();
    for (capability, file) in &manifest {
        for (i, item) in file.rust.entry_points.iter().enumerate() {
            entry_items.insert(format!("{capability}/entry_points/{i}"), item);
        }
    }
    let entry_keys: BTreeSet<String> = entry_items.keys().cloned().collect();
    let registry: Vec<&str> = ENTRY_PROBES.iter().map(|p| p.key).collect();
    completeness("entry point", &entry_keys, &registry, &mut failures);
    for probe in ENTRY_PROBES {
        let Some(item) = entry_items.get(probe.key) else {
            continue;
        };
        if item.name.as_deref() != probe.name {
            failures.push(format!(
                "{}: probe written for {:?}, manifest names {:?}",
                probe.key, probe.name, item.name
            ));
            continue;
        }
        let seen = match probe.probe {
            Probe::Runtime(run) => observed(run().await),
            Probe::Static(why) => Observed::Static(why),
            Probe::Case => {
                failures.push(format!(
                    "{}: an entry point cannot use a vector case",
                    probe.key
                ));
                continue;
            }
        };
        failures.extend(verdict(probe.key, item, seen));
    }

    // Inputs (`required: always` or `must: true`).
    let mut input_items = BTreeMap::new();
    for (capability, file) in &manifest {
        for input in file.inputs.iter().filter(|i| is_checked_input(i)) {
            input_items.insert(input_key(capability, &input.name), input);
        }
    }
    let input_keys: BTreeSet<String> = input_items.keys().cloned().collect();
    let registry: Vec<&str> = INPUT_PROBES.iter().map(|p| p.key).collect();
    completeness("input", &input_keys, &registry, &mut failures);
    for probe in INPUT_PROBES {
        let Some(input) = input_items.get(probe.key) else {
            continue;
        };
        let must = input.must == Some(true);
        let seen = match (probe.probe, must) {
            (Probe::Case, true) => {
                let Some(case) = cases.get(probe.key) else {
                    failures.push(format!(
                        "{}: must input has no configuration-error case",
                        probe.key
                    ));
                    continue;
                };
                observed(summarize(&run_case(probe.key, case, &mut failures).await))
            }
            (Probe::Case, false) => {
                failures.push(format!(
                    "{}: not a must input, so it has no vector case",
                    probe.key
                ));
                continue;
            }
            (_, true) => {
                failures.push(format!(
                    "{}: a must input's probe must be its configuration-error case",
                    probe.key
                ));
                continue;
            }
            (Probe::Runtime(run), false) => observed(run().await),
            (Probe::Static(why), false) => Observed::Static(why),
        };
        failures.extend(verdict(probe.key, &input.rust, seen));
    }

    assert!(
        failures.is_empty(),
        "contract drift ({} failure(s)):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}

#[tokio::test]
async fn contract_vectors() {
    let manifest = load_manifest();
    let cases = load_vectors();
    let mut failures = Vec::new();

    let mut must_inputs = BTreeMap::new();
    for (capability, file) in &manifest {
        for input in file.inputs.iter().filter(|i| i.must == Some(true)) {
            must_inputs.insert(input_key(capability, &input.name), input);
        }
    }
    for key in must_inputs.keys() {
        if !cases.contains_key(key) {
            failures.push(format!("{key}: must input has no configuration-error case"));
        }
    }
    let mut executed = 0;
    for (key, case) in &cases {
        let Some(input) = must_inputs.get(key) else {
            failures.push(format!(
                "{}: names {key}, which is not a must input",
                case.id
            ));
            continue;
        };
        let results = run_case(key, case, &mut failures).await;
        executed += results.len();
        let check = summarize(&results);
        failures.extend(verdict(
            &format!("{} {key}", case.id),
            &input.rust,
            observed(check),
        ));
    }
    let probe_keys: BTreeSet<(&str, Mode)> =
        VECTOR_PROBES.iter().map(|p| (p.key, p.mode)).collect();
    for (key, mode) in probe_keys {
        let used = cases
            .get(key)
            .is_some_and(|case| case.vectors.iter().any(|v| v.mode == mode));
        if !used {
            failures.push(format!("{key} {mode:?}: stale vector probe (no vector)"));
        }
    }
    assert!(executed > 0, "no configuration-error vectors executed");
    assert!(
        failures.is_empty(),
        "contract vectors ({} failure(s)):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}

/// Pins the rule that keeps a matches verdict honest: only a refusal with the
/// dedicated variant passes. `untyped` never passes, whatever the error, so an
/// item probed with it cannot read matches.
#[test]
fn untyped_refusal_never_passes() {
    let message_only = || Err::<(), _>(IdentityError::Validation("empty".into()));
    let dedicated = || Err::<(), _>(IdentityError::Configuration("empty".into()));
    let passed: BTreeMap<&str, bool> = BTreeMap::from([
        (
            "untyped, message-only",
            refused("", message_only(), untyped).is_ok(),
        ),
        (
            "untyped, dedicated",
            refused("", dedicated(), untyped).is_ok(),
        ),
        (
            "configuration, message-only",
            refused("", message_only(), configuration).is_ok(),
        ),
        (
            "configuration, dedicated",
            refused("", dedicated(), configuration).is_ok(),
        ),
        (
            "configuration, accepted",
            refused("", Ok::<(), IdentityError>(()), configuration).is_ok(),
        ),
    ]);
    let expected = BTreeMap::from([
        ("untyped, message-only", false),
        ("untyped, dedicated", false),
        ("configuration, message-only", false),
        ("configuration, dedicated", true),
        ("configuration, accepted", false),
    ]);
    assert_eq!(passed, expected);
}

fn vector_file_with(cases: &[(&str, &str, &[&str])]) -> String {
    let tests: Vec<serde_json::Value> = cases
        .iter()
        .map(|(id, input, names)| {
            serde_json::json!({
                "id": id,
                "title": "t",
                "given": "g",
                "when": "w",
                "then": "t",
                "references": ["r"],
                "contract": {"capability": "c", "input": input},
                "vectors": names.iter().map(|name| serde_json::json!({
                    "name": name,
                    "mode": "empty",
                    "expect": {"outcome": "reject", "error": "configuration", "request_sent": false},
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    serde_json::json!({
        "capability": "configuration-errors",
        "spec": "s",
        "spec_url": "u",
        "notes": "n",
        "tests": tests,
    })
    .to_string()
}

/// Two inputs with the same name would let the later status hide the earlier
/// one wherever inputs are keyed by name, so the shape check refuses them.
#[test]
fn duplicate_manifest_input_is_refused() {
    let text = std::fs::read_to_string(format!("{CONTRACT_DIR}/userinfo.json"))
        .expect("read userinfo.json");
    let mut doc: serde_json::Value = serde_json::from_str(&text).expect("decode userinfo.json");
    let first = doc["inputs"][0].clone();
    let name = first["name"].as_str().expect("input name").to_owned();
    doc["inputs"] = serde_json::json!([first.clone(), first]);
    let capability: Capability = serde_json::from_value(doc).expect("decode capability");
    let mut shape = Shape {
        file: "userinfo.json",
        problems: Vec::new(),
    };
    capability.check_shape(&mut shape);
    assert_eq!(
        shape.problems,
        vec![format!(
            "userinfo.json: inputs/{name}: duplicate input: a later status would hide the earlier one"
        )]
    );
}

#[test]
#[should_panic(expected = "duplicate case id CFG-901")]
fn duplicate_vector_case_id_is_refused() {
    parse_vectors(&vector_file_with(&[
        ("CFG-901", "a", &["empty"]),
        ("CFG-901", "b", &["empty"]),
    ]));
}

#[test]
#[should_panic(expected = "c/inputs/a: two cases (CFG-901 and CFG-902)")]
fn duplicate_vector_input_is_refused() {
    parse_vectors(&vector_file_with(&[
        ("CFG-901", "a", &["empty"]),
        ("CFG-902", "a", &["empty"]),
    ]));
}

#[test]
#[should_panic(expected = "CFG-901: duplicate vector \"empty\"")]
fn duplicate_vector_name_is_refused() {
    parse_vectors(&vector_file_with(&[("CFG-901", "a", &["empty", "empty"])]));
}
