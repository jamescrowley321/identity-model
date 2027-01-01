// Package contract loads the cross-language public contract manifest
// (spec/contract/*.json) and the configuration-error contract vectors
// (spec/vectors/configuration-errors.json) into strict typed values. The
// package's tests check the Go column of the manifest against the public API
// under go/pkg: see drift_test.go and vectors_test.go.
//
// Decoding is strict: unknown fields are rejected, every status is one of the
// closed set matches/diverges/missing, and every diverges/missing item must
// carry a note. That is the shape check of spec/contract/contract.schema.json
// in typed form.
package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"reflect"
	"sort"
	"strings"
)

// SchemaFile is the JSON Schema that sits next to the manifest files; it is
// not a manifest file itself.
const SchemaFile = "contract.schema.json"

// Status is a language's standing against one contract item.
type Status string

// The closed set of statuses (contract.schema.json #/definitions/status).
const (
	Matches  Status = "matches"
	Diverges Status = "diverges"
	Missing  Status = "missing"
)

// UnmarshalJSON rejects any status outside the closed set.
func (s *Status) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch Status(v) {
	case Matches, Diverges, Missing:
		*s = Status(v)
		return nil
	}
	return fmt.Errorf("status %q is not one of matches, diverges, missing", v)
}

// Required is how an input is required (contract.schema.json input.required).
type Required string

// The closed set of requirement levels.
const (
	Always      Required = "always"
	Conditional Required = "conditional"
	Optional    Required = "optional"
)

// UnmarshalJSON rejects any requirement level outside the closed set.
func (r *Required) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch Required(v) {
	case Always, Conditional, Optional:
		*r = Required(v)
		return nil
	}
	return fmt.Errorf("required %q is not one of always, conditional, optional", v)
}

// Citation is a spec reference.
type Citation struct {
	Ref string `json:"ref"`
	URL string `json:"url,omitempty"`
}

// LanguageItem is how one language meets one contract item.
type LanguageItem struct {
	Name   string `json:"name,omitempty"`
	Status Status `json:"status"`
	Note   string `json:"note,omitempty"`
	Issues []int  `json:"issues,omitempty"`
}

// ExtraEntryPoint is a public entry point with no Python counterpart.
type ExtraEntryPoint struct {
	Name   string `json:"name"`
	Note   string `json:"note,omitempty"`
	Issues []int  `json:"issues,omitempty"`
}

// Language is a Go or Rust column.
type Language struct {
	Package          string            `json:"package,omitempty"`
	EntryPoints      []LanguageItem    `json:"entry_points"`
	ExtraEntryPoints []ExtraEntryPoint `json:"extra_entry_points,omitempty"`
}

// PythonEntryPoint is one reference entry point.
type PythonEntryPoint struct {
	Sync      string `json:"sync"`
	Aio       string `json:"aio,omitempty"`
	Signature string `json:"signature,omitempty"`
	Returns   string `json:"returns,omitempty"`
	Failure   string `json:"failure"`
}

// Python is the reference column.
type Python struct {
	EntryPoints []PythonEntryPoint `json:"entry_points"`
}

// Input is one contract input.
type Input struct {
	Name         string          `json:"name"`
	Python       string          `json:"python"`
	Required     Required        `json:"required"`
	Condition    string          `json:"condition,omitempty"`
	KeywordOnly  *bool           `json:"keyword_only,omitempty"`
	Default      json.RawMessage `json:"default,omitempty"`
	Missing      string          `json:"missing"`
	Empty        string          `json:"empty,omitempty"`
	Must         bool            `json:"must,omitempty"`
	Spec         []Citation      `json:"spec"`
	Go           LanguageItem    `json:"go"`
	Rust         LanguageItem    `json:"rust"`
	PythonStatus *LanguageItem   `json:"python_status,omitempty"`
}

// Error is one error kind a caller can tell apart.
type Error struct {
	Kind         string        `json:"kind"`
	Python       string        `json:"python"`
	When         string        `json:"when"`
	Go           LanguageItem  `json:"go"`
	Rust         LanguageItem  `json:"rust"`
	PythonStatus *LanguageItem `json:"python_status,omitempty"`
}

// Todo is a contract rule that is not settled yet.
type Todo struct {
	Topic  string `json:"topic"`
	Note   string `json:"note"`
	Issues []int  `json:"issues,omitempty"`
}

// Rule is capability-level behaviour not tied to one input.
type Rule struct {
	ID           string        `json:"id"`
	Rule         string        `json:"rule"`
	Spec         []Citation    `json:"spec"`
	Vectors      []string      `json:"vectors,omitempty"`
	PythonStatus *LanguageItem `json:"python_status,omitempty"`
	Go           LanguageItem  `json:"go"`
	Rust         LanguageItem  `json:"rust"`
}

// Capability is one spec/contract/<capability>.json file.
type Capability struct {
	Schema     string     `json:"$schema,omitempty"`
	Capability string     `json:"capability"`
	Title      string     `json:"title"`
	Spec       []Citation `json:"spec"`
	Vectors    []string   `json:"vectors,omitempty"`
	Notes      []string   `json:"notes,omitempty"`
	Python     Python     `json:"python"`
	Go         Language   `json:"go"`
	Rust       Language   `json:"rust"`
	Inputs     []Input    `json:"inputs"`
	Errors     []Error    `json:"errors"`
	Todo       []Todo     `json:"todo,omitempty"`
	Rules      []Rule     `json:"rules,omitempty"`
}

// decodeStrict decodes exactly one JSON value from b into v, rejecting unknown
// fields and trailing data.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after the JSON value")
	}
	return nil
}

// LoadManifest reads every manifest file in fsys (the spec/contract
// directory), skipping the schema, and returns the capabilities sorted by name.
func LoadManifest(fsys fs.FS) ([]Capability, error) {
	names, err := fs.Glob(fsys, "*.json")
	if err != nil {
		return nil, err
	}
	var caps []Capability
	for _, name := range names {
		if name == SchemaFile {
			continue
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		var c Capability
		if err := decodeStrict(b, &c); err != nil {
			return nil, fmt.Errorf("decode %s: %w", name, err)
		}
		if want := strings.TrimSuffix(name, path.Ext(name)); c.Capability != want {
			return nil, fmt.Errorf("%s: capability %q does not match the file name", name, c.Capability)
		}
		if err := c.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		caps = append(caps, c)
	}
	if len(caps) == 0 {
		return nil, errors.New("no manifest files found")
	}
	sort.Slice(caps, func(i, j int) bool { return caps[i].Capability < caps[j].Capability })
	return caps, nil
}

// checkItem enforces the languageItem rules the decoder cannot: status is
// present and a diverges/missing item carries a note.
func checkItem(where string, it LanguageItem) error {
	switch it.Status {
	case "":
		return fmt.Errorf("%s: status is missing", where)
	case Diverges, Missing:
		if it.Note == "" {
			return fmt.Errorf("%s: status %s needs a note", where, it.Status)
		}
	}
	return nil
}

// requireNonEmpty reports the first named field of v (a struct) whose value is
// the zero value, standing in for the schema's required/minLength/minItems.
func requireNonEmpty(where string, fields map[string]any) error {
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := reflect.ValueOf(fields[k])
		if !v.IsValid() || v.IsZero() || (v.Kind() == reflect.Slice && v.Len() == 0) {
			return fmt.Errorf("%s: %s is required", where, k)
		}
	}
	return nil
}

func (c *Capability) check() error {
	if err := requireNonEmpty("capability", map[string]any{
		"capability": c.Capability, "title": c.Title, "spec": c.Spec,
		"python.entry_points": c.Python.EntryPoints,
		"go.entry_points":     c.Go.EntryPoints,
		"rust.entry_points":   c.Rust.EntryPoints,
	}); err != nil {
		return err
	}
	if c.Inputs == nil || c.Errors == nil {
		return errors.New("inputs and errors are required (an empty list is fine)")
	}
	for lang, col := range map[string]Language{"go": c.Go, "rust": c.Rust} {
		for i, ep := range col.EntryPoints {
			if err := checkItem(fmt.Sprintf("%s.entry_points[%d]", lang, i), ep); err != nil {
				return err
			}
		}
	}
	seen := map[string]bool{}
	for _, in := range c.Inputs {
		where := "input " + in.Name
		if seen[in.Name] {
			return fmt.Errorf("duplicate input %q: a later status would hide the earlier one", in.Name)
		}
		seen[in.Name] = true
		if err := requireNonEmpty(where, map[string]any{
			"name": in.Name, "python": in.Python, "required": in.Required, "missing": in.Missing,
		}); err != nil {
			return err
		}
		if in.Spec == nil {
			return fmt.Errorf("%s: spec is required", where)
		}
		if in.Required == Conditional && in.Condition == "" {
			return fmt.Errorf("%s: a conditional input needs a condition", where)
		}
		if in.Must && len(in.Spec) == 0 {
			return fmt.Errorf("%s: a must input needs a spec citation", where)
		}
		if err := checkLanguages(where, in.Go, in.Rust, in.PythonStatus); err != nil {
			return err
		}
	}
	for _, e := range c.Errors {
		if err := checkLanguages("error "+e.Kind, e.Go, e.Rust, e.PythonStatus); err != nil {
			return err
		}
	}
	for _, r := range c.Rules {
		if err := checkLanguages("rule "+r.ID, r.Go, r.Rust, r.PythonStatus); err != nil {
			return err
		}
	}
	return nil
}

func checkLanguages(where string, goItem, rustItem LanguageItem, py *LanguageItem) error {
	if err := checkItem(where+" go", goItem); err != nil {
		return err
	}
	if err := checkItem(where+" rust", rustItem); err != nil {
		return err
	}
	if py != nil {
		return checkItem(where+" python_status", *py)
	}
	return nil
}

// Vector modes of a configuration-error vector.
const (
	ModeEmpty   = "empty"
	ModeOmitted = "omitted"
)

// VectorFile is spec/vectors/configuration-errors.json.
type VectorFile struct {
	Capability string       `json:"capability"`
	Spec       string       `json:"spec"`
	SpecURL    string       `json:"spec_url"`
	Notes      string       `json:"notes,omitempty"`
	Tests      []VectorCase `json:"tests"`
}

// VectorCase is one configuration-error case: one must input.
type VectorCase struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	Given      string         `json:"given"`
	When       string         `json:"when"`
	Then       string         `json:"then"`
	References []string       `json:"references,omitempty"`
	Contract   ContractRef    `json:"contract"`
	Vectors    []ConfigVector `json:"vectors"`
}

// ContractRef names the manifest input a case covers.
type ContractRef struct {
	Capability string `json:"capability"`
	Input      string `json:"input"`
}

// Key is the drift-test key of the referenced input.
func (r ContractRef) Key() string { return InputKey(r.Capability, r.Input) }

// ConfigVector is one executable vector of a case.
type ConfigVector struct {
	Name   string       `json:"name"`
	Mode   string       `json:"mode"`
	Expect ConfigExpect `json:"expect"`
}

// ConfigExpect is the expected outcome of a configuration-error vector.
type ConfigExpect struct {
	Outcome     string `json:"outcome"`
	Error       string `json:"error"`
	RequestSent bool   `json:"request_sent"`
}

// RejectBeforeRequest is the only expectation a configuration-error vector
// may carry.
var RejectBeforeRequest = ConfigExpect{Outcome: "reject", Error: "configuration", RequestSent: false}

// LoadVectors reads and checks a configuration-error vector file.
func LoadVectors(fsys fs.FS, name string) (*VectorFile, error) {
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	var f VectorFile
	if err := decodeStrict(b, &f); err != nil {
		return nil, fmt.Errorf("decode %s: %w", name, err)
	}
	seen := map[string]bool{}
	inputs := map[string]string{}
	for _, c := range f.Tests {
		if seen[c.ID] {
			return nil, fmt.Errorf("%s: duplicate case id %s", name, c.ID)
		}
		seen[c.ID] = true
		key := InputKey(c.Contract.Capability, c.Contract.Input)
		if previous, ok := inputs[key]; ok {
			return nil, fmt.Errorf("%s: %s and %s both cover %s", name, previous, c.ID, key)
		}
		inputs[key] = c.ID
		if len(c.Vectors) == 0 {
			return nil, fmt.Errorf("%s: %s has no vectors", name, c.ID)
		}
		names := map[string]bool{}
		for _, v := range c.Vectors {
			if names[v.Name] {
				return nil, fmt.Errorf("%s: %s: duplicate vector name %q", name, c.ID, v.Name)
			}
			names[v.Name] = true
			if v.Mode != ModeEmpty && v.Mode != ModeOmitted {
				return nil, fmt.Errorf("%s: %s/%s: mode %q is not empty or omitted", name, c.ID, v.Name, v.Mode)
			}
			if v.Expect != RejectBeforeRequest {
				return nil, fmt.Errorf("%s: %s/%s: expect %+v, want %+v", name, c.ID, v.Name, v.Expect, RejectBeforeRequest)
			}
		}
	}
	return &f, nil
}

// EntryPointKey is the drift-test key of a language entry point.
func EntryPointKey(capability string, i int) string {
	return fmt.Sprintf("%s/entry_points/%d", capability, i)
}

// InputKey is the drift-test key of an input.
func InputKey(capability, input string) string {
	return capability + "/inputs/" + input
}
