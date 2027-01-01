package contract

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
)

func sortedKeys[K cmp.Ordered, V any](m map[K]V) []K {
	return slices.Sorted(maps.Keys(m))
}

// checkedInput reports whether the drift test checks an input: it is always
// required, or a spec MUST depends on it.
func checkedInput(in Input) bool { return in.Required == Always || in.Must }

// driftItem is one manifest item in the Go column the drift test checks.
type driftItem struct {
	name string // entry points: the manifest name
	item LanguageItem
	must bool
}

func driftItems(caps []Capability) map[string]driftItem {
	items := map[string]driftItem{}
	for _, c := range caps {
		for i, ep := range c.Go.EntryPoints {
			items[EntryPointKey(c.Capability, i)] = driftItem{name: ep.Name, item: ep}
		}
		for _, in := range c.Inputs {
			if checkedInput(in) {
				items[InputKey(c.Capability, in.Name)] = driftItem{item: in.Go, must: in.Must}
			}
		}
	}
	return items
}

// verdict applies the manifest status to a probe result: matches must be
// satisfied; diverges/missing must not be (a known gap, logged), and fail the
// test once they are, so the manifest is flipped.
func verdict(t *testing.T, it LanguageItem, static string, failures []string) {
	t.Helper()
	switch {
	case static != "" && it.Status == Matches:
		t.Errorf("manifest says matches, but the probe is a static gap (%s): a matches item needs a real probe", static)
	case static != "":
		t.Logf("known gap (%s, issues %v, static: %s): %s", it.Status, it.Issues, static, it.Note)
	case len(failures) == 0 && it.Status == Matches:
	case len(failures) == 0:
		t.Errorf("manifest says %s (%s), but the probe is now satisfied: flip the manifest to matches and drop note/issues", it.Status, it.Note)
	case it.Status == Matches:
		t.Errorf("manifest says matches, but the probe is not satisfied:\n  %s", strings.Join(failures, "\n  "))
	default:
		t.Logf("known gap (%s, issues %v): %s\n  %s", it.Status, it.Issues, it.Note, strings.Join(failures, "\n  "))
	}
}

// TestDrift checks every Go entry point and every always/must input of the
// manifest against the public Go API.
func TestDrift(t *testing.T) {
	caps := loadManifest(t)
	vectors := loadVectors(t)
	items := driftItems(caps)

	casesByKey := map[string]VectorCase{}
	for _, c := range vectors.Tests {
		casesByKey[c.Contract.Key()] = c
	}

	// One registry of probes: entry points, plain inputs, and must inputs whose
	// probe is their configuration-errors case.
	probes := map[string]probe{}
	for k, p := range entryPointProbes {
		probes[k] = p
	}
	for k, p := range inputProbes {
		probes[k] = p
	}
	for k, impl := range contractCases {
		if _, dup := probes[k]; dup {
			t.Errorf("%s: registered both as an input probe and as a contract case", k)
		}
		vc, ok := casesByKey[k]
		if !ok {
			// Reported by TestContractVectors; the probe still runs statically.
			probes[k] = probe{static: impl.static, check: func(*testing.T) []string {
				return []string{"no configuration-errors case for " + k}
			}}
			continue
		}
		probes[k] = probe{static: impl.static, check: func(t *testing.T) []string {
			return runCase(t, vc, impl)
		}}
	}

	for _, k := range sortedKeys(probes) {
		if _, ok := items[k]; !ok {
			t.Errorf("%s: stale probe, no such manifest item (only go entry points and always/must inputs are checked)", k)
		}
	}

	for _, k := range sortedKeys(items) {
		it := items[k]
		t.Run(k, func(t *testing.T) {
			p, ok := probes[k]
			if !ok {
				t.Fatalf("no probe for this manifest item: add one")
			}
			_, isCase := contractCases[k]
			if it.must != isCase {
				t.Fatalf("must=%v, but registered as contract case=%v: a must input's probe is its configuration-errors case", it.must, isCase)
			}
			if strings.Contains(k, "/entry_points/") && p.name != it.name {
				t.Fatalf("probe written for %q, manifest entry point is %q", p.name, it.name)
			}
			var failures []string
			if p.static == "" {
				failures = p.check(t)
			}
			verdict(t, it.item, p.static, failures)
		})
	}
}

// TestManifestShape pins the loader's strictness: an unknown field, a status
// outside the closed set, a diverges item without a note, and two inputs with
// the same name (the later status would hide the earlier one) are rejected.
func TestManifestShape(t *testing.T) {
	withInputs := func(goEP string, inputs ...string) string {
		return fmt.Sprintf(`{"capability":"x","title":"X","spec":[{"ref":"r"}],
			"python":{"entry_points":[{"sync":"py_identity_model.f","failure":"raises"}]},
			"go":{"entry_points":[%s]},"rust":{"entry_points":[{"status":"matches"}]},
			"inputs":[%s],"errors":[]}`, goEP, strings.Join(inputs, ","))
	}
	base := func(goEP string) string { return withInputs(goEP) }
	input := func(goStatus string) string {
		return `{"name":"a","python":"a","required":"always","missing":"m","spec":[],
			"go":{"status":"` + goStatus + `","note":"n"},"rust":{"status":"matches"}}`
	}
	validEP := `{"name":"f","status":"matches"}`
	cases := map[string]struct {
		doc     string
		wantErr string
	}{
		"valid":         {doc: base(`{"name":"f","status":"matches"}`)},
		"unknown field": {doc: base(`{"name":"f","status":"matches","bogus":1}`), wantErr: "unknown field"},
		"bad status":    {doc: base(`{"name":"f","status":"partial"}`), wantErr: "not one of matches"},
		"no note":       {doc: base(`{"name":"f","status":"diverges"}`), wantErr: "needs a note"},
		"no status":     {doc: base(`{"name":"f"}`), wantErr: "status is missing"},
		"one input":     {doc: withInputs(validEP, input("diverges"))},
		"duplicate input": {
			doc:     withInputs(validEP, input("matches"), input("diverges")),
			wantErr: `duplicate input "a"`,
		},
	}
	for _, name := range sortedKeys(cases) {
		tc := cases[name]
		t.Run(name, func(t *testing.T) {
			fsys := fstest.MapFS{"x.json": {Data: []byte(tc.doc)}, SchemaFile: {Data: []byte("{not json")}}
			_, err := LoadManifest(fsys)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestVerdictHelpers pins the rule that keeps a matches verdict honest: only a
// typed refusal before any request passes. untyped and shared never pass, so
// an item probed with them cannot read matches.
func TestVerdictHelpers(t *testing.T) {
	plain := errors.New("message only")
	typed := &jwt.MalformedTokenError{Reason: "empty"}
	cases := map[string]struct {
		why      string
		wantPass bool
	}{
		"untyped refusal":         {why: untyped(nil, plain)},
		"untyped no error":        {why: untyped(nil, nil)},
		"refusedAs wrong type":    {why: refusedAs[*jwt.MalformedTokenError](nil, plain)},
		"refusedAs typed":         {why: refusedAs[*jwt.MalformedTokenError](nil, typed), wantPass: true},
		"refusedIs wrong error":   {why: refusedIs(nil, plain, jwt.ErrMalformedToken)},
		"refusedIs sentinel":      {why: refusedIs(nil, typed, jwt.ErrMalformedToken), wantPass: true},
		"refusedAs typed no call": {why: refusedAs[*jwt.MalformedTokenError](nil, nil)},
		"shared type refusal":     {why: shared[*jwt.MalformedTokenError](nil, typed)},
		"shared wrong type":       {why: shared[*jwt.MalformedTokenError](nil, plain)},
	}
	for _, name := range sortedKeys(cases) {
		tc := cases[name]
		t.Run(name, func(t *testing.T) {
			if passed := tc.why == ""; passed != tc.wantPass {
				t.Fatalf("passed = %v, want %v (verdict %q)", passed, tc.wantPass, tc.why)
			}
		})
	}
}

// TestVectorsShape pins LoadVectors: a case with no vectors would pass
// vacuously, and a duplicate case id, input or vector name would let a later
// result overwrite an earlier failure, so each is rejected.
func TestVectorsShape(t *testing.T) {
	vectorCase := func(id, input string, names ...string) string {
		vectors := make([]string, 0, len(names))
		for _, n := range names {
			vectors = append(vectors, `{"name":"`+n+`","mode":"empty",
				"expect":{"outcome":"reject","error":"configuration","request_sent":false}}`)
		}
		return `{"id":"` + id + `","title":"t","given":"g","when":"w","then":"t",
			"contract":{"capability":"c","input":"` + input + `"},
			"vectors":[` + strings.Join(vectors, ",") + `]}`
	}
	tests := map[string]struct {
		cases []string
		want  string
	}{
		"no vectors": {
			cases: []string{vectorCase("CFG-X", "a")},
			want:  "CFG-X has no vectors",
		},
		"duplicate id": {
			cases: []string{vectorCase("CFG-X", "a", "empty"), vectorCase("CFG-X", "b", "empty")},
			want:  "duplicate case id CFG-X",
		},
		"duplicate input": {
			cases: []string{vectorCase("CFG-X", "a", "empty"), vectorCase("CFG-Y", "a", "empty")},
			want:  "CFG-X and CFG-Y both cover c/inputs/a",
		},
		"duplicate vector name": {
			cases: []string{vectorCase("CFG-X", "a", "empty", "empty")},
			want:  `CFG-X: duplicate vector name "empty"`,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			data := `{"capability":"x","spec":"s","spec_url":"u","tests":[` + strings.Join(tc.cases, ",") + `]}`
			_, err := LoadVectors(fstest.MapFS{"v.json": {Data: []byte(data)}}, "v.json")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}
