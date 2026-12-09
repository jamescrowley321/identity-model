package spectest

import (
	"errors"
	"net/url"
	"reflect"
	"testing"

	"github.com/jamescrowley321/identity-model/go/pkg/token"
)

// runAuthorizationURLVector runs an authorization_url vector (ACG-007,
// ACG-008) against token.AuthorizationURL.
func runAuthorizationURLVector(t *testing.T, label string, v logicVector) {
	t.Helper()
	str := func(name string) string {
		s, _ := v.Input[name].(string)
		return s
	}
	var opts []token.AuthorizeOption
	if s, ok := v.Input["scope"].(string); ok {
		opts = append(opts, token.WithAuthorizationScope(s))
	}
	if s, ok := v.Input["response_type"].(string); ok {
		opts = append(opts, token.WithResponseType(s))
	}
	if s, ok := v.Input["state"].(string); ok {
		opts = append(opts, token.WithState(s))
	}
	if s, ok := v.Input["nonce"].(string); ok {
		opts = append(opts, token.WithNonce(s))
	}
	if _, ok := v.Input["code_challenge"]; ok {
		opts = append(opts, token.WithCodeChallenge(str("code_challenge"), str("code_challenge_method")))
	} else if _, ok := v.Input["code_challenge_method"]; ok {
		opts = append(opts, token.WithCodeChallenge("", str("code_challenge_method")))
	}
	if extra, ok := v.Input["extra_params"].(map[string]any); ok {
		for name, value := range extra {
			s, ok := value.(string)
			if !ok {
				t.Fatalf("%s: extra_params.%s is not a string", label, name)
			}
			opts = append(opts, token.WithAuthorizationParam(name, s))
		}
	}
	got, err := token.AuthorizationURL(str("authorization_endpoint"), str("client_id"), str("redirect_uri"), opts...)

	if v.Expect.Outcome == OutcomeReject {
		if got != "" {
			t.Errorf("%s: url = %q, want none", label, got)
		}
		switch v.Expect.Error {
		case "protocol_parameter":
			var pe *token.ProtocolParameterError
			if !errors.As(err, &pe) {
				t.Fatalf("%s: err = %v, want *token.ProtocolParameterError", label, err)
			}
			want := token.ProtocolParameterError{
				Reason:    token.ProtocolParameterReason(v.Expect.Reason),
				Parameter: v.Expect.Parameter,
			}
			if *pe != want {
				t.Errorf("%s: err = %+v, want %+v", label, *pe, want)
			}
		case "invalid_argument":
			if !errors.Is(err, token.ErrInvalidAuthorizationRequest) {
				t.Errorf("%s: err = %v, want token.ErrInvalidAuthorizationRequest", label, err)
			}
		default:
			t.Fatalf("%s: unknown expected error %q", label, v.Expect.Error)
		}
		return
	}
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("%s: parse %q: %v", label, got, err)
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		t.Fatalf("%s: parse query %q: %v", label, u.RawQuery, err)
	}
	params := map[string]any{}
	for name, vs := range values {
		if len(vs) != 1 {
			t.Fatalf("%s: parameter %q appears %d times", label, name, len(vs))
		}
		params[name] = vs[0]
	}
	u.RawQuery = ""
	result := map[string]any{"endpoint": u.String(), "params": params}
	if !reflect.DeepEqual(result, v.Expect.Result) {
		t.Errorf("%s: result = %v, want %v", label, result, v.Expect.Result)
	}
}

// stateErrors maps a canonical vector error to its token sentinel.
var stateErrors = map[string]error{
	"missing_state":  token.ErrStateMissing,
	"state_mismatch": token.ErrStateMismatch,
}

// runValidateStateVector runs a validate_state vector (ACG-009) against
// token.ValidateState. A null received state is the empty string in Go.
func runValidateStateVector(t *testing.T, label string, v logicVector) {
	t.Helper()
	received, _ := v.Input["received"].(string)
	expected, ok := v.Input["expected"].(string)
	if !ok {
		t.Fatalf("%s: input.expected is not a string", label)
	}
	err := token.ValidateState(received, expected)
	if v.Expect.Outcome == OutcomeAccept {
		if err != nil {
			t.Errorf("%s: %v", label, err)
		}
		return
	}
	want, ok := stateErrors[v.Expect.Error]
	if !ok {
		t.Fatalf("%s: unknown expected error %q", label, v.Expect.Error)
	}
	if err != want {
		t.Errorf("%s: err = %v, want %v", label, err, want)
	}
}
