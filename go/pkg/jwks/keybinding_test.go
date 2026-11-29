package jwks

import (
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"
)

var (
	bindingKeyA = JSONWebKey{Kty: "RSA", Kid: "a", Use: "sig", N: "modulus-a", E: "AQAB"}
	bindingKeyB = JSONWebKey{Kty: "RSA", Kid: "b", Use: "sig", N: "modulus-b", E: "AQAB"}
)

func TestBindAlgorithm_DistinctKeysBindIndependently(t *testing.T) {
	s := &JSONWebKeySet{}
	if err := s.BindAlgorithm(&bindingKeyA, "RS256"); err != nil {
		t.Fatalf("bind a: %v", err)
	}
	if err := s.BindAlgorithm(&bindingKeyB, "PS256"); err != nil {
		t.Fatalf("bind b: %v", err)
	}
	err := s.BindAlgorithm(&bindingKeyB, "RS256")
	var mismatch *KeyAlgorithmMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("err = %v, want *KeyAlgorithmMismatchError", err)
	}
	want := KeyAlgorithmMismatchError{Kid: "b", KeyAlg: "PS256", Alg: "RS256", Bound: true}
	if *mismatch != want {
		t.Errorf("mismatch = %+v, want %+v", *mismatch, want)
	}
}

func TestBindAlgorithm_SameMaterialUnderAnotherKidIsTheSameKey(t *testing.T) {
	s := &JSONWebKeySet{}
	if err := s.BindAlgorithm(&bindingKeyA, "RS256"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	renamed := bindingKeyA
	renamed.Kid = "renamed"
	if err := s.BindAlgorithm(&renamed, "PS256"); !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Fatalf("err = %v, want ErrKeyAlgorithmMismatch", err)
	}
}

func TestBindAlgorithm_CertificateMetadataDoesNotSplitAKey(t *testing.T) {
	s := &JSONWebKeySet{}
	first := bindingKeyA
	first.Extra = map[string]json.RawMessage{"x5t": json.RawMessage(`"thumbprint-1"`)}
	alias := bindingKeyA
	alias.Kid = "alias"
	alias.Extra = map[string]json.RawMessage{"x5t": json.RawMessage(`"thumbprint-2"`)}
	if err := s.BindAlgorithm(&first, "RS256"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := s.BindAlgorithm(&alias, "PS256"); !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Fatalf("err = %v, want ErrKeyAlgorithmMismatch", err)
	}
}

func TestBindAlgorithm_KeyDeclaringAlgIsNotBound(t *testing.T) {
	s := &JSONWebKeySet{}
	declared := bindingKeyA
	declared.Alg = "RS256"
	if err := s.BindAlgorithm(&declared, "RS256"); err != nil {
		t.Fatalf("bind declared: %v", err)
	}
	if err := s.BindAlgorithm(&bindingKeyA, "PS256"); err != nil {
		t.Fatalf("bind alg-less after declared: %v", err)
	}
}

func TestBindAlgorithm_ConcurrentFirstUseBindsOneAlgorithm(t *testing.T) {
	s := &JSONWebKeySet{}
	algs := []string{"RS256", "PS256", "RS256", "PS256", "RS256", "PS256", "RS256", "PS256"}
	accepted := make([]string, len(algs))
	var start, done sync.WaitGroup
	start.Add(1)
	for i, alg := range algs {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			if s.BindAlgorithm(&bindingKeyA, alg) == nil {
				accepted[i] = alg
			}
		}()
	}
	start.Done()
	done.Wait()

	got := map[string]bool{}
	for _, alg := range accepted {
		if alg != "" {
			got[alg] = true
		}
	}
	if !reflect.DeepEqual(got, map[string]bool{"RS256": true}) && !reflect.DeepEqual(got, map[string]bool{"PS256": true}) {
		t.Fatalf("accepted algorithms = %v, want exactly one", got)
	}
}
