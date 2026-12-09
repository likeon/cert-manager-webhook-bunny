package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/client-go/rest"

	"github.com/aardbol/cert-manager-webhook-bunny/internal/bunny"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPinnedSolverLifecycle(t *testing.T) {
	const host = "_acme-challenge.foo"
	const zonePath = "/dnszone/12345"
	cr := &v1alpha1.ChallengeRequest{
		ResourceNamespace: "issuer-ns",
		ResolvedFQDN:      host + ".example.com.",
		Key:               "challenge-value",
		Config:            &extapi.JSON{Raw: []byte(`{"secretRef":"bunny-api","zoneId":12345}`)},
	}
	zone := bunny.Zone{ID: 12345, Domain: "example.com", Records: []bunny.Record{
		{ID: 10, Name: host, Type: bunny.RecordTypeTXT, Value: "keep-me"},
	}}
	var requests []string
	// Nonparallel test: intercept new Bunny clients without contacting public API.
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			defer r.Body.Close()
		}
		w := httptest.NewRecorder()
		request := r.Method + " " + r.URL.RequestURI()
		requests = append(requests, request)
		if r.Header.Get("AccessKey") != "test-key" {
			return nil, fmt.Errorf("missing scoped key")
		}
		switch request {
		case "GET " + zonePath:
			json.NewEncoder(w).Encode(zone)
		case "PUT " + zonePath + "/records":
			var record bunny.CreateRecordRequest
			if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
				return nil, err
			}
			if record.Name != host || record.Value != cr.Key || record.Type != bunny.RecordTypeTXT || record.TTL != 120 {
				return nil, fmt.Errorf("unexpected record %+v", record)
			}
			zone.Records = append(zone.Records, bunny.Record{ID: 11, Name: host, Value: cr.Key, Type: record.Type})
			w.WriteHeader(http.StatusNoContent)
		case "DELETE " + zonePath + "/records/11":
			zone.Records = slices.DeleteFunc(zone.Records, func(r bunny.Record) bool { return r.ID == 11 })
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusForbidden)
		}
		return w.Result(), nil
	})

	solver := &bunnyDNSProviderSolver{}
	kube := &rest.Config{Host: "https://kube.test", Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/namespaces/issuer-ns/secrets/bunny-api" {
			return nil, fmt.Errorf("unexpected Kubernetes request: %s %s", r.Method, r.URL)
		}
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		w.WriteString(`{"apiVersion":"v1","kind":"Secret","data":{"api-key":"dGVzdC1rZXk="}}`)
		return w.Result(), nil
	})}
	if err := solver.Initialize(kube, nil); err != nil {
		t.Fatal(err)
	}
	for _, solve := range []func(*v1alpha1.ChallengeRequest) error{solver.Present, solver.Present, solver.CleanUp, solver.CleanUp} {
		if err := solve(cr); err != nil {
			t.Fatal(err)
		}
	}
	cr.ResolvedFQDN = "_acme-challenge.example.org."
	for _, solve := range []func(*v1alpha1.ChallengeRequest) error{solver.Present, solver.CleanUp} {
		if err := solve(cr); err == nil || !strings.Contains(err.Error(), "not within zone") {
			t.Fatalf("expected zone mismatch, got %v", err)
		}
	}
	const get = "GET " + zonePath
	want := []string{get, "PUT " + zonePath + "/records", get, get, "DELETE " + zonePath + "/records/11", get, get, get}
	if !slices.Equal(requests, want) {
		t.Errorf("unexpected Bunny requests: got %v, want %v", requests, want)
	}
	if len(zone.Records) != 1 || zone.Records[0].ID != 10 {
		t.Errorf("expected only unrelated record, got %+v", zone.Records)
	}
}
