package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCheckAcceptsHealthyServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	if err := check(server.Client(), server.URL+"/health"); err != nil {
		t.Fatalf("check returned error for healthy server: %v", err)
	}
}

func TestCheckRejectsUnhealthyStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	if err := check(server.Client(), server.URL+"/health"); err == nil {
		t.Fatal("check accepted a non-200 response")
	}
}
