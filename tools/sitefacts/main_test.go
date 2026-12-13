package main

import (
	"strings"
	"testing"
)

func TestPositiveAttributes(t *testing.T) {
	fields := "[[\"permissions-policy\",\"camera=(),geolocation=(),microphone=()\"]," +
		"[\"strict-transport-security\",\"max-age=123; includeSubDomains\"]," +
		"[\"cache-control\",\"private, no-store\"],[\"cache-control\",\"private\"]," +
		"[\"cross-origin-resource-policy\",\"present\"],[\"cross-origin-embedder-policy\",\"present\"]," +
		"[\"cross-origin-opener-policy\",\"present\"],[\"content-security-policy-report-only\",\"present\"]," +
		"[\"x-permitted-cross-domain-policies\",\"none\"],[\"x-dns-prefetch-control\",\"off\"]]"
	values, err := facts([]byte(fields))
	if err != nil || len(values) != len(checks) {
		t.Fatalf("unexpected result %v, %v", values, err)
	}
}

func TestOmissionsAndInvalidInput(t *testing.T) {
	for _, raw := range []string{"[]", "[[\"cache-control\",\"no-store-x\"]]",
		"[[\"strict-transport-security\",\"xincludesubdomains\"]]"} {
		values, err := facts([]byte(raw))
		if err != nil || len(values) > 0 {
			t.Fatalf("expected no matches, got %v", values)
		}
	}
	for _, raw := range []string{"null", "{}", "[[]]", "[[\"cookie\",\"text\"]]", "[[\"url\",\"text\"]]",
		"[[\"cache-control\",\"a\\nb\"]]", strings.Repeat("x", maxInput+1)} {
		if _, err := facts([]byte(raw)); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
}
