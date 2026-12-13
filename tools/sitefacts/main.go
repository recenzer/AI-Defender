// Command sitefacts applies the upstream Nuclei regex matcher to a fixed vocabulary
// of response metadata. It has no destination, template or command-line interface.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
)

const maxInput = 64 * 1024

type check struct {
	header  string
	token   string
	pattern string
}

// Facts describe what is explicitly present. An omitted or unrecognized directive
// cannot establish which browser features an application actually uses.
var checks = []check{
	{"cross-origin-opener-policy", "coop", "^present$"},
	{"cross-origin-embedder-policy", "coep", "^present$"},
	{"cross-origin-resource-policy", "corp", "^present$"},
	{"permissions-policy", "permissions", ".+"},
	{"x-permitted-cross-domain-policies", "legacy", ".+"},
	{"x-permitted-cross-domain-policies", "legacy-none", "(?i)^none$"},
	{"permissions-policy", "camera-off", "(?i)(?:^|,)[ \t]*camera[ \t]*=[ \t]*[(][ \t]*[)][ \t]*(?:,|$)"},
	{"permissions-policy", "microphone-off", "(?i)(?:^|,)[ \t]*microphone[ \t]*=[ \t]*[(][ \t]*[)][ \t]*(?:,|$)"},
	{"permissions-policy", "geolocation-off", "(?i)(?:^|,)[ \t]*geolocation[ \t]*=[ \t]*[(][ \t]*[)][ \t]*(?:,|$)"},
	{"strict-transport-security", "subdomains", "(?i)(?:^|;)[ \t]*includesubdomains[ \t]*(?:;|$)"},
	{"cache-control", "no-store", "(?i)(?:^|,)[ \t]*no-store[ \t]*(?:,|$)"},
	{"cache-control", "private", "(?i)(?:^|,)[ \t]*private[ \t]*(?:,|$)"},
	{"content-security-policy-report-only", "report-only", "^present$"},
	{"x-dns-prefetch-control", "prefetch-off", "(?i)^off$"},
}

func facts(raw []byte) ([]string, error) {
	var fields [][]string
	if len(raw) > maxInput || json.Unmarshal(raw, &fields) != nil || fields == nil || len(fields) > 256 {
		return nil, errors.New("invalid input")
	}
	values := make(map[string][]string)
	for _, field := range fields {
		if len(field) != 2 || len(field[1]) > 8192 || strings.ContainsAny(field[1], "\r\n\x00") {
			return nil, errors.New("invalid field")
		}
		ok := false
		for _, rule := range checks {
			if field[0] == rule.header {
				ok = true
				break
			}
		}
		if !ok {
			return nil, errors.New("unknown field")
		}
		values[field[0]] = append(values[field[0]], strings.TrimSpace(field[1]))
	}
	result := []string{}
	for _, rule := range checks {
		m := matchers.Matcher{
			Type:  matchers.MatcherTypeHolder{MatcherType: matchers.RegexMatcher},
			Regex: []string{rule.pattern},
		}
		if err := m.CompileMatchers(); err != nil {
			return nil, err
		}
		for _, value := range values[rule.header] {
			if ok, _ := m.MatchRegex(value); ok {
				result = append(result, rule.token)
				break
			}
		}
	}
	sort.Strings(result)
	return result, nil
}

func main() {
	if len(os.Args) != 1 {
		os.Exit(2)
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
	if err != nil {
		os.Exit(2)
	}
	labels, err := facts(bytes.TrimSpace(raw))
	if err != nil || len(raw) > maxInput || json.NewEncoder(os.Stdout).Encode(labels) != nil {
		os.Exit(2)
	}
}
