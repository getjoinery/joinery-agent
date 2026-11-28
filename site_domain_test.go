package main

import (
	"os"
	"path/filepath"
	"testing"
)

// webDir is read as the site reads it: the host, without a scheme or a
// trailing slash.
func TestSiteDomainFromWebDir(t *testing.T) {
	for in, want := range map[string]string{
		"copytest.example.com":          "copytest.example.com",
		"https://copytest.example.com/": "copytest.example.com",
		"HTTP://copytest.example.com":   "copytest.example.com",
		" copytest.example.com ":        "copytest.example.com",
		"":                              "",
	} {
		if got := siteDomainFromWebDir(in); got != want {
			t.Errorf("siteDomainFromWebDir(%q) = %q, want %q", in, got, want)
		}
	}
}

// The domain is the config's as it is now: a move after the agent started
// (manage_domain.sh set rewrites webDir) is what the next status reports, and
// the value read at start answers only while the config cannot be read.
func TestCurrentSiteDomainReadsTheConfigAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "Globalvars_site.php")
	t.Setenv("JOINERY_CONFIG", path)
	write := func(domain string) {
		body := "<?php\n$this->settings['dbname'] = 'x';\n$this->settings['webDir'] = '" + domain + "';\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{SiteDomain: "old.example.com"}
	write("old.example.com")
	if got := currentSiteDomain(cfg); got != "old.example.com" {
		t.Fatalf("before the move: %q", got)
	}
	write("home.example.com")
	if got := currentSiteDomain(cfg); got != "home.example.com" {
		t.Errorf("after the move: %q, want home.example.com", got)
	}
	os.Remove(path)
	if got := currentSiteDomain(cfg); got != "old.example.com" {
		t.Errorf("config unreadable: %q, want the value read at start", got)
	}
	if got := currentSiteDomain(&Config{Siteless: true, SiteDomain: "x.example.com"}); got != "" {
		t.Errorf("siteless machine: %q, want none", got)
	}
}
