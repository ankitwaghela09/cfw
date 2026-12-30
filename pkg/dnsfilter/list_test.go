package dnsfilter

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCategoryList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "malware.txt")
	content := "# comment line\nevil.com\nwww.evil.com\n\n# another comment\nbad.test\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write test file: %v", err)
	}

	cl, err := LoadCategoryList("malware", "high", path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cl.Name != "malware" || cl.Severity != "high" || cl.Source != path {
		t.Fatalf("unexpected category list fields: %+v", cl)
	}
	if len(cl.Domains) != 3 {
		t.Fatalf("expected 3 domains, got %d: %v", len(cl.Domains), cl.Domains)
	}
	if cl.Domains[0] != "evil.com" || cl.Domains[1] != "www.evil.com" || cl.Domains[2] != "bad.test" {
		t.Fatalf("unexpected domains: %v", cl.Domains)
	}
}

func TestLoadCategoryListMissingFile(t *testing.T) {
	if _, err := LoadCategoryList("missing", "high", "/nonexistent/file.txt"); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestCategoryListToRules(t *testing.T) {
	cl := &CategoryList{
		Name:     "test",
		Severity: "medium",
		Domains:  []string{"a.com", "b.com"},
		Source:   "test",
	}
	rules := cl.ToRules(ActionBlock)
	if len(rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(rules))
	}
	if rules[0].Action != ActionBlock || rules[0].Category != "test" {
		t.Fatalf("unexpected rule fields: %+v", rules[0])
	}
	if rules[0].ID != "test-0" || rules[1].ID != "test-1" {
		t.Fatalf("unexpected rule IDs: %s, %s", rules[0].ID, rules[1].ID)
	}
	if !rules[0].Enabled {
		t.Fatal("expected rule enabled by default")
	}
}

func TestDefaultCategoryLists(t *testing.T) {
	lists := DefaultCategoryLists()
	if len(lists) != 3 {
		t.Fatalf("expected 3 default lists, got %d", len(lists))
	}
	names := map[string]bool{}
	for _, l := range lists {
		names[l.Name] = true
	}
	if !names["malware"] || !names["phishing"] || !names["ads"] {
		t.Fatalf("expected malware, phishing, ads lists, got %v", names)
	}
}

func TestBuiltinRules(t *testing.T) {
	rules := BuiltinRules(ActionBlock)
	if len(rules) == 0 {
		t.Fatal("expected builtin rules")
	}
	for _, r := range rules {
		if r.Action != ActionBlock {
			t.Fatalf("expected block action, got %s", r.Action)
		}
		if !r.Enabled {
			t.Fatal("expected builtin rules enabled")
		}
	}
}
