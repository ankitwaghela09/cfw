package dnsfilter

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// CategoryList is a named set of domains from a category file.
// Each line in the file is either a domain or a comment starting with #.
type CategoryList struct {
	Name      string `json:"name"`
	Severity  string `json:"severity"`
	Domains   []string `json:"domains"`
	Source    string `json:"source"` // file path the list was loaded from
}

// LoadCategoryList reads a domain list from a file.
// Lines starting with # are treated as comments and ignored.
// Blank lines are skipped.
func LoadCategoryList(name, severity, path string) (*CategoryList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open category list %q: %w", path, err)
	}
	defer f.Close()

	cl := &CategoryList{
		Name:    name,
		Severity: severity,
		Source:  path,
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cl.Domains = append(cl.Domains, strings.ToLower(line))
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read category list %q: %w", path, err)
	}
	return cl, nil
}

// ToRules converts the category list into filtering rules.
func (cl *CategoryList) ToRules(action Action) []*Rule {
	rules := make([]*Rule, 0, len(cl.Domains))
	for i, d := range cl.Domains {
		rules = append(rules, &Rule{
			ID:       fmt.Sprintf("%s-%d", cl.Name, i),
			Domain:   d,
			Action:   action,
			Category: cl.Name,
			Enabled:  true,
		})
	}
	return rules
}

// DefaultCategoryLists returns the built-in category lists embedded in the package.
// These are starter lists; operators should replace them with curated feeds.
func DefaultCategoryLists() []*CategoryList {
	return []*CategoryList{
		{
			Name:     "malware",
			Severity: "critical",
			Domains: []string{
				"example-malware.com",
				"malicious-domain.test",
			},
			Source: "builtin",
		},
		{
			Name:     "phishing",
			Severity: "high",
			Domains: []string{
				"example-phishing.com",
				"fake-login.test",
			},
			Source: "builtin",
		},
		{
			Name:     "ads",
			Severity: "low",
			Domains: []string{
				"example-ads.com",
				"ad-tracker.test",
			},
			Source: "builtin",
		},
	}
}

// BuiltinRules returns filtering rules for all default category lists.
func BuiltinRules(action Action) []*Rule {
	var rules []*Rule
	for _, cl := range DefaultCategoryLists() {
		rules = append(rules, cl.ToRules(action)...)
	}
	return rules
}
