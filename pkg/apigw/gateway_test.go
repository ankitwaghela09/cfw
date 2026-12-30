package apigw

import (
	"testing"
)

func TestGatewayRouteMatch(t *testing.T) {
	r := &Route{
		ID:       "1",
		Name:     "api",
		Path:     "/api/*",
		Methods:  []string{"GET", "POST"},
		Action:   ActionProxy,
		Enabled:  true,
	}

	if !r.Match("/api/users", "GET") {
		t.Fatal("expected match for /api/users GET")
	}
	if r.Match("/api/users", "DELETE") {
		t.Fatal("expected no match for DELETE method")
	}
	if r.Match("/other", "GET") {
		t.Fatal("expected no match for /other")
	}
}

func TestGatewayCRUD(t *testing.T) {
	g := NewGateway(Config{Enabled: true})

	g.AddRoute(&Route{ID: "1", Name: "r1", Path: "/a/*", Action: ActionProxy, Enabled: true})
	if g.Count() != 1 {
		t.Fatal("expected 1 route")
	}

	g.RemoveRoute("1")
	if g.Count() != 0 {
		t.Fatal("expected 0 routes after removal")
	}
}

func TestGatewayMatch(t *testing.T) {
	g := NewGateway(Config{Enabled: true})
	g.AddRoute(&Route{ID: "1", Name: "api", Path: "/api/*", Methods: []string{"GET"}, Action: ActionProxy, Enabled: true})

	r := g.Match("/api/users", "GET")
	if r == nil || r.ID != "1" {
		t.Fatal("expected to match route 1")
	}

	if r := g.Match("/api/users", "POST"); r != nil {
		t.Fatal("expected no match for POST method")
	}

	if r := g.Match("/other", "GET"); r != nil {
		t.Fatal("expected no match for /other")
	}
}
