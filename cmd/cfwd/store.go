package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"cfw/pkg/policy"
)

// ConfigStore is the persistence backend for policies and API keys.
// ADR 0003 selects SQLite; this file provides in-memory and JSON-file
// implementations so the daemon works today, with SQLite wired in later.
type ConfigStore interface {
	// Policies returns all policies in order.
	Policies() policy.PolicyList
	// GetPolicy returns a policy by ID, or ok=false if absent.
	GetPolicy(id string) (*policy.Policy, bool)
	// CreatePolicy adds a new policy. Returns error if ID already exists.
	CreatePolicy(p *policy.Policy) error
	// UpdatePolicy replaces an existing policy. Returns error if absent.
	UpdatePolicy(id string, p *policy.Policy) error
	// DeletePolicy removes a policy by ID. Returns error if absent.
	DeletePolicy(id string) error
	// ValidAPIKey reports whether the given API key is accepted.
	ValidAPIKey(key string) bool
}

// MemoryStore is an in-memory ConfigStore.
type MemoryStore struct {
	mu      sync.RWMutex
	policies map[string]*policy.Policy
	apiKeys  map[string]bool
	order    []string // insertion order
}

// NewMemoryStore creates a MemoryStore with a default admin API key.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		policies: make(map[string]*policy.Policy),
		apiKeys:  map[string]bool{"admin": true},
	}
}

func (s *MemoryStore) Policies() policy.PolicyList {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(policy.PolicyList, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.policies[id])
	}
	return out
}

func (s *MemoryStore) GetPolicy(id string) (*policy.Policy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.policies[id]
	return p, ok
}

func (s *MemoryStore) CreatePolicy(p *policy.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.policies[p.ID]; exists {
		return fmt.Errorf("policy %q already exists", p.ID)
	}
	cp := *p // copy
	s.policies[p.ID] = &cp
	s.order = append(s.order, p.ID)
	return nil
}

func (s *MemoryStore) UpdatePolicy(id string, p *policy.Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.policies[id]; !exists {
		return fmt.Errorf("policy %q not found", id)
	}
	cp := *p
	cp.ID = id
	s.policies[id] = &cp
	return nil
}

func (s *MemoryStore) DeletePolicy(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.policies[id]; !exists {
		return fmt.Errorf("policy %q not found", id)
	}
	delete(s.policies, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return nil
}

func (s *MemoryStore) ValidAPIKey(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.apiKeys[key]
}

// FileStore persists policies and API keys to a JSON file.
type FileStore struct {
	mu     sync.RWMutex
	path   string
	policies map[string]*policy.Policy
	order    []string
	apiKeys  map[string]bool
}

// NewFileStore loads (or creates) a JSON config store at path.
func NewFileStore(path string) (*FileStore, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	s := &FileStore{
		path:     abs,
		policies: make(map[string]*policy.Policy),
		apiKeys:  map[string]bool{"admin": true},
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		// File doesn't exist yet; create it on first write.
		return s, nil
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return s, nil
}

// UnmarshalJSON implements json.Unmarshaler for FileStore.
func (s *FileStore) UnmarshalJSON(data []byte) error {
	aux := struct {
		Policies []*policy.Policy `json:"policies"`
		APIKeys  []string         `json:"api_keys"`
	}{}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	for _, p := range aux.Policies {
		if p == nil {
			continue
		}
		cp := *p
		s.policies[p.ID] = &cp
		s.order = append(s.order, p.ID)
	}
	for _, k := range aux.APIKeys {
		s.apiKeys[k] = true
	}
	return nil
}

func (s *FileStore) Policies() policy.PolicyList {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(policy.PolicyList, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, s.policies[id])
	}
	return out
}

func (s *FileStore) GetPolicy(id string) (*policy.Policy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.policies[id]
	return p, ok
}

func (s *FileStore) CreatePolicy(p *policy.Policy) error {
	s.mu.Lock()
	if _, exists := s.policies[p.ID]; exists {
		s.mu.Unlock()
		return fmt.Errorf("policy %q already exists", p.ID)
	}
	cp := *p
	s.policies[p.ID] = &cp
	s.order = append(s.order, p.ID)
	s.mu.Unlock()
	return s.persist()
}

func (s *FileStore) UpdatePolicy(id string, p *policy.Policy) error {
	s.mu.Lock()
	if _, exists := s.policies[id]; !exists {
		s.mu.Unlock()
		return fmt.Errorf("policy %q not found", id)
	}
	cp := *p
	cp.ID = id
	s.policies[id] = &cp
	s.mu.Unlock()
	return s.persist()
}

func (s *FileStore) DeletePolicy(id string) error {
	s.mu.Lock()
	if _, exists := s.policies[id]; !exists {
		s.mu.Unlock()
		return fmt.Errorf("policy %q not found", id)
	}
	delete(s.policies, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
	return s.persist()
}

func (s *FileStore) ValidAPIKey(key string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.apiKeys[key]
}

func (s *FileStore) persist() error {
	aux := struct {
		Policies []*policy.Policy `json:"policies"`
		APIKeys  []string         `json:"api_keys"`
	}{}
	s.mu.RLock()
	for _, id := range s.order {
		aux.Policies = append(aux.Policies, s.policies[id])
	}
	for k := range s.apiKeys {
		aux.APIKeys = append(aux.APIKeys, k)
	}
	s.mu.RUnlock()
	for k := range s.apiKeys {
		aux.APIKeys = append(aux.APIKeys, k)
	}
	data, err := json.MarshalIndent(aux, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(s.path, data, 0o600)
}
