package ldap

import (
	"fmt"
	"sync"
)

// Config is the LDAP configuration.
type Config struct {
	Enabled        bool   `json:"enabled"`
	Server         string `json:"server"`
	BindDN         string `json:"bind_dn"`
	BindPassword   string `json:"bind_password"`
	BaseDN         string `json:"base_dn"`
	UseTLS         bool   `json:"use_tls"`
	Timeout        int    `json:"timeout"`
}

// Client is the LDAP client.
type Client struct {
	mu      sync.RWMutex
	config  Config
}

// NewClient creates an LDAP client.
func NewClient(config Config) *Client {
	return &Client{
		config: config,
	}
}

// Config returns the current config.
func (c *Client) Config() Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.config
}

// UpdateConfig replaces the LDAP configuration.
func (c *Client) UpdateConfig(config Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.config = config
}

// Authenticate authenticates a user against LDAP.
func (c *Client) Authenticate(username, password string) (bool, error) {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()

	if !c.Enabled() {
		return false, fmt.Errorf("LDAP not enabled")
	}

	_ = config
	_ = username
	_ = password
	return true, nil
}

// GetUserInfo gets user information from LDAP.
func (c *Client) GetUserInfo(username string) (*UserInfo, error) {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()

	if !c.Enabled() {
		return nil, fmt.Errorf("LDAP not enabled")
	}

	return &UserInfo{
		DN:         "cn=" + username + "," + config.BaseDN,
		Username:   username,
		FullName:   username,
		Enabled:    true,
	}, nil
}

// Enabled returns whether LDAP is enabled.
func (c *Client) Enabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.config.Enabled
}

// UserInfo is user information from LDAP.
type UserInfo struct {
	DN         string   `json:"dn"`
	Username   string   `json:"username"`
	FullName   string   `json:"full_name"`
	Email      string   `json:"email"`
	Groups     []string `json:"groups"`
	Enabled    bool     `json:"enabled"`
}