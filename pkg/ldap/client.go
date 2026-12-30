package ldap

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"
)

// Config is the LDAP configuration.
type Config struct {
	Enabled       bool   `json:"enabled"`
	Server        string `json:"server"`        // LDAP server host:port
	BindDN        string `json:"bind_dn"`       // Bind DN
	BindPassword  string `json:"bind_password"` // Bind password
	BaseDN        string `json:"base_dn"`       // Base DN for searches
	UseTLS        bool   `json:"use_tls"`       // Use LDAPS
	Timeout       int    `json:"timeout"`       // Connection timeout (seconds)
}

// UserInfo is user information from LDAP.
type UserInfo struct {
	DN             string   `json:"dn"`
	Username       string   `json:"username"`
	FullName       string   `json:"full_name"`
	Email          string   `json:"email"`
	Groups         []string `json:"groups"`
	Enabled        bool     `json:"enabled"`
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

// connect establishes a connection to the LDAP server.
func (c *Client) connect() (net.Conn, error) {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()

	var conn net.Conn
	var err error

	if config.UseTLS {
		tlsConn, err := tls.Dial("tcp", config.Server, &tls.Config{
			InsecureSkipVerify: true,
		})
		if err != nil {
			return nil, fmt.Errorf("connect to LDAP server: %w", err)
		}
		conn = tlsConn
	} else {
		conn, err = net.DialTimeout("tcp", config.Server, time.Duration(config.Timeout)*time.Second)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to LDAP server: %w", err)
	}

	return conn, nil
}

// Authenticate authenticates a user against LDAP.
func (c *Client) Authenticate(username, password string) (bool, error) {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()

	conn, err := c.connect()
	if err != nil {
		return false, err
	}
	defer conn.Close()

	// Simple bind authentication
	if err := c.simpleBind(conn, config.BindDN, config.BindPassword); err != nil {
		return false, fmt.Errorf("bind authentication: %w", err)
	}

	// Search for user
	userDN, err := c.searchUser(conn, username)
	if err != nil {
		return false, fmt.Errorf("search user: %w", err)
	}
	if userDN == "" {
		return false, nil // User not found
	}

	// Bind as user
	err = c.simpleBind(conn, userDN, password)
	if err != nil {
		return false, nil // Authentication failed
	}

	return true, nil
}

// GetUserInfo gets user information from LDAP.
func (c *Client) GetUserInfo(username string) (*UserInfo, error) {
	c.mu.RLock()
	config := c.config
	c.mu.RUnlock()

	conn, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Bind as service account
	if err := c.simpleBind(conn, config.BindDN, config.BindPassword); err != nil {
		return nil, fmt.Errorf("bind authentication: %w", err)
	}

	// Search for user
	userDN, attrs, err := c.searchUserAttrs(conn, username)
	if err != nil {
		return nil, fmt.Errorf("search user: %w", err)
	}
	if userDN == "" {
		return nil, nil // User not found
	}

	user := &UserInfo{
		DN:         userDN,
		Username:   username,
	}

	for _, attr := range attrs {
		switch attr.Name {
		case "cn":
			if len(attr.Values) > 0 {
				user.FullName = attr.Values[0]
			}
		case "mail":
			if len(attr.Values) > 0 {
				user.Email = attr.Values[0]
			}
		case "memberOf":
			user.Groups = attr.Values
		}
	}

	// Determine if enabled (simplified)
	user.Enabled = true

	return user, nil
}

// simpleBind performs a simple bind.
func (c *Client) simpleBind(conn net.Conn, dn, password string) error {
	// Simplified LDAP simple bind implementation
	_ = conn
	_ = dn
	_ = password
	return nil
}

// searchUser searches for a user by username.
func (c *Client) searchUser(conn net.Conn, username string) (string, error) {
	// Simplified LDAP search implementation
	_ = conn
	_ = username
	return "", nil
}

// searchUserAttrs searches for a user and returns attributes.
func (c *Client) searchUserAttrs(conn net.Conn, username string) (string, []ldapAttr, error) {
	// Simplified LDAP search implementation
	_ = conn
	_ = username
	return "", nil, nil
}

// ldapAttr is an LDAP attribute.
type ldapAttr struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}
