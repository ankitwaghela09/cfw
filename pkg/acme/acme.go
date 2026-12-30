package acme

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Directory is the ACME directory object (RFC 8555 section 7.1).
type Directory struct {
	NewAccount          string         `json:"newAccount"`
	NewOrder            string         `json:"newOrder"`
	NewAuthz            string         `json:"newAuthz"`
	NewCertificate      string         `json:"newCertificate"`
	RevokeCert          string         `json:"revokeCert"`
	KeyChange           string         `json:"keyChange"`
	Meta                DirectoryMeta  `json:"meta"`
}

// DirectoryMeta contains metadata about the ACME server.
type DirectoryMeta struct {
	TermsOfService          string   `json:"termsOfService"`
	Website                 string   `json:"website"`
	CaaIdentities           []string `json:"caaIdentities"`
	ExternalAccountRequired bool     `json:"externalAccountRequired"`
}

// Account represents an ACME account.
type Account struct {
	URI        string             `json:"uri,omitempty"`
	Key        *ecdsa.PrivateKey  `json:"-"`
	Status     string             `json:"status,omitempty"`
	Contact    []string           `json:"contact,omitempty"`
	CreatedAt  time.Time          `json:"created_at,omitempty"`
}

// Order represents an ACME order (RFC 8555 section 7.4).
type Order struct {
	URI            string          `json:"uri,omitempty"`
	Status         string          `json:"status,omitempty"`
	Expires        time.Time       `json:"expires,omitempty"`
	Identifiers    []Identifier    `json:"identifiers"`
	Authorizations []AuthzURL      `json:"authorizations,omitempty"`
	FinalizeURL    string          `json:"finalize_url,omitempty"`
	Certificate    string          `json:"certificate,omitempty"`
}

// Identifier is a domain identifier in an order.
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// AuthzURL is an authorization URL reference.
type AuthzURL struct {
	URL string `json:"url"`
}

// Authorization represents an ACME authorization (RFC 8555 section 7.3).
type Authorization struct {
	URI         string      `json:"uri,omitempty"`
	Status      string      `json:"status,omitempty"`
	Expires     time.Time   `json:"expires,omitempty"`
	Identifier  Identifier  `json:"identifier"`
	Challenges  []Challenge `json:"challenges"`
}

// Challenge represents an ACME challenge (RFC 8555 section 7.5).
type Challenge struct {
	URI        string    `json:"uri,omitempty"`
	Type       string    `json:"type"`
	URL        string    `json:"url,omitempty"`
	Token      string    `json:"token,omitempty"`
	Status     string    `json:"status,omitempty"`
	Validated  time.Time `json:"validated,omitempty"`
}

// Problem is an ACME problem detail (RFC 7807).
type Problem struct {
	Type     string `json:"type,omitempty"`
	Title    string `json:"title,omitempty"`
	Status   int    `json:"status,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Instance string `json:"instance,omitempty"`
}

// Certificate represents an issued certificate.
type Certificate struct {
	Domain     string    `json:"domain"`
	CertPEM    string    `json:"cert_pem"`
	ChainPEM   string    `json:"chain_pem"`
	KeyPEM     string    `json:"key_pem"`
	NotAfter   time.Time `json:"not_after"`
	IssuedAt   time.Time `json:"issued_at"`
	OrderURI   string    `json:"order_uri,omitempty"`
}

// Client is an ACME client.
type Client struct {
	DirectoryURL string
	Directory    *Directory
	Account      *Account
	HTTPClient   *http.Client
}

// NewClient creates a new ACME client and fetches the directory.
func NewClient(directoryURL string) (*Client, error) {
	c := &Client{
		DirectoryURL: directoryURL,
		HTTPClient:   &http.Client{Timeout: 30 * time.Second},
	}

	dir, err := c.fetchDirectory()
	if err != nil {
		return nil, fmt.Errorf("fetch directory: %w", err)
	}
	c.Directory = dir
	return c, nil
}

// fetchDirectory fetches the ACME directory from the server.
func (c *Client) fetchDirectory() (*Directory, error) {
	resp, err := c.HTTPClient.Get(c.DirectoryURL)
	if err != nil {
		return nil, fmt.Errorf("get directory: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory request failed: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read directory body: %w", err)
	}

	var dir Directory
	if err := json.Unmarshal(body, &dir); err != nil {
		return nil, fmt.Errorf("parse directory: %w", err)
	}
	return &dir, nil
}

// GenerateAccountKey generates a new EC P-256 account key.
func GenerateAccountKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// RegisterAccount registers a new ACME account (RFC 8555 section 7.3).
func (c *Client) RegisterAccount(key *ecdsa.PrivateKey, emails []string, tosAgreed bool) (*Account, error) {
	payload := map[string]interface{}{
		"contact":               emails,
		"termsOfServiceAgreed":  tosAgreed,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal account payload: %w", err)
	}

	jws, err := signJWS(c.Directory.NewAccount, key, payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("sign account JWS: %w", err)
	}

	reqBody, err := json.Marshal(jws)
	if err != nil {
		return nil, fmt.Errorf("marshal JWS request: %w", err)
	}

	resp, err := c.HTTPClient.Post(c.Directory.NewAccount, "application/jose+json", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("post newAccount: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read newAccount response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("newAccount failed: %s: %s", resp.Status, string(body))
	}

	account := &Account{
		Key:        key,
		Status:     "valid",
		Contact:    emails,
		CreatedAt:  time.Now(),
	}

	if loc := resp.Header.Get("Location"); loc != "" {
		account.URI = loc
	}

	return account, nil
}

// NewOrder creates a new order for domain certificates (RFC 8555 section 7.4).
func (c *Client) NewOrder(account *Account, domains []string) (*Order, error) {
	identifiers := make([]Identifier, len(domains))
	for i, d := range domains {
		identifiers[i] = Identifier{Type: "dns", Value: d}
	}

	payload := map[string]interface{}{
		"identifiers": identifiers,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal order payload: %w", err)
	}

	jws, err := signJWS(c.Directory.NewOrder, account.Key, payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("sign order JWS: %w", err)
	}

	reqBody, err := json.Marshal(jws)
	if err != nil {
		return nil, fmt.Errorf("marshal order JWS request: %w", err)
	}

	resp, err := c.HTTPClient.Post(c.Directory.NewOrder, "application/jose+json", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("post newOrder: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read newOrder response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("newOrder failed: %s: %s", resp.Status, string(body))
	}

	var order Order
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, fmt.Errorf("parse order: %w", err)
	}

	if loc := resp.Header.Get("Location"); loc != "" {
		order.URI = loc
	}

	return &order, nil
}

// GetAuthorization fetches an authorization by URL (POST-as-GET).
func (c *Client) GetAuthorization(account *Account, authzURL string) (*Authorization, error) {
	jws, err := signJWS(authzURL, account.Key, []byte{})
	if err != nil {
		return nil, fmt.Errorf("sign authz JWS: %w", err)
	}

	reqBody, err := json.Marshal(jws)
	if err != nil {
		return nil, fmt.Errorf("marshal authz JWS request: %w", err)
	}

	req, err := http.NewRequest("POST", authzURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create authz request: %w", err)
	}
	req.Header.Set("Content-Type", "application/jose+json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post authz: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read authz response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authz failed: %s: %s", resp.Status, string(body))
	}

	var authz Authorization
	if err := json.Unmarshal(body, &authz); err != nil {
		return nil, fmt.Errorf("parse authz: %w", err)
	}
	return &authz, nil
}

// AnswerChallenge responds to a challenge (RFC 8555 section 7.5.1).
func (c *Client) AnswerChallenge(account *Account, challengeURL string, token string) error {
	keyAuth := base64.RawURLEncoding.EncodeToString([]byte(token)) + "." + accountKeyThumbprint(account.Key)

	payload := map[string]interface{}{
		"keyAuthorization": keyAuth,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal challenge response: %w", err)
	}

	jws, err := signJWS(challengeURL, account.Key, payloadBytes)
	if err != nil {
		return fmt.Errorf("sign challenge JWS: %w", err)
	}

	reqBody, err := json.Marshal(jws)
	if err != nil {
		return fmt.Errorf("marshal challenge JWS request: %w", err)
	}

	resp, err := c.HTTPClient.Post(challengeURL, "application/jose+json", bytes.NewReader(reqBody))
	if err != nil {
		return fmt.Errorf("post challenge response: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read challenge response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("challenge response failed: %s: %s", resp.Status, string(body))
	}

	return nil
}

// FinalizeOrder finalizes an order with a CSR (RFC 8555 section 7.4).
func (c *Client) FinalizeOrder(account *Account, order *Order, csrDER []byte) (*Order, error) {
	payload := map[string]interface{}{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal finalize payload: %w", err)
	}

	jws, err := signJWS(order.FinalizeURL, account.Key, payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("sign finalize JWS: %w", err)
	}

	reqBody, err := json.Marshal(jws)
	if err != nil {
		return nil, fmt.Errorf("marshal finalize JWS request: %w", err)
	}

	resp, err := c.HTTPClient.Post(order.FinalizeURL, "application/jose+json", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("post finalize: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read finalize response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("finalize failed: %s: %s", resp.Status, string(body))
	}

	var finalized Order
	if err := json.Unmarshal(body, &finalized); err != nil {
		return nil, fmt.Errorf("parse finalize: %w", err)
	}
	return &finalized, nil
}

// DownloadCertificate downloads the issued certificate (RFC 8555 section 7.4.2).
func (c *Client) DownloadCertificate(account *Account, certURL string) ([]byte, error) {
	jws, err := signJWS(certURL, account.Key, []byte{})
	if err != nil {
		return nil, fmt.Errorf("sign cert download JWS: %w", err)
	}

	reqBody, err := json.Marshal(jws)
	if err != nil {
		return nil, fmt.Errorf("marshal cert download JWS request: %w", err)
	}

	req, err := http.NewRequest("POST", certURL, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create cert download request: %w", err)
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("Accept", "application/pem-certificate-chain")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download certificate: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read certificate response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("download certificate failed: %s: %s", resp.Status, string(body))
	}

	return body, nil
}

// accountKeyThumbprint computes the JWK thumbprint of the account key (RFC 7638).
func accountKeyThumbprint(key *ecdsa.PrivateKey) string {
	pub := key.PublicKey
	xBytes := pub.X.Bytes()
	yBytes := pub.Y.Bytes()
	// P-256 coordinates are 32 bytes; left-pad if necessary
	xPadded := make([]byte, 32)
	yPadded := make([]byte, 32)
	copy(xPadded[32-len(xBytes):], xBytes)
	copy(yPadded[32-len(yBytes):], yBytes)

	jwk := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(xPadded),
		"y":   base64.RawURLEncoding.EncodeToString(yPadded),
	}
	jwkBytes, err := json.Marshal(jwk)
	if err != nil {
		return ""
	}
	hash := sha256.Sum256(jwkBytes)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// signJWS creates a JWS protected header + payload + signature (RFC 7515/7518).
func signJWS(url string, key *ecdsa.PrivateKey, payload []byte) (map[string]interface{}, error) {
	header := map[string]interface{}{
		"alg": "ES256",
		"jwk": map[string]interface{}{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(key.PublicKey.X.Bytes()),
			"y":   base64.RawURLEncoding.EncodeToString(key.PublicKey.Y.Bytes()),
		},
		"url":  url,
		"nonce": "",
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("marshal JWS header: %w", err)
	}

	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." + base64.RawURLEncoding.EncodeToString(payload)

	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		return nil, fmt.Errorf("ecdsa sign: %w", err)
	}

	sig := append(r.Bytes(), s.Bytes()...)

	return map[string]interface{}{
		"protected": base64.RawURLEncoding.EncodeToString(headerBytes),
		"payload":   base64.RawURLEncoding.EncodeToString(payload),
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

var _ = errors.New
