package vpn

import (
	"fmt"
	"strings"
)

// IKEVersion is the IKE protocol version.
type IKEVersion string

const (
	IKEv1 IKEVersion = "ikev1"
	IKEv2 IKEVersion = "ikev2"
)

// AuthMethod is the IPsec authentication method.
type AuthMethod string

const (
	AuthPSK   AuthMethod = "psk"   // pre-shared key
	AuthCert  AuthMethod = "cert"  // X.509 certificate
)

// DHGroup is the Diffie-Hellman group for IPsec.
type DHGroup string

const (
	DHGroup14  DHGroup = "modp2048"
	DHGroup15  DHGroup = "modp3072"
	DHGroup16  DHGroup = "modp4096"
	DHGroup19  DHGroup = "ecp256"
	DHGroup20  DHGroup = "ecp384"
)

// IPsecConfig is the site-to-site IPsec tunnel configuration.
type IPsecConfig struct {
	TunnelID    string       `json:"tunnel_id"`
	IKEVersion  IKEVersion   `json:"ike_version"`
	AuthMethod  AuthMethod   `json:"auth_method"`
	PSK         string       `json:"psk,omitempty"`          // pre-shared key (if psk auth)
	LocalCert   string       `json:"local_cert,omitempty"`   // local cert path (if cert auth)
	LocalKey    string       `json:"local_key,omitempty"`    // local key path (if cert auth)
	RemoteCert  string       `json:"remote_cert,omitempty"`  // remote cert path (if cert auth)
	DHGroup     DHGroup      `json:"dh_group"`
	Encryption  string       `json:"encryption"`  // e.g. aes256
	Hash        string       `json:"hash"`        // e.g. sha256
	PFS         string       `json:"pfs"`         // perfect forward secrecy group
	IKELifetime string       `json:"ike_lifetime"` // e.g. 28800s
	Ephemeral   bool         `json:"ephemeral"`    // route-based vs policy-based
}

// Validate checks IPsec configuration fields.
func (c *IPsecConfig) Validate() error {
	if c.TunnelID == "" {
		return fmt.Errorf("tunnel_id is required")
	}
	if c.IKEVersion != IKEv1 && c.IKEVersion != IKEv2 {
		return fmt.Errorf("invalid ike_version %q (ikev1|ikev2)", c.IKEVersion)
	}
	if c.AuthMethod != AuthPSK && c.AuthMethod != AuthCert {
		return fmt.Errorf("invalid auth_method %q (psk|cert)", c.AuthMethod)
	}
	if c.AuthMethod == AuthPSK && c.PSK == "" {
		return fmt.Errorf("psk is required for psk authentication")
	}
	if c.AuthMethod == AuthCert && (c.LocalCert == "" || c.LocalKey == "") {
		return fmt.Errorf("local_cert and local_key are required for cert authentication")
	}
	if c.DHGroup == "" {
		c.DHGroup = DHGroup14
	}
	if c.Encryption == "" {
		c.Encryption = "aes256"
	}
	if c.Hash == "" {
		c.Hash = "sha256"
	}
	return nil
}

// strongswanConf renders a strongswan ipsec.conf connection block.
func (c *IPsecConfig) strongswanConn(name string) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("conn %s\n", name))
	b.WriteString(fmt.Sprintf("    ike=%s-%s-%s\n", c.Encryption, c.Hash, c.DHGroup))
	b.WriteString(fmt.Sprintf("    esp=%s-%s-%s\n", c.Encryption, c.Hash, c.PFS))
	b.WriteString(fmt.Sprintf("    keyexchange=%s\n", string(c.IKEVersion)))
	b.WriteString(fmt.Sprintf("    ikelifetime=%s\n", c.IKELifetime))
	b.WriteString("    type=tunnel\n")
	b.WriteString("    auto=start\n")
	switch c.AuthMethod {
	case AuthPSK:
		b.WriteString("    authby=psk\n")
	case AuthCert:
		b.WriteString("    authby=rsasig\n")
	}
	if c.Ephemeral {
		b.WriteString("    policy=route\n")
	}
	b.WriteString("    rekey=yes\n")
	return b.String()
}

// strongswanSecrets renders the IPsec secrets line.
func (c *IPsecConfig) strongswanSecret(local, remote string) string {
	if c.AuthMethod != AuthPSK {
		return ""
	}
	return fmt.Sprintf("%s %s : PSK \"%s\"\n", local, remote, c.PSK)
}
