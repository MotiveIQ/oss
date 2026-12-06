package transport

import "crypto/tls"

// HybridTLS authenticates an in-cluster backend by its certificate name.
func HybridTLS(name string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: name, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}
