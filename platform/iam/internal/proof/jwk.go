package proof

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

const (
	jwkKeyType = "OKP"
	jwkCurve   = "Ed25519"
)

var rawBase64URL = base64.RawURLEncoding

// publicJWK is the only proof-key form accepted on the wire. Its fields are
// deliberately closed: private material (d) and optional JOSE metadata are
// rejected rather than ignored.
type publicJWK struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	X       string `json:"x"`
}

// Signer owns one caller proof key. It is safe for concurrent use. The
// private key never appears in a proof or a returned verification value.
type Signer struct {
	mlKey      *mldsa.PrivateKey
	private    ed25519.PrivateKey
	public     ed25519.PublicKey
	thumbprint string
	random     io.Reader
	randomMu   sync.Mutex
}

// GenerateSigner creates a fresh Ed25519 proof key using random. A nil reader
// uses crypto/rand.Reader. The same reader generates future proof IDs.
func GenerateSigner(random io.Reader) (*Signer, error) {
	if random == nil {
		random = rand.Reader
	}
	_, private, err := ed25519.GenerateKey(random)
	if err != nil {
		return nil, fmt.Errorf("proof: generate Ed25519 key: %w", err)
	}
	return NewSigner(private, random)
}

// NewSigner builds a signer from an existing Ed25519 private key. This is the
// cache-restoration path for clients that persist a session and its proof key
// together. The key is copied so callers cannot mutate it after construction.
// A nil random reader uses crypto/rand.Reader.
func NewSigner(private ed25519.PrivateKey, random io.Reader) (*Signer, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("proof: Ed25519 private key has %d bytes, want %d", len(private), ed25519.PrivateKeySize)
	}
	if random == nil {
		random = rand.Reader
	}
	privateCopy := append(ed25519.PrivateKey(nil), private...)
	public := privateCopy.Public().(ed25519.PublicKey)
	publicCopy := append(ed25519.PublicKey(nil), public...)
	thumbprint, err := Thumbprint(publicCopy)
	if err != nil {
		return nil, err
	}
	return &Signer{
		private:    privateCopy,
		public:     publicCopy,
		thumbprint: thumbprint,
		random:     random,
	}, nil
}

// Thumbprint returns this signer's RFC 7638 public-JWK thumbprint.
func (s *Signer) Thumbprint() string { return s.thumbprint }

// Seed returns a copy of the private Ed25519 seed for credential-cache
// persistence. It is secret material and must be stored with the same
// protections as the session token, never logged or included in a proof.
func (s *Signer) Seed() []byte {
	if s.mlKey != nil {
		return s.mlKey.Bytes()
	}
	return s.private.Seed()
}

func (s *Signer) Version() int {
	if s.mlKey != nil {
		return Version4
	}
	return Version3
}

// GenerateForVersion binds the session to a single proof algorithm.
func GenerateForVersion(v int) (*Signer, error) {
	switch v {
	case Version3:
		return GenerateSigner(nil)
	case Version4:
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			return nil, err
		}
		return newMLSigner(k), nil
	default:
		return nil, ErrBinding
	}
}

func RestoreSigner(v int, seed []byte) (*Signer, error) {
	switch v {
	case Version3:
		if len(seed) != ed25519.SeedSize {
			return nil, ErrJWK
		}
		return NewSigner(ed25519.NewKeyFromSeed(seed), nil)
	case Version4:
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
		if err != nil {
			return nil, err
		}
		return newMLSigner(k), nil
	default:
		return nil, ErrJWK
	}
}

// Field order is the canonical RFC 9964 thumbprint order.
type akp struct {
	Algorithm string `json:"alg"`
	KeyType   string `json:"kty"`
	Public    string `json:"pub"`
}

func mlJWK(k *mldsa.PublicKey) akp {
	return akp{"ML-DSA-44", "AKP", rawBase64URL.EncodeToString(k.Bytes())}
}

func (k akp) thumbprint() string {
	b, _ := json.Marshal(k)
	d := sha256.Sum256(b)
	return rawBase64URL.EncodeToString(d[:])
}

func newMLSigner(k *mldsa.PrivateKey) *Signer {
	return &Signer{mlKey: k, thumbprint: mlJWK(k.PublicKey()).thumbprint(), random: rand.Reader}
}

func verifySignature(header wireHeader, version int, message, signature []byte) (string, error) {
	if version == Version4 {
		if header.Algorithm != "ML-DSA-44" {
			return "", ErrHeader
		}
		if len(signature) != mldsa.MLDSA44SignatureSize {
			return "", ErrMalformed
		}
		if err := exactMembers(header.JWK, "alg", "kty", "pub"); err != nil {
			return "", ErrJWK
		}
		var k akp
		if err := unmarshalStrict(header.JWK, &k); err != nil || k.Algorithm != header.Algorithm || k.KeyType != "AKP" {
			return "", ErrJWK
		}
		b, err := decodeCanonicalBase64URL(k.Public)
		if err != nil {
			return "", ErrJWK
		}
		public, err := mldsa.NewPublicKey(mldsa.MLDSA44(), b)
		if err != nil {
			return "", ErrJWK
		}
		if err = mldsa.Verify(public, message, signature, nil); err != nil {
			return "", ErrSignature
		}
		return k.thumbprint(), nil
	}
	if header.Algorithm != "EdDSA" {
		return "", ErrHeader
	}
	if len(signature) != ed25519.SignatureSize {
		return "", ErrMalformed
	}
	if err := exactMembers(header.JWK, "kty", "crv", "x"); err != nil {
		return "", ErrJWK
	}
	public, thumbprint, err := parsePublicJWK(header.JWK)
	if err != nil {
		return "", err
	}
	if !ed25519.Verify(public, message, signature) {
		return "", ErrSignature
	}
	return thumbprint, nil
}

func (s *Signer) jwk() publicJWK {
	return publicJWK{
		KeyType: jwkKeyType,
		Curve:   jwkCurve,
		X:       rawBase64URL.EncodeToString(s.public),
	}
}

// Thumbprint computes the RFC 7638 SHA-256 JWK thumbprint for an Ed25519
// public key. RFC 7638 requires lexicographic member order in the canonical
// JSON object: crv, kty, x.
func Thumbprint(public ed25519.PublicKey) (string, error) {
	if len(public) != ed25519.PublicKeySize {
		return "", fmt.Errorf("proof: Ed25519 public key has %d bytes, want %d", len(public), ed25519.PublicKeySize)
	}
	x := rawBase64URL.EncodeToString(public)
	canonical := []byte(`{"crv":"` + jwkCurve + `","kty":"` + jwkKeyType + `","x":"` + x + `"}`)
	digest := sha256.Sum256(canonical)
	return rawBase64URL.EncodeToString(digest[:]), nil
}

func parsePublicJWK(raw json.RawMessage) (ed25519.PublicKey, string, error) {
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("%w: missing jwk", ErrJWK)
	}
	var jwk publicJWK
	if err := unmarshalStrict(raw, &jwk); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrJWK, err)
	}
	if jwk.KeyType != jwkKeyType {
		return nil, "", fmt.Errorf("%w: kty must be %q", ErrJWK, jwkKeyType)
	}
	if jwk.Curve != jwkCurve {
		return nil, "", fmt.Errorf("%w: crv must be %q", ErrJWK, jwkCurve)
	}
	x, err := decodeCanonicalBase64URL(jwk.X)
	if err != nil {
		return nil, "", fmt.Errorf("%w: x: %v", ErrJWK, err)
	}
	if len(x) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("%w: x decodes to %d bytes, want %d", ErrJWK, len(x), ed25519.PublicKeySize)
	}
	public := ed25519.PublicKey(x)
	thumbprint, err := Thumbprint(public)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrJWK, err)
	}
	return public, thumbprint, nil
}

func decodeCanonicalBase64URL(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, fmt.Errorf("empty base64url value")
	}
	decoded, err := rawBase64URL.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url: %w", err)
	}
	if rawBase64URL.EncodeToString(decoded) != encoded {
		return nil, fmt.Errorf("non-canonical base64url")
	}
	return decoded, nil
}
