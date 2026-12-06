package transport

import (
	"fmt"

	"go.motiveiq.dev/platform/iam/internal/proof"
)

// ProofVersion selects a transport-independent request-proof profile.
type ProofVersion int

const ProofV3 ProofVersion = proof.Version3
const ProofV4 ProofVersion = proof.Version4

// RequestProofOptions controls signing for one destination. New sessions default to ML-DSA-44 (v4).
// SignedMetadata lists required singleton ASCII gRPC metadata fields or HTTP
// headers. Both peers configure the same set. Values are compared exactly;
// surrounding whitespace is rejected. Both supported profiles bind metadata. An
// authentication failure never triggers a retry with another profile.
type RequestProofOptions struct {
	Version        ProofVersion
	SignedMetadata []string
}

func CopyProofOptions(options RequestProofOptions) RequestProofOptions {
	options.SignedMetadata = append([]string(nil), options.SignedMetadata...)
	return options
}

func (options RequestProofOptions) VersionNumber() int {
	if options.Version == 0 {
		return proof.Version4
	}
	return int(options.Version)
}

// SigningVersion uses the session's bound key unless a destination explicitly pins a profile.
func (options RequestProofOptions) SigningVersion(signer *proof.Signer) int {
	if options.Version != 0 {
		return int(options.Version)
	}
	return signer.Version()
}

func (options RequestProofOptions) Validate() error {
	if !proof.SupportedVersion(options.VersionNumber()) {
		return fmt.Errorf("unsupported request proof version %d", options.Version)
	}
	fields := make(map[string]string, len(options.SignedMetadata))
	for _, name := range options.SignedMetadata {
		if _, exists := fields[name]; exists {
			return fmt.Errorf("duplicate signed metadata field %q", name)
		}
		fields[name] = ""
	}
	return proof.ValidateMetadata(fields)
}
