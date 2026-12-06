package motiveiq

import (
	sdktransport "go.motiveiq.dev/platform/iam/sdk/internal/transport"
)

// WithServiceGRPCProof selects the sending profile for one SDK service key.
// A zero version follows the bound session key.
func WithServiceGRPCProof(serviceKey string, options RequestProofOptions) Option {
	options = sdktransport.CopyProofOptions(options)
	return func(c *Config) { c.serviceGRPCProof[serviceKey] = sdktransport.CopyProofOptions(options) }
}

// WithSTSGRPCProof selects the STS issuance profile; new sessions default to ML-DSA-44 (v4).
func WithSTSGRPCProof(options RequestProofOptions) Option {
	options = sdktransport.CopyProofOptions(options)
	return func(c *Config) { c.stsGRPCProof = sdktransport.CopyProofOptions(options) }
}
