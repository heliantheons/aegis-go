package token

import (
	"testing"
	"time"
)

func TestDetectTypeAndSATPayload(t *testing.T) {
	t.Parallel()

	t.Run("SAT omits token_type and sub", func(t *testing.T) {
		t.Parallel()
		input := NewClaimsBuilder().Issuer("https://aegis.example/api").ClientID("chaos").
			Audience("keryx").Subject("should-be-ignored").ExpiresIn(time.Minute).
			Build(NewServiceAccessTokenBuilder())
		wire, err := Build(input)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		claims := wire.Claims()
		if _, exists := claims["token_type"]; exists {
			t.Fatalf("SAT unexpectedly contains token_type claim: %v", claims)
		}
		if _, exists := claims["sub"]; exists {
			t.Fatalf("SAT unexpectedly contains sub claim: %v", claims)
		}
		if got := DetectType(wire); got != TokenTypeSAT {
			t.Fatalf("DetectType() = %q, want %q", got, TokenTypeSAT)
		}
		parsed, err := ParseToken(wire, TokenTypeSAT)
		if err != nil {
			t.Fatalf("ParseToken() error = %v", err)
		}
		sat, ok := parsed.(*ServiceAccessToken)
		if !ok || sat.ClientID() != "chaos" || sat.Audience() != "keryx" {
			t.Fatalf("unexpected parsed SAT: %#v", parsed)
		}
	})

	t.Run("UAT has cli and sub", func(t *testing.T) {
		t.Parallel()
		input := NewClaimsBuilder().Issuer("https://aegis.example/api").ClientID("atlas").
			Audience("keryx").Subject("v4.local.encrypted-user").ExpiresIn(time.Minute).
			Build(NewUserAccessTokenBuilder().Scope("openid"))
		wire, err := Build(input)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := DetectType(wire); got != TokenTypeUAT {
			t.Fatalf("DetectType() = %q, want %q", got, TokenTypeUAT)
		}
	})

	t.Run("CT has sub without cli", func(t *testing.T) {
		t.Parallel()
		input := NewClaimsBuilder().Issuer("chaos").ClientID("chaos").
			Audience("aegis").ExpiresIn(time.Minute).
			Build(NewClientTokenBuilder())
		wire, err := Build(input)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := DetectType(wire); got != TokenTypeCT {
			t.Fatalf("DetectType() = %q, want %q", got, TokenTypeCT)
		}
	})

	t.Run("Challenge preserves business typ", func(t *testing.T) {
		t.Parallel()
		input := NewClaimsBuilder().Issuer("https://aegis.example/api").ClientID("atlas").
			Audience("iris").ExpiresIn(time.Minute).
			Build(NewChallengeTokenBuilder().Subject("user@example.com").Type("staff:verify"))
		wire, err := Build(input)
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := DetectType(wire); got != TokenTypeChallenge {
			t.Fatalf("DetectType() = %q, want %q", got, TokenTypeChallenge)
		}
	})
}
