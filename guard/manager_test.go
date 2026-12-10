package guard

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/heliantheons/aegis-go/utilities/key"
)

func TestNewServiceTokenManagerValidatesConfiguration(t *testing.T) {
	tests := []struct {
		name        string
		endpoint    string
		audience    string
		seed        []byte
		wantErrPart string
	}{
		{name: "missing endpoint", audience: "hermes", seed: make([]byte, serviceSeedSize), wantErrPart: "aegis endpoint"},
		{name: "missing audience", endpoint: "https://aegis.example.com/api", seed: make([]byte, serviceSeedSize), wantErrPart: "aegis audience"},
		{name: "invalid seed", endpoint: "https://aegis.example.com/api", audience: "hermes", seed: make([]byte, serviceSeedSize-1), wantErrPart: "服务密钥长度错误"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := NewServiceTokenManager(tt.endpoint, tt.audience, tt.seed)
			if err == nil {
				t.Fatal("expected configuration error")
			}
			if !strings.Contains(err.Error(), tt.wantErrPart) {
				t.Fatalf("NewServiceTokenManager() error = %q, want substring %q", err.Error(), tt.wantErrPart)
			}
		})
	}
}

func TestNewServiceTokenManagerScopesSeedToAudience(t *testing.T) {
	previous := globalManager
	t.Cleanup(func() { globalManager = previous })

	seed := make([]byte, serviceSeedSize)
	if err := NewServiceTokenManager("https://aegis.example.com/api", "hermes", seed); err != nil {
		t.Fatalf("initialize token manager: %v", err)
	}

	if GetTokenManager() == nil {
		t.Fatal("token manager was not initialized")
	}

	provider := newServiceSeedProvider("hermes", seed)
	if _, err := provider.OneOfKey(context.Background(), "zwei"); !errors.Is(err, key.ErrNotFound) {
		t.Fatalf("expected audience-scoped key provider, got %v", err)
	}
}

func TestNewGinRequiresInitializedTokenManager(t *testing.T) {
	previous := globalManager
	globalManager = nil
	t.Cleanup(func() { globalManager = previous })

	if _, err := NewGin("hermes"); err == nil {
		t.Fatal("expected missing token manager error")
	}
	if err := NewServiceTokenManager("https://aegis.example.com/api", "hermes", make([]byte, serviceSeedSize)); err != nil {
		t.Fatalf("initialize token manager: %v", err)
	}
	if _, err := NewGin("hermes"); err != nil {
		t.Fatalf("NewGin returned error after initialization: %v", err)
	}
}
