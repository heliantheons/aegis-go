package token

import (
	"slices"
	"testing"
	"time"
)

func TestChannelTypeNames(t *testing.T) {
	tests := map[ChannelType]string{
		ChannelTypeCaptcha:  "captcha",
		ChannelTypeEmailOTP: "email-code",
		ChannelTypeTOTP:     "totp",
		ChannelTypeSmsOTP:   "sms-code",
		ChannelTypeTgOTP:    "telegram-code",
		ChannelTypeWebAuthn: "webauthn",
		ChannelTypeWechatMP: "wxmp",
		ChannelTypeTTMP:     "ttmp",
		ChannelTypeAlipayMP: "almp",
	}

	for input, want := range tests {
		if got := string(input); got != want {
			t.Fatalf("channel type = %q, want %q", got, want)
		}
	}
}

func TestChannelTypeCategories(t *testing.T) {
	for _, ch := range []ChannelType{
		ChannelTypeEmailOTP,
		ChannelTypeSmsOTP,
		ChannelTypeTgOTP,
		ChannelTypeTOTP,
		ChannelTypeWebAuthn,
	} {
		if !ch.IsVerification() || !ch.IsValid() || ch.IsExchange() {
			t.Fatalf("%q: IsVerification=%v IsExchange=%v IsValid=%v", ch, ch.IsVerification(), ch.IsExchange(), ch.IsValid())
		}
	}

	for _, ch := range []ChannelType{
		ChannelTypeWechatMP,
		ChannelTypeTTMP,
		ChannelTypeAlipayMP,
	} {
		if !ch.IsExchange() || !ch.IsValid() || ch.IsVerification() || !ch.IsMobile() {
			t.Fatalf("%q: IsExchange=%v IsValid=%v IsMobile=%v", ch, ch.IsExchange(), ch.IsValid(), ch.IsMobile())
		}
	}

	if ChannelTypeCaptcha.IsValid() || ChannelTypeCaptcha.IsVerification() || ChannelTypeCaptcha.IsExchange() {
		t.Fatalf("captcha must not be valid for ChallengeToken")
	}

	if !ChannelTypeEmailOTP.IsEmail() || !slices.Contains(ChannelsEmail, ChannelTypeEmailOTP) {
		t.Fatalf("email-code should belong to ChannelsEmail")
	}
	if !ChannelTypeSmsOTP.IsMobile() || !slices.Contains(ChannelsMobile, ChannelTypeSmsOTP) {
		t.Fatalf("sms-code should belong to ChannelsMobile")
	}
	for _, ch := range []ChannelType{ChannelTypeTOTP, ChannelTypeWebAuthn} {
		if !ch.IsMFA() || !slices.Contains(ChannelsMFA, ch) {
			t.Fatalf("%q should belong to ChannelsMFA", ch)
		}
	}
}

func TestChallengeTokenRoundTrip(t *testing.T) {
	input := NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience("iris").
		ExpiresIn(5 * time.Minute).
		Build(NewChallengeTokenBuilder().
			Subject("alice@example.com").
			Type("mfa:verify").
			Channel(ChannelTypeEmailOTP))

	wire, err := Build(input)
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if got := DetectType(wire); got != TokenTypeChallenge {
		t.Fatalf("DetectType() = %q, want %q", got, TokenTypeChallenge)
	}

	parsed, err := ParseChallengeToken(wire)
	if err != nil {
		t.Fatalf("ParseChallengeToken() error = %v", err)
	}
	if parsed.Subject() != "alice@example.com" {
		t.Fatalf("Subject() = %q, want alice@example.com", parsed.Subject())
	}
	if parsed.GetType() != "mfa:verify" {
		t.Fatalf("GetType() = %q, want mfa:verify", parsed.GetType())
	}
	if parsed.Channel() != ChannelTypeEmailOTP {
		t.Fatalf("Channel() = %q, want %q", parsed.Channel(), ChannelTypeEmailOTP)
	}

	missingChannel := NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience("iris").
		ExpiresIn(5 * time.Minute).
		Build(NewChallengeTokenBuilder().
			Subject("alice@example.com").
			Type("mfa:verify"))
	if _, err := Build(missingChannel); err == nil {
		t.Fatal("Build() without chn unexpectedly succeeded")
	}
}
