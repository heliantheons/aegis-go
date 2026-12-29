package requirement

import (
	"context"
	stderrors "errors"
	"testing"
	"time"

	"github.com/heliantheons/aegis-go/guard"
	"github.com/heliantheons/aegis-go/utilities/errors"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
)

func makeChallengeToken(channel tokendef.ChannelType, typ, sub string) *tokendef.ChallengeToken {
	t := tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience("iris").
		ExpiresIn(5 * time.Minute).
		Build(tokendef.NewChallengeTokenBuilder().
			Channel(channel).
			Type(typ).
			Subject(sub))
	return t.(*tokendef.ChallengeToken)
}

func makeUserAccessToken(openID string) tokendef.AccessToken {
	t := tokendef.NewClaimsBuilder().
		Issuer("https://aegis.example/api").
		ClientID("piris").
		Audience("iris").
		ExpiresIn(5 * time.Minute).
		Build(tokendef.NewUserAccessTokenBuilder().
			OpenID(openID))
	return t.(tokendef.AccessToken)
}

func TestFactorRequirement(t *testing.T) {
	t.Parallel()

	t.Run("missing token context returns unauthorized", func(t *testing.T) {
		err := Factor(tokendef.ChannelTypeEmailOTP).Enforce(context.Background())
		if !stderrors.Is(err, errors.ErrUnauthorized) {
			t.Fatalf("Enforce() error = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("missing challenge token returns forbidden", func(t *testing.T) {
		ctx := guard.WithTokenContext(context.Background(), &guard.TokenContext{
			AccessToken: makeUserAccessToken("user-1"),
		})
		err := Factor(tokendef.ChannelTypeEmailOTP).Enforce(ctx)
		if !stderrors.Is(err, errors.ErrForbidden) {
			t.Fatalf("Enforce() error = %v, want ErrForbidden", err)
		}
	})

	t.Run("channel mismatch returns forbidden", func(t *testing.T) {
		ctx := guard.WithTokenContext(context.Background(), &guard.TokenContext{
			AccessToken:    makeUserAccessToken("user-1"),
			ChallengeToken: makeChallengeToken(tokendef.ChannelTypeTOTP, "mfa:verify", "user-1"),
		})
		err := Factor(tokendef.ChannelsMobile...).Enforce(ctx)
		if !stderrors.Is(err, errors.ErrForbidden) {
			t.Fatalf("Enforce() error = %v, want ErrForbidden", err)
		}
	})

	t.Run("mobile group accepts exchange channels", func(t *testing.T) {
		for _, ch := range tokendef.ChannelsMobile {
			ctx := guard.WithTokenContext(context.Background(), &guard.TokenContext{
				AccessToken:    makeUserAccessToken("user-1"),
				ChallengeToken: makeChallengeToken(ch, "mfa:verify", "13800138000"),
			})
			if err := Factor(tokendef.ChannelsMobile...).Enforce(ctx); err != nil {
				t.Fatalf("channel %q unexpectedly rejected: %v", ch, err)
			}
		}
	})

	t.Run("MFA channel enforces current user openid match", func(t *testing.T) {
		otherUserCtx := guard.WithTokenContext(context.Background(), &guard.TokenContext{
			AccessToken:    makeUserAccessToken("user-1"),
			ChallengeToken: makeChallengeToken(tokendef.ChannelTypeTOTP, "mfa:verify", "user-2"),
		})
		if err := Factor(tokendef.ChannelsMFA...).Enforce(otherUserCtx); !stderrors.Is(err, errors.ErrForbidden) {
			t.Fatalf("cross-user TOTP error = %v, want ErrForbidden", err)
		}

		sameUserCtx := guard.WithTokenContext(context.Background(), &guard.TokenContext{
			AccessToken:    makeUserAccessToken("user-1"),
			ChallengeToken: makeChallengeToken(tokendef.ChannelTypeTOTP, "mfa:verify", "user-1"),
		})
		if err := Factor(tokendef.ChannelsMFA...).Enforce(sameUserCtx); err != nil {
			t.Fatalf("same-user TOTP unexpectedly rejected: %v", err)
		}
	})

	t.Run("ChallengeType combines with Factor via AllOf", func(t *testing.T) {
		req := AllOf(
			Factor(tokendef.ChannelsEmail...),
			ChallengeType("mfa:verify"),
		)

		wrongTypeCtx := guard.WithTokenContext(context.Background(), &guard.TokenContext{
			AccessToken:    makeUserAccessToken("user-1"),
			ChallengeToken: makeChallengeToken(tokendef.ChannelTypeEmailOTP, "reset_password", "alice@example.com"),
		})
		if err := req.Enforce(wrongTypeCtx); !stderrors.Is(err, errors.ErrForbidden) {
			t.Fatalf("wrong type error = %v, want ErrForbidden", err)
		}

		validCtx := guard.WithTokenContext(context.Background(), &guard.TokenContext{
			AccessToken:    makeUserAccessToken("user-1"),
			ChallengeToken: makeChallengeToken(tokendef.ChannelTypeEmailOTP, "mfa:verify", "alice@example.com"),
		})
		if err := req.Enforce(validCtx); err != nil {
			t.Fatalf("valid email challenge unexpectedly rejected: %v", err)
		}
	})
}
