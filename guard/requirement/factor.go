package requirement

import (
	"context"
	"fmt"
	"slices"

	"github.com/heliantheons/aegis-go/guard"
	"github.com/heliantheons/aegis-go/utilities/errors"
	tokendef "github.com/heliantheons/aegis-go/utilities/token"
)

type factorRequirement struct {
	channels []tokendef.ChannelType
}

// Factor 要求请求携带 ChallengeToken，且其验证手段（chn）匹配给定值之一。
// 不传 channels 时，只校验携带任意有效 ChallengeToken。
// 当验证手段属于账号绑定 MFA 因子（totp / webauthn）且请求已携带用户 UAT 时，
// 会额外校验 ChallengeToken.Subject 与当前用户 OpenID 一致，防止跨人重放。
func Factor(channels ...tokendef.ChannelType) guard.Requirement {
	return &factorRequirement{channels: channels}
}

func (r *factorRequirement) Enforce(ctx context.Context) error {
	tc := guard.GetTokenContext(ctx)
	if tc == nil {
		return errors.ErrUnauthorized
	}
	ct := tc.ChallengeToken
	if ct == nil {
		return fmt.Errorf("%w: missing challenge token for factor %v", errors.ErrForbidden, r.channels)
	}
	if len(r.channels) > 0 && !slices.Contains(r.channels, ct.Channel()) {
		return fmt.Errorf("%w: challenge token channel %q not in %v", errors.ErrForbidden, ct.Channel(), r.channels)
	}
	if ct.Channel().IsMFA() && tc.AccessToken != nil && tc.AccessToken.Identified() && ct.Subject() != tc.AccessToken.OpenID() {
		return fmt.Errorf("%w: challenge token subject does not match current user", errors.ErrForbidden)
	}
	return nil
}

type challengeTypeRequirement struct {
	types []string
}

// ChallengeType 要求请求携带 ChallengeToken，且其业务场景（typ）匹配给定值之一。
func ChallengeType(types ...string) guard.Requirement {
	return &challengeTypeRequirement{types: types}
}

func (r *challengeTypeRequirement) Enforce(ctx context.Context) error {
	tc := guard.GetTokenContext(ctx)
	if tc == nil {
		return errors.ErrUnauthorized
	}
	ct := tc.ChallengeToken
	if ct == nil {
		return fmt.Errorf("%w: missing challenge token for type %v", errors.ErrForbidden, r.types)
	}
	if len(r.types) > 0 && !slices.Contains(r.types, ct.GetType()) {
		return fmt.Errorf("%w: challenge token type %q not in %v", errors.ErrForbidden, ct.GetType(), r.types)
	}
	return nil
}
