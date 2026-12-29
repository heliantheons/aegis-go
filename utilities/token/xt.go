package token

import (
	"fmt"

	"aidanwoods.dev/go-paseto"
)

// ChannelType 验证方式（系统定义）
// 对外使用 kebab-case 名称（如 email-code）。
type ChannelType string

const (
	// 非认证因子（前置条件）
	ChannelTypeCaptcha ChannelType = "captcha" // 人机验证（Turnstile）

	// 验证类（支持 Type 业务场景配置）
	ChannelTypeEmailOTP ChannelType = "email-code"    // 邮箱验证码
	ChannelTypeTOTP     ChannelType = "totp"          // TOTP 动态口令（Authenticator App）
	ChannelTypeSmsOTP   ChannelType = "sms-code"      // 短信验证码
	ChannelTypeTgOTP    ChannelType = "telegram-code" // Telegram 验证码
	ChannelTypeWebAuthn ChannelType = "webauthn"      // WebAuthn/Passkey

	// 交换类（小程序手机号授权交换）
	ChannelTypeWechatMP ChannelType = "wxmp" // 微信小程序换手机号
	ChannelTypeTTMP     ChannelType = "ttmp" // 抖音小程序换手机号
	ChannelTypeAlipayMP ChannelType = "almp" // 支付宝小程序换手机号
)

// 验证手段能力分组，供业务路由与 Guard 按能力声明需求。
var (
	ChannelsEmail  = []ChannelType{ChannelTypeEmailOTP}
	ChannelsMobile = []ChannelType{ChannelTypeSmsOTP, ChannelTypeWechatMP, ChannelTypeTTMP, ChannelTypeAlipayMP}
	ChannelsMFA    = []ChannelType{ChannelTypeTOTP, ChannelTypeWebAuthn}
)

// IsVerification 检查是否是验证类 ChannelType（排除 captcha 和交换类）
func (t ChannelType) IsVerification() bool {
	switch t {
	case ChannelTypeEmailOTP, ChannelTypeTOTP, ChannelTypeSmsOTP, ChannelTypeTgOTP, ChannelTypeWebAuthn:
		return true
	default:
		return false
	}
}

// IsExchange 检查是否是交换类 ChannelType
func (t ChannelType) IsExchange() bool {
	switch t {
	case ChannelTypeWechatMP, ChannelTypeTTMP, ChannelTypeAlipayMP:
		return true
	default:
		return false
	}
}

// IsValid 检查是否是可签发 ChallengeToken 的有效验证手段。
func (t ChannelType) IsValid() bool {
	return t.IsVerification() || t.IsExchange()
}

// IsEmail 检查是否是邮箱归属验证手段。
func (t ChannelType) IsEmail() bool {
	return t == ChannelTypeEmailOTP
}

// IsMobile 检查是否是手机号归属验证手段（含短信与小程序手机号授权交换）。
func (t ChannelType) IsMobile() bool {
	return t == ChannelTypeSmsOTP || t.IsExchange()
}

// IsMFA 检查是否是账号绑定 MFA 因子验证手段（不产出新外部联系方式）。
func (t ChannelType) IsMFA() bool {
	return t == ChannelTypeTOTP || t == ChannelTypeWebAuthn
}

// ChallengeToken Challenge 验证令牌
// 用于证明某个主体已通过特定验证手段完成身份验证挑战。
//
// 设计说明：
// - chn: 产生该凭证的固定验证手段（email-code / sms-code / wxmp / ttmp / almp / totp / webauthn ...）
// - sub: 完成验证的规范化主体
//   - email-code → 邮箱地址
//   - sms-code / wxmp / ttmp / almp → 手机号
//   - totp / webauthn → 用户 OpenID（绑定凭证持有人，防跨人重放）
// - typ: 业务场景（如 staff:verify / user:verify / reset_password / mfa:verify）
// - aud: 目标服务 ID
// - cli: 发起验证的应用 ID
type ChallengeToken struct {
	Claims              // 内嵌基础 Claims
	subject string      // sub - 完成验证的规范化主体
	typ     string      // typ - 业务场景
	channel ChannelType // chn - 验证手段
}

// ==================== XT TokenTypeBuilder ====================

// XT ChallengeToken 类型构建器，实现 TokenTypeBuilder 接口
type XT struct {
	subject string
	typ     string
	channel ChannelType
}

func NewChallengeTokenBuilder() *XT {
	return &XT{}
}

func (x *XT) Subject(subject string) *XT {
	x.subject = subject
	return x
}

func (x *XT) Type(typ string) *XT {
	x.typ = typ
	return x
}

func (x *XT) Channel(channel ChannelType) *XT {
	x.channel = channel
	return x
}

func (x *XT) Build(claims Claims) Token {
	return &ChallengeToken{
		Claims:  claims,
		subject: x.subject,
		typ:     x.typ,
		channel: x.channel,
	}
}

// ==================== 解析函数 ====================

// ParseChallengeToken 从 PASETO Token 解析 ChallengeToken
func ParseChallengeToken(pasetoToken *paseto.Token) (*ChallengeToken, error) {
	claims, err := ParseClaims(pasetoToken)
	if err != nil {
		return nil, fmt.Errorf("parse claims: %w", err)
	}

	subject, err := pasetoToken.GetSubject()
	if err != nil {
		return nil, fmt.Errorf("get subject: %w", err)
	}

	var typ string
	if err := pasetoToken.Get(ClaimType, &typ); err != nil {
		typ = ""
	}

	var chn string
	if err := pasetoToken.Get(ClaimChannel, &chn); err != nil || !ChannelType(chn).IsValid() {
		return nil, fmt.Errorf("%w: invalid or missing chn", ErrMissingClaims)
	}

	return &ChallengeToken{
		Claims:  claims,
		subject: subject,
		typ:     typ,
		channel: ChannelType(chn),
	}, nil
}

// ==================== Token 接口实现 ====================

// Type 实现 Token 接口
func (c *ChallengeToken) Type() TokenType {
	return TokenTypeChallenge
}

// Build 构建 PASETO Token（不包含签名）
func (c *ChallengeToken) Build() (*paseto.Token, error) {
	t := paseto.NewToken()
	if err := c.SetStandardClaims(&t); err != nil {
		return nil, fmt.Errorf("set standard claims: %w", err)
	}
	t.SetSubject(c.subject)
	if c.typ != "" {
		if err := t.Set(ClaimType, c.typ); err != nil {
			return nil, fmt.Errorf("set typ: %w", err)
		}
	}
	if !c.channel.IsValid() {
		return nil, fmt.Errorf("%w: invalid or missing chn", ErrMissingClaims)
	}
	if err := t.Set(ClaimChannel, string(c.channel)); err != nil {
		return nil, fmt.Errorf("set chn: %w", err)
	}
	return &t, nil
}

// Subject 返回规范化后的验证主体（覆盖嵌入 Claims 的 Subject）。
func (c *ChallengeToken) Subject() string {
	return c.subject
}

// GetType 返回业务场景类型
func (c *ChallengeToken) GetType() string {
	return c.typ
}

// Channel 返回验证手段（ChannelType）
func (c *ChallengeToken) Channel() ChannelType {
	return c.channel
}
