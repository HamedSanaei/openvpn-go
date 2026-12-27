package tlscontrol

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	maxChallengePrompts = 4
	maxChallengeText    = 1000
	maxChallengeState   = 256
	staticChallengeBase = "SCRV1:"
)

func authCallbackError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case err != nil:
		return ErrAuth
	default:
		return nil
	}
}

// AuthAdvance describes where a temporary authentication hint directs the
// next connection attempt.
type AuthAdvance uint8

const (
	AuthAdvanceSame AuthAdvance = iota
	AuthAdvanceAddress
	AuthAdvanceRemote
)

// AuthTempHint is the bounded retry hint from AUTH_FAILED,TEMP.
type AuthTempHint struct {
	Backoff time.Duration
	Advance AuthAdvance
}

// DynamicChallenge is an authenticated CRV1 challenge. Prompt is untrusted
// peer text and is never included in errors or logs.
type DynamicChallenge struct {
	Prompt   string
	Echo     bool
	Required bool
	expires  time.Time
	stateID  string
	username string
}

// AuthFailure is a redacted authenticated AUTH_FAILED or CRV1/TEMP response.
// It unwraps to ErrAuth so existing terminal classification is preserved.
type AuthFailure struct {
	Temp         *AuthTempHint
	Challenge    *DynamicChallenge
	TokenExpired bool
}

func (e *AuthFailure) Error() string { return ErrAuth.Error() }
func (e *AuthFailure) Unwrap() error { return ErrAuth }

// AuthRetryState holds bounded authentication retry state for one connection
// establishment sequence. It is never shared with another peer or sequence.
type AuthRetryState struct {
	NoInteract      bool
	suppressInitial bool
	started         bool
	challenge       *DynamicChallenge
	cached          Credentials
	haveCached      bool
	prompts         int
	webPrompts      int
	usedChallenges  [maxChallengePrompts]string
	usedCount       int
}

func NewAuthRetryState(noInteract bool) *AuthRetryState {
	return &AuthRetryState{NoInteract: noInteract}
}

// SuppressInitialPrompts prevents a nointeract recovery attempt from
// requesting fresh credentials or OTP prompts when no cached credentials exist.
func (s *AuthRetryState) SuppressInitialPrompts() {
	if s != nil {
		s.suppressInitial = true
	}
}

// SetChallenge installs one single-use challenge for the next verified
// attempt. Reused or stale state identifiers and overlapping challenges are
// rejected.
func (s *AuthRetryState) SetChallenge(challenge *DynamicChallenge) bool {
	if s == nil || challenge == nil || !time.Now().Before(challenge.expires) || challenge.stateID == "" || s.challenge != nil {
		return false
	}
	for i := range s.usedCount {
		if s.usedChallenges[i] == challenge.stateID {
			return false
		}
	}
	s.challenge = challenge
	return true
}

func (s *AuthRetryState) ClearChallenge() {
	if s != nil {
		s.challenge = nil
	}
}

func (s *AuthRetryState) ClearCredentials() {
	if s != nil {
		s.cached = Credentials{}
		s.haveCached = false
		s.challenge = nil
	}
}

func (s *AuthRetryState) Clear() {
	if s == nil {
		return
	}
	s.challenge = nil
	s.cached = Credentials{}
	s.haveCached = false
	s.started = false
	s.suppressInitial = false
	s.prompts = 0
	s.webPrompts = 0
	for i := range s.usedChallenges {
		s.usedChallenges[i] = ""
	}
	s.usedCount = 0
}

func (s *AuthRetryState) takePrompt() bool {
	if s == nil {
		return true
	}
	if s.suppressInitial || s.prompts >= maxChallengePrompts {
		return false
	}
	s.prompts++
	return true
}

func (s *AuthRetryState) takeWeb() bool {
	if s == nil {
		return true
	}
	if s.suppressInitial || s.webPrompts >= maxChallengePrompts {
		return false
	}
	s.webPrompts++
	return true
}

func ValidStaticChallengePrompt(prompt string) bool {
	return len(prompt) > 0 && len(prompt) <= maxChallengeText && validKeyString(prompt) &&
		!strings.ContainsFunc(prompt, unicode.IsControl)
}

func decodeBase64Field(value string) ([]byte, bool) {
	if len(value) == 0 || len(value) > base64.StdEncoding.EncodedLen(maxKeyString) {
		return nil, false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return nil, false
		}
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		clear(decoded)
		return nil, false
	}
	return decoded, true
}

func parseTempHint(value string) (*AuthTempHint, bool) {
	hint := &AuthTempHint{}
	if strings.ContainsFunc(value, unicode.IsControl) {
		return nil, false
	}
	if value == "" {
		return hint, true
	}
	if strings.HasPrefix(value, ":") {
		if !validKeyString(value[1:]) {
			return nil, false
		}
		return hint, true
	}
	if !strings.HasPrefix(value, "[") {
		return nil, false
	}
	end := strings.IndexByte(value, ']')
	if end < 0 {
		return nil, false
	}
	flags := value[1:end]
	rest := value[end+1:]
	if rest != "" {
		if !strings.HasPrefix(rest, ":") || !validKeyString(rest[1:]) {
			return nil, false
		}
	}
	var backoff, advance bool
	if flags != "" {
		for token := range strings.SplitSeq(flags, ",") {
			fields := strings.Fields(token)
			if len(fields) != 2 {
				return nil, false
			}
			switch fields[0] {
			case "backoff":
				if backoff {
					return nil, false
				}
				seconds, err := strconv.ParseUint(fields[1], 10, 32)
				if err != nil {
					return nil, false
				}
				hint.Backoff = time.Duration(seconds) * time.Second
				backoff = true
			case "advance":
				if advance {
					return nil, false
				}
				switch fields[1] {
				case "no":
					hint.Advance = AuthAdvanceSame
				case "addr":
					hint.Advance = AuthAdvanceAddress
				case "remote":
					hint.Advance = AuthAdvanceRemote
				default:
					return nil, false
				}
				advance = true
			default:
				return nil, false
			}
		}
	}
	return hint, true
}

func parseDynamicChallenge(reason string) (*DynamicChallenge, bool) {
	rest, ok := strings.CutPrefix(reason, "CRV1:")
	if !ok {
		return nil, false
	}
	flags, rest, ok := strings.Cut(rest, ":")
	if !ok {
		return nil, false
	}
	stateID, rest, ok := strings.Cut(rest, ":")
	if !ok || len(stateID) == 0 || len(stateID) > maxChallengeState || !validKeyString(stateID) ||
		strings.ContainsFunc(stateID, unicode.IsControl) {
		return nil, false
	}
	encodedUser, prompt, ok := strings.Cut(rest, ":")
	if !ok {
		return nil, false
	}
	userBytes, decoded := decodeBase64Field(encodedUser)
	if !decoded {
		return nil, false
	}
	defer clear(userBytes)
	username := string(userBytes)
	if len(userBytes) == 0 || !validKeyString(username) || strings.ContainsFunc(username, unicode.IsControl) {
		return nil, false
	}
	if len(prompt) == 0 || len(prompt) > maxChallengeText || !validKeyString(prompt) ||
		strings.ContainsFunc(prompt, unicode.IsControl) {
		return nil, false
	}
	challenge := &DynamicChallenge{expires: time.Now().Add(MaxPendingTimeout), Prompt: prompt, stateID: stateID, username: username}
	if flags != "" {
		for flag := range strings.SplitSeq(flags, ",") {
			switch {
			case flag == "E" && !challenge.Echo:
				challenge.Echo = true
			case flag == "R" && !challenge.Required:
				challenge.Required = true
			default:
				return nil, false
			}
		}
	}
	return challenge, true
}

// ParseAuthFailure parses one authenticated AUTH_FAILED control message into
// a redacted AuthFailure while preserving legacy ErrAuth classification.
func ParseAuthFailure(message []byte) error {
	return parseAuthFailure(message)
}

func parseAuthFailure(message []byte) error {
	failure := &AuthFailure{}
	if len(message) > maxKeyString || !utf8.Valid(message) {
		return ErrAuth
	}
	reason, ok := bytes.CutPrefix(message, []byte("AUTH_FAILED,"))
	if !ok {
		return failure
	}
	text := string(reason)
	if text == "TEMP" || strings.HasPrefix(text, "TEMP:") || strings.HasPrefix(text, "TEMP[") {
		if hint, valid := parseTempHint(text[len("TEMP"):]); valid {
			failure.Temp = hint
			return failure
		}
		return ErrAuth
	}
	if text == "CRV1" || strings.HasPrefix(text, "CRV1:") {
		if challenge, valid := parseDynamicChallenge(text); valid {
			failure.Challenge = challenge
			return failure
		}
		return ErrAuth
	}
	if text == "SESSION" || strings.HasPrefix(text, "SESSION:") {
		failure.TokenExpired = true
	}
	return failure
}

// Authentication retains an optional replacement token for this link's
// authenticated rekeys. It is shared by successive control generations.
type Authentication struct {
	mu        sync.Mutex
	base      Credentials
	token     []byte
	tokenUser string
}

func NewAuthentication(base Credentials) *Authentication {
	return &Authentication{base: base}
}

func (a *Authentication) credentialsLocked() Credentials {
	cred := a.base
	if len(a.token) != 0 {
		cred.Password = string(a.token)
		if a.tokenUser != "" {
			cred.Username = a.tokenUser
		}
	}
	return cred
}

func (a *Authentication) rememberUsername(username string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.token) == 0 {
		a.tokenUser = username
	}
}

func (a *Authentication) forHandshake(ctx context.Context, interaction Interaction, retry *AuthRetryState) (Credentials, error) {
	a.mu.Lock()
	if len(a.token) != 0 {
		cred := a.credentialsLocked()
		a.mu.Unlock()
		return cred, nil
	}
	base := a.base
	a.mu.Unlock()

	if retry != nil && retry.NoInteract {
		if retry.started {
			retry.SuppressInitialPrompts()
		}
		// The first provider or OTP call may itself time out. A subsequent
		// connection must not prompt again even if no answer was cached.
		retry.started = true
	}
	if retry != nil && retry.challenge != nil {
		cred, err := a.dynamicChallengeCredentials(ctx, interaction, retry)
		if err != nil {
			return Credentials{}, err
		}
		a.rememberUsername(cred.Username)
		return cred, nil
	}
	if retry != nil && retry.NoInteract && retry.haveCached {
		a.rememberUsername(retry.cached.Username)
		return retry.cached, nil
	}
	if retry != nil && retry.NoInteract && retry.suppressInitial &&
		(interaction.Credentials != nil || interaction.StaticChallenge != nil) {
		return Credentials{}, ErrAuth
	}

	var cred Credentials
	if interaction.Credentials != nil {
		acquired, err := interaction.Credentials(ctx)
		if err := authCallbackError(ctx, err); err != nil {
			return Credentials{}, err
		}
		if acquired.Validate() != nil {
			return Credentials{}, ErrAuth
		}
		cred = acquired
		a.mu.Lock()
		if len(a.token) != 0 {
			cred = a.credentialsLocked()
			a.mu.Unlock()
			return cred, nil
		}
		a.base.Username = cred.Username
		a.mu.Unlock()
	} else {
		cred = base
	}
	if interaction.StaticChallenge != nil {
		var err error
		cred, err = staticChallengeCredentials(ctx, interaction, retry, cred)
		if err != nil {
			return Credentials{}, err
		}
	}
	if retry != nil && retry.NoInteract {
		retry.cached, retry.haveCached = cred, true
	}
	return cred, nil
}

func staticChallengeCredentials(ctx context.Context, interaction Interaction, retry *AuthRetryState, cred Credentials) (Credentials, error) {
	challenge := interaction.StaticChallenge
	if challenge == nil || interaction.Challenge == nil || !ValidStaticChallengePrompt(challenge.Prompt) ||
		retry != nil && retry.NoInteract && retry.suppressInitial || !retry.takePrompt() {
		return Credentials{}, ErrAuth
	}
	if err := ctx.Err(); err != nil {
		return Credentials{}, err
	}
	answer, err := interaction.Challenge(ctx, Challenge{Prompt: challenge.Prompt, Echo: challenge.Echo, Required: challenge.Required})
	if err := authCallbackError(ctx, err); err != nil {
		return Credentials{}, err
	}
	if !validKeyString(cred.Username) || !validKeyString(cred.Password) || !validKeyString(answer) ||
		challenge.Required && answer == "" {
		return Credentials{}, ErrAuth
	}
	encodedLen := len(staticChallengeBase) + base64.StdEncoding.EncodedLen(len(cred.Password)) + 1 +
		base64.StdEncoding.EncodedLen(len(answer))
	if encodedLen >= maxKeyString {
		return Credentials{}, ErrAuth
	}
	encoded := make([]byte, encodedLen)
	copy(encoded, staticChallengeBase)
	offset := len(staticChallengeBase)
	password := []byte(cred.Password)
	response := []byte(answer)
	base64.StdEncoding.Encode(encoded[offset:], password)
	offset += base64.StdEncoding.EncodedLen(len(password))
	encoded[offset] = ':'
	offset++
	base64.StdEncoding.Encode(encoded[offset:], response)
	clear(password)
	clear(response)
	cred.Password = string(encoded)
	clear(encoded)
	return cred, nil
}

func (a *Authentication) dynamicChallengeCredentials(ctx context.Context, interaction Interaction, retry *AuthRetryState) (Credentials, error) {
	challenge := retry.challenge
	retry.challenge = nil
	if challenge == nil || interaction.Challenge == nil || !time.Now().Before(challenge.expires) {
		return Credentials{}, ErrAuth
	}
	if retry.usedCount >= len(retry.usedChallenges) {
		return Credentials{}, ErrAuth
	}
	retry.usedChallenges[retry.usedCount] = challenge.stateID
	retry.usedCount++
	var answer string
	if retry.NoInteract {
		if challenge.Required {
			return Credentials{}, ErrAuth
		}
	} else {
		if retry.suppressInitial || !retry.takePrompt() {
			return Credentials{}, ErrAuth
		}
		if err := ctx.Err(); err != nil {
			return Credentials{}, err
		}
		var err error
		answer, err = interaction.Challenge(ctx, Challenge{Prompt: challenge.Prompt, Echo: challenge.Echo, Required: challenge.Required})
		if err := authCallbackError(ctx, err); err != nil {
			return Credentials{}, err
		}
		if challenge.Required && answer == "" {
			return Credentials{}, ErrAuth
		}
	}
	if !time.Now().Before(challenge.expires) || !validKeyString(answer) || !validKeyString(challenge.username) || challenge.username == "" || challenge.stateID == "" {
		return Credentials{}, ErrAuth
	}
	total := len("CRV1::") + len(challenge.stateID) + 2 + len(answer)
	if total >= maxKeyString {
		return Credentials{}, ErrAuth
	}
	var builder strings.Builder
	builder.Grow(total)
	builder.WriteString("CRV1::")
	builder.WriteString(challenge.stateID)
	builder.WriteString("::")
	builder.WriteString(answer)
	return Credentials{Username: challenge.username, Password: builder.String()}, nil
}

func (a *Authentication) set(token []byte, username string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if token != nil {
		clear(a.token)
		a.token = token
		a.base.Password = ""
	}
	if username != "" {
		a.tokenUser = username
	}
}

func (a *Authentication) Clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.token)
	a.token = nil
	a.tokenUser = ""
	a.base = Credentials{}
}

func tokenUsername(arg []byte) (string, error) {
	if len(arg) > base64.StdEncoding.EncodedLen(maxKeyString) {
		return "", ErrNegotiation
	}
	user, err := base64.StdEncoding.DecodeString(string(arg))
	defer clear(user)
	if err != nil || len(user) == 0 || !validKeyString(string(user)) {
		return "", ErrNegotiation
	}
	return string(user), nil
}

// update accepts only a token refresh on a live control channel. Other
// options must have been negotiated in the initial PUSH_REPLY.
func (a *Authentication) update(options []byte, policy tunnel.PushPolicy) error {
	var token []byte
	var user string
	for field := range bytes.SplitSeq(options, []byte{','}) {
		// As in the initial reply, token fields cannot be silently ignored.
		// Commit the pair only after every field passes policy and validation.
		if policy.PullFilterAction(field) != tunnel.PushAccept {
			return ErrNegotiation
		}
		name, value, _ := bytes.Cut(field, []byte{' '})
		switch string(name) {
		case "auth-token":
			if token != nil || len(value) == 0 || !validKeyString(string(value)) {
				return ErrNegotiation
			}
			token = value
		case "auth-token-user":
			if user != "" {
				return ErrNegotiation
			}
			var err error
			user, err = tokenUsername(value)
			if err != nil {
				return err
			}
		default:
			return ErrNegotiation
		}
	}
	if token == nil {
		return ErrNegotiation
	}
	a.set(bytes.Clone(token), user)
	return nil
}
