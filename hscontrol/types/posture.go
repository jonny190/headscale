package types

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CustomPostureNamespace prefixes the posture attributes an administrator
// sets through the API, as on Tailscale.
const CustomPostureNamespace = "custom:"

// Limits of a custom posture attribute, as Tailscale documents them.
const (
	maxPostureKeyLen    = 50
	maxPostureStringLen = 50
	maxPostureNumber    = 1<<53 - 1
)

var (
	ErrPostureKey   = errors.New("invalid posture attribute key")
	ErrPostureValue = errors.New("invalid posture attribute value")
)

var (
	postureKeyRE    = regexp.MustCompile(`^custom:[A-Za-z0-9_]+$`)
	postureStringRE = regexp.MustCompile(`^[A-Za-z0-9_.]*$`)
)

// PostureValueKind is the type of a custom posture attribute's value.
type PostureValueKind string

const (
	PostureString PostureValueKind = "string"
	PostureNumber PostureValueKind = "number"
	PostureBool   PostureValueKind = "bool"
)

// PostureAttribute is one custom posture attribute of a node: a string,
// a number or a boolean, and when it stops applying.
type PostureAttribute struct {
	Kind   PostureValueKind
	String string
	Number int64
	Bool   bool

	// Expiry is when the attribute stops applying; zero never.
	Expiry time.Time
}

// PostureAttributes are a node's custom posture attributes by key.
type PostureAttributes map[string]PostureAttribute

// ValidatePostureKey reports whether key may name a custom attribute.
func ValidatePostureKey(key string) error {
	if len(key) > maxPostureKeyLen {
		return fmt.Errorf(
			"%w %q: longer than %d characters",
			ErrPostureKey,
			key,
			maxPostureKeyLen,
		)
	}

	if !postureKeyRE.MatchString(key) {
		return fmt.Errorf(
			"%w %q: must be custom: and letters, numbers or underscores",
			ErrPostureKey,
			key,
		)
	}

	return nil
}

// ParsePostureValue reads a value as the API sends it: a JSON string,
// integer or boolean.
func ParsePostureValue(raw jsontext.Value) (PostureAttribute, error) {
	var v any

	err := json.Unmarshal(raw, &v)
	if err != nil {
		return PostureAttribute{}, fmt.Errorf("%w: %w", ErrPostureValue, err)
	}

	switch v := v.(type) {
	case string:
		if len(v) > maxPostureStringLen || !postureStringRE.MatchString(v) {
			return PostureAttribute{}, fmt.Errorf(
				"%w %q: a string has at most %d letters, numbers, underscores or periods",
				ErrPostureValue,
				v,
				maxPostureStringLen,
			)
		}

		return PostureAttribute{Kind: PostureString, String: v}, nil
	case float64:
		if v != math.Trunc(v) || math.Abs(v) > maxPostureNumber {
			return PostureAttribute{}, fmt.Errorf(
				"%w %v: a number is an integer up to 2^53-1",
				ErrPostureValue,
				v,
			)
		}

		return PostureAttribute{Kind: PostureNumber, Number: int64(v)}, nil
	case bool:
		return PostureAttribute{Kind: PostureBool, Bool: v}, nil
	default:
		return PostureAttribute{}, fmt.Errorf(
			"%w: must be a string, number or boolean",
			ErrPostureValue,
		)
	}
}

// Value returns the attribute's value as JSON decodes it.
func (a PostureAttribute) Value() any {
	switch a.Kind {
	case PostureString:
		return a.String
	case PostureNumber:
		return a.Number
	case PostureBool:
		return a.Bool
	}

	return nil
}

// Text returns the value as a posture assertion compares it.
func (a PostureAttribute) Text() string {
	switch a.Kind {
	case PostureString:
		return a.String
	case PostureNumber:
		return strconv.FormatInt(a.Number, 10)
	case PostureBool:
		return strconv.FormatBool(a.Bool)
	}

	return ""
}

// Expired reports whether the attribute no longer applies at now.
func (a PostureAttribute) Expired(now time.Time) bool {
	return !a.Expiry.IsZero() && !now.Before(a.Expiry)
}

// postureAttributeJSON is how a node row stores an attribute.
type postureAttributeJSON struct {
	Value  jsontext.Value `json:"value"`
	Expiry *time.Time     `json:"expiry,omitempty"`
}

func (a PostureAttribute) MarshalJSON() ([]byte, error) {
	value, err := json.Marshal(a.Value())
	if err != nil {
		return nil, err
	}

	out := postureAttributeJSON{Value: value}
	if !a.Expiry.IsZero() {
		out.Expiry = &a.Expiry
	}

	return json.Marshal(out)
}

func (a *PostureAttribute) UnmarshalJSON(b []byte) error {
	var in postureAttributeJSON

	err := json.Unmarshal(b, &in)
	if err != nil {
		return err
	}

	parsed, err := ParsePostureValue(in.Value)
	if err != nil {
		return err
	}

	if in.Expiry != nil {
		parsed.Expiry = *in.Expiry
	}

	*a = parsed

	return nil
}

// FoldPostureKey is the form two keys share when Tailscale holds them the
// same key: keys are unique regardless of case.
func FoldPostureKey(key string) string {
	return strings.ToLower(key)
}
