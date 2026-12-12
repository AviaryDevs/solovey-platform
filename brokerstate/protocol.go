// Package brokerstate owns the local broker envelope and durable mutation receipts.
package brokerstate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/AviaryDevs/solovey-platform/brokerframe"
	"io"
	"regexp"
	"strings"
	"time"
)

const (
	ProtocolVersion  = 1
	MaxRequestBytes  = 1 << 20
	MaxResponseBytes = 256 << 10
	MaxArtifactBytes = 512 << 10
)

type Role string

type Verb string

type Fence struct {
	Resource string `json:"resource"`
	Sequence uint64 `json:"sequence"`
	Token    string `json:"token"`
}

type Revisions struct {
	Provider      string `json:"provider,omitempty"`
	Binary        string `json:"binary,omitempty"`
	Service       string `json:"service,omitempty"`
	Configuration string `json:"configuration,omitempty"`
}

type Request struct {
	ProtocolVersion    int             `json:"protocolVersion"`
	CapabilityRevision string          `json:"capabilityRevision"`
	BootID             string          `json:"bootId"`
	Role               Role            `json:"role"`
	Verb               Verb            `json:"verb"`
	RequestID          string          `json:"requestId"`
	OperationID        string          `json:"operationId"`
	IdempotencyKey     string          `json:"idempotencyKey,omitempty"`
	Fence              Fence           `json:"fence"`
	Expected           Revisions       `json:"expected"`
	DeadlineAt         int64           `json:"deadlineAt"`
	Purpose            string          `json:"purpose,omitempty"`
	RecoveryRef        string          `json:"recoveryRef,omitempty"`
	PayloadDigest      string          `json:"payloadDigest"`
	Payload            json.RawMessage `json:"payload"`
}

type ErrorCode string

const (
	CodeInvalidRequest   ErrorCode = "invalid_request"
	CodeUnauthorized     ErrorCode = "unauthorized_peer"
	CodeUnsupported      ErrorCode = "unsupported_verb" // No handler was dispatched.
	CodeCapability       ErrorCode = "capability_unavailable"
	CodeDeadline         ErrorCode = "deadline_exceeded"
	CodeIdempotency      ErrorCode = "idempotency_conflict"
	CodeFence            ErrorCode = "stale_fence"
	CodeRevision         ErrorCode = "revision_mismatch"
	CodeRecoveryRequired ErrorCode = "recovery_required"
	CodeValidation       ErrorCode = "validation_failed"
	CodeExecution        ErrorCode = "execution_failed"
	CodeInternal         ErrorCode = "internal_error"
)

type Receipt struct {
	Sequence         uint64 `json:"sequence"`
	RequestID        string `json:"requestId"`
	OperationID      string `json:"operationId"`
	IdempotencyKey   string `json:"idempotencyKey"`
	Verb             Verb   `json:"verb"`
	FenceResource    string `json:"fenceResource"`
	FenceSequence    uint64 `json:"fenceSequence"`
	FenceTokenDigest string `json:"fenceTokenDigest"`
	PayloadDigest    string `json:"payloadDigest"`
	ResponseDigest   string `json:"responseDigest"`
	PeerRevision     string `json:"peerRevision"`
	BrokerBootID     string `json:"brokerBootId"`
	PreviousDigest   string `json:"previousDigest,omitempty"`
	Outcome          string `json:"outcome"`
	StartedAt        int64  `json:"startedAt"`
	CompletedAt      int64  `json:"completedAt"`
	ReceiptDigest    string `json:"receiptDigest"`
}

type Response struct {
	ProtocolVersion    int             `json:"protocolVersion"`
	CapabilityRevision string          `json:"capabilityRevision"`
	RequestID          string          `json:"requestId"`
	OperationID        string          `json:"operationId"`
	Verb               Verb            `json:"verb"`
	OK                 bool            `json:"ok"`
	Code               ErrorCode       `json:"code,omitempty"`
	Message            string          `json:"message,omitempty"`
	Replay             bool            `json:"replay,omitempty"`
	Receipt            *Receipt        `json:"receipt,omitempty"`
	PayloadDigest      string          `json:"payloadDigest,omitempty"`
	Payload            json.RawMessage `json:"payload,omitempty"`
}

type PublicError struct {
	Code ErrorCode
	Safe string
}

func (e *PublicError) Error() string {
	if e == nil || e.Safe == "" {
		return "broker operation failed"
	}
	return e.Safe
}

func Failure(code ErrorCode, safe string) error { return &PublicError{Code: code, Safe: safe} }

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$`)
	verbPattern       = regexp.MustCompile(`^[a-z][a-z0-9_.-]{2,95}$`)
	digestPattern     = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (r Request) Validate(now time.Time, capabilityRevision string, role Role, mutation bool) error {
	if r.ProtocolVersion != ProtocolVersion || r.CapabilityRevision != capabilityRevision {
		return Failure(CodeCapability, "broker protocol revision is unsupported")
	}
	if r.Role != role || !validVerb(string(r.Verb)) || !safeIdentifier(r.RequestID) || !safeIdentifier(r.OperationID) || r.BootID == "" || !safeIdentifier("boot-"+r.BootID) {
		return Failure(CodeInvalidRequest, "broker request identity is invalid")
	}
	if r.DeadlineAt <= now.UnixMilli() || r.DeadlineAt > now.Add(2*time.Minute).UnixMilli() {
		return Failure(CodeDeadline, "broker request deadline is invalid")
	}
	if len(r.Payload) == 0 || len(r.Payload) > MaxArtifactBytes*2 || !digestPattern.MatchString(r.PayloadDigest) || Digest(r.Payload) != r.PayloadDigest {
		return Failure(CodeInvalidRequest, "broker payload identity is invalid")
	}
	if len(r.Purpose) > 128 || len(r.RecoveryRef) > 256 {
		return Failure(CodeInvalidRequest, "broker request metadata is too large")
	}
	if mutation {
		if !safeIdentifier(r.IdempotencyKey) || !safeIdentifier(r.Fence.Resource) || r.Fence.Sequence == 0 || !digestPattern.MatchString(r.Fence.Token) {
			return Failure(CodeInvalidRequest, "broker mutation authority is invalid")
		}
	} else if r.IdempotencyKey != "" || r.Fence.Resource != "" || r.Fence.Sequence != 0 || r.Fence.Token != "" {
		return Failure(CodeInvalidRequest, "read-only broker verb contains mutation authority")
	}
	for _, revision := range []string{r.Expected.Provider, r.Expected.Binary, r.Expected.Service, r.Expected.Configuration} {
		if revision != "" && !digestPattern.MatchString(revision) {
			return Failure(CodeInvalidRequest, "expected revision is malformed")
		}
	}
	return nil
}

func safeIdentifier(value string) bool { return identifierPattern.MatchString(value) }
func validVerb(value string) bool      { return verbPattern.MatchString(value) }

func Digest(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func MarshalPayload(value any) (json.RawMessage, string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, "", err
	}
	if len(data) == 0 || len(data) > MaxArtifactBytes*2 {
		return nil, "", fmt.Errorf("broker payload requires %d bytes; limit is %d bytes", len(data), MaxArtifactBytes*2)
	}
	return data, Digest(data), nil
}

func DecodePayload(raw json.RawMessage, target any) error {
	if len(raw) == 0 || len(raw) > MaxArtifactBytes*2 {
		return errors.New("broker payload size is invalid")
	}
	return brokerframe.DecodeStrict(raw, target)
}

// DecodeBoundedJSON applies the same JSON shape checks to an already bounded
// non-broker request. It does not change the privileged frame or payload limit.
func DecodeBoundedJSON(data []byte, target any, limit int64) error {
	if len(data) == 0 || int64(len(data)) > limit {
		return errors.New("JSON request size is invalid")
	}
	return brokerframe.DecodeStrict(data, target)
}

func WriteFrame(writer io.Writer, value any, limit int) error {
	return brokerframe.WriteFrame(writer, value, limit)
}

func ReadFrame(reader io.Reader, target any, limit int) error {
	return brokerframe.ReadFrame(reader, target, limit)
}

func PublicFailure(err error) (ErrorCode, string) {
	var public *PublicError
	if errors.As(err, &public) && public.Code != "" && public.Code != CodeUnsupported {
		return public.Code, strings.TrimSpace(public.Safe)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return CodeDeadline, "broker operation deadline expired"
	}
	return CodeInternal, "broker operation failed"
}

func ValidIdentifier(value string) bool { return safeIdentifier(value) }
func ValidVerb(value string) bool       { return validVerb(value) }
func ValidDigest(value string) bool     { return digestPattern.MatchString(value) }
