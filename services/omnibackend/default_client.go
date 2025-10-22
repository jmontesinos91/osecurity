package omnibackend

import (
	"context"
)

// IClient interface
type IClient interface {
	ValidateToken(ctx context.Context, token string) (*User, error)
}
