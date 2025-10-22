package sts

import (
	"context"
	"net/http"

	"github.com/jmontesinos91/osecurity/services/omnibackend/enum"
)

// ISTSClient security interface
type ISTSClient interface {
	//ParseTokenFromRequest(r *http.Request) (*jwt.Claims, string, error)

	ValidateTokenFromRequest(r *http.Request, subject enum.Subject) (*Claims, *[]Permission, error)

	StoreClaimsV2InContext(ctx context.Context, user *Claims) context.Context

	CorsMiddleware(next http.Handler) http.Handler
}
