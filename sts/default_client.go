package sts

import (
	"context"
	"net/http"
	"strings"

	"github.com/jmontesinos91/ologs/logger"
	"github.com/jmontesinos91/osecurity/services/omnibackend"
	"github.com/jmontesinos91/osecurity/services/omnibackend/enum"
	"github.com/jmontesinos91/terrors"

	"github.com/sirupsen/logrus"
)

type DefaultISTSClient struct {
	log    *logger.ContextLogger
	client omnibackend.IClient
}

func NewDefaultISTSClient(log *logger.ContextLogger, c omnibackend.IClient) *DefaultISTSClient {
	return &DefaultISTSClient{
		log:    log,
		client: c,
	}
}

/*func (s *DefaultISTSClient) ParseTokenFromRequest(r *http.Request) (*jwt.Claims, string, error) {
	header := r.Header.Get("Authorization")

	// prevent unauthenticated users in
	if header == "" {
		s.log.Error("Authorization token is required")
		return nil, "", terrors.New(terrors.ErrUnauthorized, "Invalid credentials", map[string]string{})
	}

	//validate security token
	headerSlices := strings.Split(header, " ")
	if len(headerSlices) != 2 {
		s.log.Error("Authorization token is required")
		return nil, "", terrors.New(terrors.ErrUnauthorized, "Invalid credentials", map[string]string{})
	}
	tokenStr := headerSlices[1]

	tmpClaims, err := s.jwt.Parse(tokenStr)
	if err != nil {
		s.log.Error("Invalid credentials")
		return nil, "", terrors.New(terrors.ErrUnauthorized, "Invalid credentials", map[string]string{})
	}

	return tmpClaims, tokenStr, nil
}*/

func (s *DefaultISTSClient) ValidateTokenFromRequest(r *http.Request, subject enum.Subject) (*Claims, *[]Permission, error) {
	header := r.Header.Get("Authorization")

	// prevent unauthenticated users in
	if header == "" {
		s.log.Error(logrus.ErrorLevel, "ValidateTokenFromRequest", "Authorization token is required", nil)
		return nil, nil, terrors.Unauthorized(terrors.ErrUnauthorized, "Invalid credentials", map[string]string{})
	}

	//validate security token
	headerSlices := strings.Split(header, " ")
	if len(headerSlices) != 2 {
		s.log.Error(logrus.ErrorLevel, "ValidateTokenFromRequest", "Authorization token is required", nil)
		return nil, nil, terrors.Unauthorized(terrors.ErrUnauthorized, "Invalid credentials", map[string]string{})
	}
	tokenStr := headerSlices[1]

	tmpClaims, err := s.client.ValidateToken(r.Context(), tokenStr)
	if err != nil {
		s.log.Error(logrus.ErrorLevel, "ValidateTokenFromRequest", "Invalid credentials", nil)
		return nil, nil, terrors.Unauthorized(terrors.ErrUnauthorized, "Invalid credentials", map[string]string{})
	}

	return UserToClaims(tmpClaims, tokenStr), UserToPermissions(tmpClaims, subject), nil
}

func (s *DefaultISTSClient) StoreClaimsV2InContext(ctx context.Context, user *Claims) context.Context {
	ctx = context.WithValue(ctx, &Claim, *user)
	return ctx
}

func (s *DefaultISTSClient) CorsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSuffix(r.Header.Get("Referer"), "/")
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE")
		w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type, Content-Length, Accept-Encoding, X-CSRF-Token, Authorization, x-localization, module ")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}
