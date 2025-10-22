package jwt

import (
	"crypto/rsa"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

func (c Claims) toClaims(m jwt.MapClaims) Claims { //nolint:unused
	return Claims{
		UserName: m["unique_name"].(string),
		UserId:   m["nameid"].(string),
	}
}

type DefaultJwtService struct {
	log       *zap.SugaredLogger
	verifyKey *rsa.PublicKey
	signKey   *rsa.PrivateKey
}

func NewJwtSecurity(privateKey, publicKey string, l *zap.SugaredLogger) *DefaultJwtService {

	var err error
	sk, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(privateKey))
	fatal(err, l)

	vk, err := jwt.ParseRSAPublicKeyFromPEM([]byte(publicKey))
	fatal(err, l)

	return &DefaultJwtService{
		log:       l,
		verifyKey: vk,
		signKey:   sk,
	}
}

func fatal(err error, logger *zap.SugaredLogger) {
	if err != nil {
		logger.Fatal(err)
	}
}

func (js *DefaultJwtService) Parse(tokenStr string) (*Claims, error) {
	// validate the token
	token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
		return js.verifyKey, nil
	})
	if err != nil {
		return nil, err
	}

	//time validations
	if ok := token.Valid; !ok {
		return nil, err
	}

	claims, ok := token.Claims.(jwt.MapClaims)

	if !ok || !token.Valid {
		return nil, err
	}

	uniqueName, ok := claims["unique_name"]
	if !ok {
		return nil, errors.New("invalid security")
	}
	nameId, ok := claims["nameid"]
	if !ok {
		return nil, errors.New("invalid security")
	}

	internalClaims := &Claims{
		UserName: uniqueName.(string),
		UserId:   nameId.(string),
	}

	return internalClaims, nil
}

func (js *DefaultJwtService) Create(internalClaims *Claims) (string, error) {
	claims := jwt.MapClaims{}
	claims["unique_name"] = internalClaims.UserName
	claims["nameid"] = internalClaims.UserId
	claims["sub"] = internalClaims.UserName
	claims["jti"] = uuid.NewString()
	now := time.Now().UTC()
	nfb := now.Unix()
	claims["nbf"] = nfb
	expires := now.Add(time.Minute * 15).Unix()
	claims["exp"] = expires
	claims["iat"] = nfb
	claims["iss"] = "omnicloud"
	claims["aud"] = "https://omnicloud.com"

	// create a signer for rsa 256
	t := jwt.NewWithClaims(jwt.GetSigningMethod("RS256"), claims)

	tokenString, err := t.SignedString(js.signKey)

	return tokenString, err

}
