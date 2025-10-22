package jwt

// IService Manage jwt interfaces
type IService interface {
	//Parse Parses a token string
	Parse(tokenStr string) (*Claims, error)
	//Create Generates a token string from the claims information
	Create(internalClaims *Claims) (string, error)
}
