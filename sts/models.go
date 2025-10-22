package sts

var Claim = "x-claims"

type Claims struct {
	UserID    int
	ProfileID int
	User      string
	Token     string
	Name      string
	Active    int
	Role      string
	Tenants   []int
}

type Permission struct {
	Active  int
	Action  string
	Subject string
}
