package omnibackend

// Response of request omniview
type Response struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    User   `json:"data"`
}

// User payload jwtProfile
type User struct {
	ID             int          `json:"id"`
	ProfileID      int          `json:"id_profile"`
	User           string       `json:"user"`
	Email          string       `json:"email"`
	Name           string       `json:"name"`
	LastName       string       `json:"first_name"`
	SecondLastName string       `json:"second_name"`
	Active         int          `json:"active"`
	Role           string       `json:"role"`
	Permissions    []Permission `json:"permissions"`
	Tenants        []int        `json:"tenants"`
}

type Permission struct {
	Description string `json:"description"`
	Active      int    `json:"active"`
	Action      string `json:"action"`
	Subject     string `json:"subject"`
}
