package sts

import (
	"github.com/jmontesinos91/osecurity/services/omnibackend"
	"github.com/jmontesinos91/osecurity/services/omnibackend/enum"
)

func UserToClaims(omniUser *omnibackend.User, token string) *Claims {
	return &Claims{
		Token:     token,
		ProfileID: omniUser.ProfileID,
		UserID:    omniUser.ID,
		User:      omniUser.User,
		Name:      omniUser.Name,
		Active:    omniUser.Active,
		Role:      omniUser.Role,
		Tenants:   omniUser.Tenants,
	}
}

func UserToPermissions(omniUser *omnibackend.User, subject enum.Subject) *[]Permission {
	var response []Permission
	for _, permission := range omniUser.Permissions {
		if (permission.Subject == string(subject)) && (permission.Active == 1) {
			perm := Permission{
				Active:  permission.Active,
				Action:  permission.Action,
				Subject: permission.Subject,
			}
			response = append(response, perm)
		}
	}
	return &response
}
