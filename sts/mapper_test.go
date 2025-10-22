package sts

import (
	"testing"

	"github.com/jmontesinos91/osecurity/services/omnibackend"
	"github.com/jmontesinos91/osecurity/services/omnibackend/enum"

	"github.com/stretchr/testify/assert"
)

func TestMapperPermissions(t *testing.T) {

	type expected struct {
		action  string
		active  int
		subject enum.Subject
	}
	type args struct { //nolint:wsl
		payload *omnibackend.User
		subject enum.Subject
	}
	cases := []struct { //nolint:wsl
		name     string
		args     args
		expected expected
		empty    bool
	}{
		{
			name: "Layout Happy Path",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      1,
							Subject:     string(enum.LAYOUT),
							Action:      "full",
							Description: "Test mapper Layout",
						},
						{
							Active:      1,
							Subject:     string(enum.LOGS),
							Action:      "full",
							Description: "Test mapper Layout",
						},
					},
				},
				subject: enum.LAYOUT,
			},
			expected: expected{
				action:  "full",
				active:  1,
				subject: enum.LAYOUT,
			},
			empty: false,
		},
		{
			name: "Layout InActive",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      0,
							Subject:     string(enum.LAYOUT),
							Action:      "full",
							Description: "Test mapper Layout",
						},
						{
							Active:      0,
							Subject:     string(enum.LOGS),
							Action:      "full",
							Description: "Test mapper Layout",
						},
					},
				},
				subject: enum.LAYOUT,
			},
			expected: expected{
				action:  "full",
				active:  0,
				subject: enum.LAYOUT,
			},
			empty: true,
		},
		{
			name: "Layout empty",
			args: args{
				payload: &omnibackend.User{},
				subject: enum.LAYOUT,
			},
			empty: true,
		},
		{
			name: "Video Happy Path",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      1,
							Subject:     string(enum.VIDEO),
							Action:      "get",
							Description: "Test mapper VIDEO",
						},
						{
							Active:      1,
							Subject:     string(enum.LOGS),
							Action:      "full",
							Description: "Test mapper VIDEO",
						},
					},
				},
				subject: enum.VIDEO,
			},
			expected: expected{
				active:  1,
				subject: enum.VIDEO,
				action:  "get",
			},
			empty: false,
		},
		{
			name: "Video InActive",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      0,
							Subject:     string(enum.VIDEO),
							Action:      "get",
							Description: "Test mapper VIDEO",
						},
						{
							Active:      0,
							Subject:     string(enum.LOGS),
							Action:      "full",
							Description: "Test mapper VIDEO",
						},
					},
				},
			},
			expected: expected{},
			empty:    true,
		},
		{
			name: "Video Empty",
			args: args{
				payload: &omnibackend.User{},
			},
			empty: true,
		},
		{
			name: "Logs Happy Path",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      1,
							Subject:     string(enum.VIDEO),
							Action:      "get",
							Description: "Test mapper VIDEO",
						},
						{
							Active:      1,
							Subject:     string(enum.LOGS),
							Action:      "create",
							Description: "Test mapper LOGS",
						},
					},
				},
				subject: enum.LOGS,
			},
			expected: expected{
				active:  1,
				subject: enum.LOGS,
				action:  "create",
			},
			empty: false,
		},
		{
			name: "Logs InActive",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      0,
							Subject:     string(enum.VIDEO),
							Action:      "get",
							Description: "Test mapper VIDEO",
						},
						{
							Active:      0,
							Subject:     string(enum.LOGS),
							Action:      "create",
							Description: "Test mapper LOGS",
						},
					},
				},
			},
			expected: expected{},
			empty:    true,
		},
		{
			name: "Logs Empty",
			args: args{
				payload: &omnibackend.User{},
			},
			empty: true,
		},
		{
			name: "Filesystem Happy Path",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      1,
							Subject:     string(enum.FILESYSTEM),
							Action:      "create",
							Description: "Test mapper FILESYSTEM",
						},
						{
							Active:      1,
							Subject:     string(enum.LOGS),
							Action:      "get",
							Description: "Test mapper LOGS",
						},
					},
				},
				subject: enum.FILESYSTEM,
			},
			expected: expected{
				active:  1,
				subject: enum.FILESYSTEM,
				action:  "create",
			},
			empty: false,
		},
		{
			name: "Filesystem InActive",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      0,
							Subject:     string(enum.FILESYSTEM),
							Action:      "create",
							Description: "Test mapper FILESYSTEM",
						},
						{
							Active:      0,
							Subject:     string(enum.LOGS),
							Action:      "get",
							Description: "Test mapper LOGS",
						},
					},
				},
			},
			expected: expected{},
			empty:    true,
		},
		{
			name: "Filesystem Empty",
			args: args{
				payload: &omnibackend.User{},
			},
			empty: true,
		},
		{
			name: "Traffic Happy Path",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      1,
							Subject:     string(enum.TRAFFIC),
							Action:      "create",
							Description: "Test mapper TRAFFIC",
						},
						{
							Active:      1,
							Subject:     string(enum.LOGS),
							Action:      "get",
							Description: "Test mapper LOGS",
						},
					},
				},
				subject: enum.TRAFFIC,
			},
			expected: expected{
				active:  1,
				subject: enum.TRAFFIC,
				action:  "create",
			},
			empty: false,
		},
		{
			name: "Traffic InActive",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      0,
							Subject:     string(enum.TRAFFIC),
							Action:      "create",
							Description: "Test mapper TRAFFIC",
						},
						{
							Active:      0,
							Subject:     string(enum.LOGS),
							Action:      "get",
							Description: "Test mapper LOGS",
						},
					},
				},
			},
			expected: expected{},
			empty:    true,
		},
		{
			name: "Traffic Empty",
			args: args{
				payload: &omnibackend.User{},
			},
			empty: true,
		},
		{
			name: "User Happy Path",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      1,
							Subject:     string(enum.USERS),
							Action:      "create",
							Description: "Test mapper USERS",
						},
						{
							Active:      1,
							Subject:     string(enum.LOGS),
							Action:      "get",
							Description: "Test mapper LOGS",
						},
					},
				},
				subject: enum.USERS,
			},
			expected: expected{
				active:  1,
				subject: enum.USERS,
				action:  "create",
			},
			empty: false,
		},
		{
			name: "Traffic InActive",
			args: args{
				payload: &omnibackend.User{
					Permissions: []omnibackend.Permission{
						{
							Active:      0,
							Subject:     string(enum.USERS),
							Action:      "create",
							Description: "Test mapper USERS",
						},
						{
							Active:      0,
							Subject:     string(enum.LOGS),
							Action:      "get",
							Description: "Test mapper LOGS",
						},
					},
				},
			},
			expected: expected{},
			empty:    true,
		},
		{
			name: "Traffic Empty",
			args: args{
				payload: &omnibackend.User{},
			},
			empty: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			permissions := UserToPermissions(tc.args.payload, tc.args.subject)
			permission := *permissions

			if tc.empty {
				if len(permission) != 0 {
					t.Errorf("Assert error on test = '%v'", tc.name)
				}
			} else {
				if len(permission) == 0 {
					t.Errorf("Assert error on test = '%v'", tc.name)
				} else {
					assert.Equal(t, tc.expected.action, permission[0].Action)
					assert.Equal(t, string(tc.expected.subject), permission[0].Subject)
					assert.Equal(t, tc.expected.active, permission[0].Active)
				}
			}
		})
	}
}

func TestUserToClaims(t *testing.T) {

	type expected struct {
		claims Claims
		token  string
	}
	type args struct { //nolint:wsl
		payload *omnibackend.User
		token   string
	}
	cases := []struct { //nolint:wsl
		name     string
		args     args
		expected expected
		empty    bool
	}{
		{
			name: "Happy Path",
			args: args{
				payload: &omnibackend.User{
					ProfileID: 1234,
					ID:        1234,
					User:      "jon",
					Name:      "Jonatan Montesinos",
					Active:    1,
					Role:      "Admin",
					Tenants:   []int{1, 2, 3},
				},
				token: "1234567890",
			},
			expected: expected{
				claims: Claims{
					Token:     "1234567890",
					ProfileID: 1234,
					UserID:    1234,
					User:      "jon",
					Name:      "Jonatan Montesinos",
					Active:    1,
					Role:      "Admin",
					Tenants:   []int{1, 2, 3},
				},
				token: "1234567890",
			},
			empty: false,
		},
		{
			name: "Inactive User",
			args: args{
				payload: &omnibackend.User{
					ProfileID: 1234,
					ID:        1234,
					User:      "jon",
					Name:      "Jonatan Montesinos",
					Active:    0,
					Role:      "Admin",
					Tenants:   []int{1, 2, 3, 4},
				},
				token: "1234567890",
			},
			expected: expected{
				claims: Claims{
					Token:     "1234567890",
					ProfileID: 1234,
					UserID:    1234,
					User:      "jon",
					Name:      "Jonatan Montesinos",
					Active:    0,
					Role:      "Admin",
					Tenants:   []int{1, 2, 3, 4},
				},
				token: "1234567890",
			},
			empty: false,
		},
		{
			name: "Empty Values",
			args: args{
				payload: &omnibackend.User{},
			},
			empty: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := UserToClaims(tc.args.payload, tc.args.token)

			if tc.empty {
				if claims.UserID != 0 {
					t.Errorf("Assert error on test = '%v'", tc.name)
				} else if claims.ProfileID != 0 {
					t.Errorf("Assert error on test = '%v'", tc.name)
				} else if claims.User != "" {
					t.Errorf("Assert error on test = '%v'", tc.name)
				} else if claims.Token != "" {
					t.Errorf("Assert error on test = '%v'", tc.name)
				} else if claims.Name != "" {
					t.Errorf("Assert error on test = '%v'", tc.name)
				} else if claims.Role != "" {
					t.Errorf("Assert error on test = '%v'", tc.name)
				} else if len(claims.Tenants) != 0 {
					t.Errorf("Assert error on test = '%v'", tc.name)
				}
			} else {
				assert.Equal(t, tc.expected.token, claims.Token)
				assert.Equal(t, tc.expected.claims.UserID, claims.UserID)
				assert.Equal(t, tc.expected.claims.ProfileID, claims.ProfileID)
				assert.Equal(t, tc.expected.claims.User, claims.User)
				assert.Equal(t, tc.expected.claims.Name, claims.Name)
				assert.Equal(t, tc.expected.claims.Active, claims.Active)
				assert.Equal(t, tc.expected.claims.Role, claims.Role)
				assert.Equal(t, tc.expected.claims.Tenants, claims.Tenants)
			}
		})
	}
}
