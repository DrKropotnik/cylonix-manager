// Copyright (c) EZBLOCK INC. & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cylonix/utils/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodebergAuthCodeURL(t *testing.T) {
	t.Setenv("CODEBERG_LOGIN_CLIENT_ID", "client-id")
	t.Setenv("CODEBERG_LOGIN_CLIENT_SECRET", "client-secret")

	config, err := newCodebergOAuthConfig()
	require.NoError(t, err)
	authURL, err := url.Parse(codebergAuthCodeURL(config, "csrf-state"))
	require.NoError(t, err)
	assert.Equal(t, "https", authURL.Scheme)
	assert.Equal(t, "codeberg.org", authURL.Host)
	assert.Equal(t, "/login/oauth/authorize", authURL.Path)
	assert.Equal(t, "client-id", authURL.Query().Get("client_id"))
	assert.Equal(t, "csrf-state", authURL.Query().Get("state"))
	assert.Empty(t, authURL.Query().Get("client_secret"))
}

func TestCodebergLoginConfigured(t *testing.T) {
	t.Setenv("CODEBERG_LOGIN_CLIENT_ID", "")
	t.Setenv("CODEBERG_LOGIN_CLIENT_SECRET", "")
	configured, err := codebergLoginConfigured()
	require.NoError(t, err)
	assert.False(t, configured)

	t.Setenv("CODEBERG_LOGIN_CLIENT_ID", "client-id")
	_, err = codebergLoginConfigured()
	require.Error(t, err)

	t.Setenv("CODEBERG_LOGIN_CLIENT_SECRET", "client-secret")
	configured, err = codebergLoginConfigured()
	require.NoError(t, err)
	assert.True(t, configured)
}

func TestFetchCodebergUser(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "application/json", r.Header.Get("Accept"))
		_, _ = w.Write([]byte(`{"id":42,"login":"test-user","full_name":"Test User","email":"test@example.com","avatar_url":"https://codeberg.org/avatar.png"}`))
	}))
	defer server.Close()

	user, err := fetchCodebergUser(context.Background(), server.Client(), server.URL, "default")
	require.NoError(t, err)
	assert.Equal(t, "default", user.Namespace)
	assert.Equal(t, codebergProviderName, user.Provider)
	assert.Equal(t, "42", user.UserID)
	assert.Equal(t, codebergLoginName(42), user.LoginName)
	assert.Equal(t, "Test User", user.DisplayName)
	assert.Equal(t, "test@example.com", user.Email)
	assert.Equal(t, "https://codeberg.org/avatar.png", user.ProfilePicURL)
	assert.False(t, user.EmailVerified)
}

func TestFetchCodebergUserWithoutEmail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":42,"login":"test-user"}`))
	}))
	defer server.Close()

	user, err := fetchCodebergUser(context.Background(), server.Client(), server.URL, "default")
	require.NoError(t, err)
	assert.Equal(t, codebergLoginName(42), user.LoginName)
	assert.Empty(t, user.Email)
}

func TestFetchCodebergUserRejectsUnauthorizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	_, err := fetchCodebergUser(context.Background(), server.Client(), server.URL, "default")
	require.ErrorIs(t, err, oauth.ErrUnauthorized)
}
