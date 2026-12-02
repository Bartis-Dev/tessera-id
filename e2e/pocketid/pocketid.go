// Copied from filer2/internal/pocketid/pocketid.go (filer2) to exercise the Pocket ID compatible /api; package path adjusted for this module.
// Package pocketid is a small client for the Pocket ID admin API (v2.x):
// users, the access group and one-time login links.
package pocketid

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const pageSize = 100

type Client struct {
	base   string
	key    string
	client *http.Client
}

func New(baseURL, apiKey string) *Client {
	return &Client{
		base:   strings.TrimRight(baseURL, "/"),
		key:    apiKey,
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

type PUser struct {
	ID, Username, Email, FirstName, LastName string
}

type userDTO struct {
	ID        string  `json:"id"`
	Username  string  `json:"username"`
	Email     *string `json:"email"`
	FirstName string  `json:"firstName"`
	LastName  *string `json:"lastName"`
}

func (d userDTO) user() PUser {
	u := PUser{ID: d.ID, Username: d.Username, FirstName: d.FirstName}
	if d.Email != nil {
		u.Email = *d.Email
	}
	if d.LastName != nil {
		u.LastName = *d.LastName
	}
	return u
}

// do sends one request; a non-2xx answer becomes an error carrying the status
// and Pocket ID's message (never the API key).
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api"+path, body)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("X-API-KEY", c.key)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("pocket id %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("pocket id %s %s: read body: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		msg := string(data)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("pocket id %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(msg))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("pocket id %s %s: decode: %w", method, path, err)
	}
	return nil
}

// pages walks a paginated list endpoint and hands every raw item to add.
func (c *Client) pages(ctx context.Context, path string, add func(json.RawMessage) error) error {
	for page := 1; ; page++ {
		var res struct {
			Data       []json.RawMessage `json:"data"`
			Pagination struct {
				TotalPages int `json:"totalPages"`
			} `json:"pagination"`
		}
		q := url.Values{"pagination[page]": {strconv.Itoa(page)}, "pagination[limit]": {strconv.Itoa(pageSize)}}
		if err := c.do(ctx, http.MethodGet, path+"?"+q.Encode(), nil, &res); err != nil {
			return err
		}
		for _, raw := range res.Data {
			if err := add(raw); err != nil {
				return err
			}
		}
		if page >= res.Pagination.TotalPages || len(res.Data) == 0 {
			return nil
		}
	}
}

func (c *Client) ListUsers(ctx context.Context) ([]PUser, error) {
	var out []PUser
	err := c.pages(ctx, "/users", func(raw json.RawMessage) error {
		var d userDTO
		if err := json.Unmarshal(raw, &d); err != nil {
			return fmt.Errorf("decode user: %w", err)
		}
		out = append(out, d.user())
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	return out, nil
}

func (c *Client) CreateUser(ctx context.Context, username, email, firstName, lastName string) (PUser, error) {
	body := map[string]any{
		"username": username, "firstName": firstName, "lastName": lastName, "isAdmin": false,
		"email": nil, // a bare "" fails Pocket ID's email validation
	}
	if email != "" {
		body["email"] = email
	}
	var d userDTO
	if err := c.do(ctx, http.MethodPost, "/users", body, &d); err != nil {
		return PUser{}, fmt.Errorf("create user: %w", err)
	}
	return d.user(), nil
}

func (c *Client) groupID(ctx context.Context, name string) (string, error) {
	var id string
	err := c.pages(ctx, "/user-groups", func(raw json.RawMessage) error {
		var g struct{ ID, Name string }
		if err := json.Unmarshal(raw, &g); err != nil {
			return fmt.Errorf("decode group: %w", err)
		}
		if g.Name == name && id == "" {
			id = g.ID
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("list groups: %w", err)
	}
	if id == "" {
		return "", fmt.Errorf("pocket id group %q not found", name)
	}
	return id, nil
}

// members returns the ids currently in the group.
func (c *Client) members(ctx context.Context, groupID string) ([]string, error) {
	var g struct {
		Users []struct {
			ID string `json:"id"`
		} `json:"users"`
	}
	if err := c.do(ctx, http.MethodGet, "/user-groups/"+url.PathEscape(groupID), nil, &g); err != nil {
		return nil, fmt.Errorf("read group: %w", err)
	}
	ids := make([]string, 0, len(g.Users))
	for _, u := range g.Users {
		ids = append(ids, u.ID)
	}
	return ids, nil
}

// setMembers replaces the member list: PUT /user-groups/{id}/users is not
// additive, so callers always send the full list.
func (c *Client) setMembers(ctx context.Context, groupID string, ids []string) error {
	if ids == nil {
		ids = []string{} // Pocket ID rejects null
	}
	err := c.do(ctx, http.MethodPut, "/user-groups/"+url.PathEscape(groupID)+"/users", map[string]any{"userIds": ids}, nil)
	if err != nil {
		return fmt.Errorf("update group members: %w", err)
	}
	return nil
}

// AddToGroup adds userID to the named group, keeping everyone else.
// ponytail: read-modify-write, so two concurrent calls can drop one add;
// admin actions are rare and idempotent to retry.
func (c *Client) AddToGroup(ctx context.Context, groupName, userID string) error {
	gid, err := c.groupID(ctx, groupName)
	if err != nil {
		return err
	}
	ids, err := c.members(ctx, gid)
	if err != nil {
		return err
	}
	if slices.Contains(ids, userID) {
		return nil
	}
	return c.setMembers(ctx, gid, append(ids, userID))
}

func (c *Client) RemoveFromGroup(ctx context.Context, groupName, userID string) error {
	gid, err := c.groupID(ctx, groupName)
	if err != nil {
		return err
	}
	ids, err := c.members(ctx, gid)
	if err != nil {
		return err
	}
	if !slices.Contains(ids, userID) {
		return nil
	}
	return c.setMembers(ctx, gid, slices.DeleteFunc(ids, func(id string) bool { return id == userID }))
}

// OneTimeAccessURL creates a single-use login link valid for ttl (Pocket ID
// allows more than 1 s and at most 31 days).
func (c *Client) OneTimeAccessURL(ctx context.Context, userID string, ttl time.Duration) (string, error) {
	var res struct {
		Token string `json:"token"`
	}
	err := c.do(ctx, http.MethodPost, "/users/"+url.PathEscape(userID)+"/one-time-access-token",
		map[string]any{"ttl": int64(ttl.Seconds())}, &res)
	if err != nil {
		return "", fmt.Errorf("one-time access token: %w", err)
	}
	if res.Token == "" {
		return "", fmt.Errorf("one-time access token: empty token in response")
	}
	return c.base + "/lc/" + url.PathEscape(res.Token), nil
}
