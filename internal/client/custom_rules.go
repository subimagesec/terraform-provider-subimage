package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

type Fact struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	Module            string `json:"module"`
	CypherQuery       string `json:"cypher_query"`
	CypherVisualQuery string `json:"cypher_visual_query"`
	AssetLabel        string `json:"asset_label"`
	AssetIDField      string `json:"asset_id_field"`
}

type OutputField struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type Reference struct {
	Title string `json:"title"`
	URL   string `json:"url"`
}

type CustomRuleInput struct {
	ID                         string        `json:"id"`
	Name                       string        `json:"name"`
	Description                string        `json:"description"`
	Facts                      []Fact        `json:"facts"`
	OutputFields               []OutputField `json:"output_fields"`
	Tags                       []string      `json:"tags"`
	References                 []Reference   `json:"references"`
	AllowCommunityContribution bool          `json:"allow_community_contribution"`
}

type CustomRule struct {
	CustomRuleInput
	Version   int64  `json:"version"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

func ValidateRuleID(id string) error {
	if strings.TrimSpace(id) == "" || strings.Contains(id, "/") || id == "." || id == ".." {
		return errors.New("rule ID must be nonblank, must not contain '/', and must not be '.' or '..'")
	}
	return nil
}

func (c *Client) CreateCustomRule(ctx context.Context, input CustomRuleInput) (*CustomRule, error) {
	return c.rule(ctx, http.MethodPost, input.ID, &input)
}

func (c *Client) GetCustomRule(ctx context.Context, id string) (*CustomRule, error) {
	return c.rule(ctx, http.MethodGet, id, nil)
}

func (c *Client) UpdateCustomRule(ctx context.Context, input CustomRuleInput) (*CustomRule, error) {
	return c.rule(ctx, http.MethodPut, input.ID, &input)
}

func (c *Client) rule(ctx context.Context, method, id string, input *CustomRuleInput) (*CustomRule, error) {
	if err := ValidateRuleID(id); err != nil {
		return nil, err
	}
	path := "/api/findings/custom-rule"
	if method != http.MethodPost {
		path += "/" + url.PathEscape(id)
	}
	var result CustomRule
	var body any
	if input != nil {
		body = input
	}
	if err := c.do(ctx, method, path, body, &result); err != nil {
		return nil, err
	}
	if result.ID != id || result.Name == "" || len(result.Facts) == 0 || len(result.OutputFields) == 0 || result.Version < 1 || result.CreatedAt == "" || result.UpdatedAt == "" {
		return nil, errors.New("SubImage returned an incomplete or mismatched custom-rule definition")
	}
	return &result, nil
}

func (c *Client) DeleteCustomRule(ctx context.Context, id string) error {
	if err := ValidateRuleID(id); err != nil {
		return err
	}
	return c.do(ctx, http.MethodDelete, "/api/findings/custom-rule/"+url.PathEscape(id), nil, nil)
}
