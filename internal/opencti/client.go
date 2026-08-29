// Package opencti implements the OpenCTI bridge: it pulls STIX-style
// indicators from the OpenCTI GraphQL API and deterministically generates
// Wazuh rule XML and OpenAppSec policy snippets. Per the repository
// intelligence-action policy, expired indicators are never mapped to
// enforcement content, and generated content is proposal material for the
// reviewed deployment process, not live configuration.
package opencti

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// Environment variables consumed by the bridge. There are no defaults and no
// credentials in code or configuration files.
const (
	EnvURL   = "BESEC_OPENCTI_URL"   // base URL, e.g. https://opencti.example.test
	EnvToken = "BESEC_OPENCTI_TOKEN" // API token value, injected by the secret manager
)

const indicatorsQuery = `query Indicators($first: Int, $after: ID) {
  indicators(first: $first, after: $after, orderBy: created_at, orderMode: asc) {
    edges { node { id standard_id name pattern pattern_type valid_until confidence } }
    pageInfo { hasNextPage endCursor }
  }
}`

// Indicator is the STIX-style indicator projection the bridge maps.
type Indicator struct {
	ID          string    `json:"id"`
	StandardID  string    `json:"standard_id"`
	Name        string    `json:"name"`
	Pattern     string    `json:"pattern"`
	PatternType string    `json:"pattern_type"`
	ValidUntil  time.Time `json:"valid_until"`
	Confidence  int       `json:"confidence"`
}

type graphQLRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables"`
}

type indicatorsResponse struct {
	Data struct {
		Indicators struct {
			Edges []struct {
				Node Indicator `json:"node"`
			} `json:"edges"`
			PageInfo struct {
				HasNextPage bool   `json:"hasNextPage"`
				EndCursor   string `json:"endCursor"`
			} `json:"pageInfo"`
		} `json:"indicators"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// Client is a minimal OpenCTI GraphQL client.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// ClientFromEnv builds a client from the environment, failing closed when
// either the URL or the token is absent.
func ClientFromEnv() (*Client, error) {
	baseURL := strings.TrimSpace(os.Getenv(EnvURL))
	token := os.Getenv(EnvToken)
	if baseURL == "" {
		return nil, fmt.Errorf("%s is required; the bridge has no OpenCTI endpoint default", EnvURL)
	}
	if token == "" {
		return nil, fmt.Errorf("%s is required; credentials are injected by the approved secret manager", EnvToken)
	}
	return NewClient(baseURL, token, 30*time.Second)
}

// NewClient validates the endpoint and constructs a client.
func NewClient(baseURL, token string, timeout time.Duration) (*Client, error) {
	parsed, err := url.ParseRequestURI(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("opencti url must be an absolute HTTP or HTTPS URL")
	}
	if parsed.User != nil {
		return nil, errors.New("opencti url must not contain credentials")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, errors.New("opencti url scheme must be HTTP or HTTPS")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("opencti token is required")
	}
	return &Client{
		baseURL: strings.TrimSuffix(baseURL, "/"),
		token:   token,
		// otelhttp traces every GraphQL call as a client span and injects
		// the W3C traceparent; with the no-op global provider (telemetry
		// disabled) the transport is a pass-through.
		http: &http.Client{Transport: otelhttp.NewTransport(http.DefaultTransport), Timeout: timeout},
	}, nil
}

// FetchIndicators pages through all indicators ordered by creation time for
// deterministic output.
func (c *Client) FetchIndicators(ctx context.Context) ([]Indicator, error) {
	var all []Indicator
	var after *string
	for {
		page, err := c.fetchPage(ctx, after)
		if err != nil {
			return nil, err
		}
		all = append(all, page.indicators...)
		if !page.hasNextPage {
			return all, nil
		}
		if page.endCursor == "" {
			return nil, errors.New("opencti returned hasNextPage without an endCursor")
		}
		after = &page.endCursor
	}
}

type indicatorPage struct {
	indicators  []Indicator
	hasNextPage bool
	endCursor   string
}

func (c *Client) fetchPage(ctx context.Context, after *string) (indicatorPage, error) {
	variables := map[string]any{"first": 200}
	if after != nil {
		variables["after"] = *after
	}
	body, err := json.Marshal(graphQLRequest{Query: indicatorsQuery, Variables: variables})
	if err != nil {
		return indicatorPage{}, fmt.Errorf("encode graphql request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/graphql", bytes.NewReader(body))
	if err != nil {
		return indicatorPage{}, fmt.Errorf("build graphql request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("User-Agent", "blueeconomy-opencti-bridge/1")

	response, err := c.http.Do(request)
	if err != nil {
		return indicatorPage{}, fmt.Errorf("query opencti: %w", err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return indicatorPage{}, fmt.Errorf("read opencti response: %w", err)
	}
	if response.StatusCode != http.StatusOK {
		return indicatorPage{}, fmt.Errorf("opencti returned HTTP %d", response.StatusCode)
	}
	var decoded indicatorsResponse
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return indicatorPage{}, fmt.Errorf("decode opencti response: %w", err)
	}
	if len(decoded.Errors) > 0 {
		return indicatorPage{}, fmt.Errorf("opencti graphql error: %s", decoded.Errors[0].Message)
	}
	page := indicatorPage{
		hasNextPage: decoded.Data.Indicators.PageInfo.HasNextPage,
		endCursor:   decoded.Data.Indicators.PageInfo.EndCursor,
	}
	for _, edge := range decoded.Data.Indicators.Edges {
		page.indicators = append(page.indicators, edge.Node)
	}
	return page, nil
}
