package omnibackend

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/jmontesinos91/ologs/logger"
	"github.com/sirupsen/logrus"
	"go.elastic.co/apm/module/apmhttp/v2"
	"golang.org/x/net/context/ctxhttp"
)

type DefaultWebClient struct {
	log        *logger.ContextLogger
	httpClient *http.Client
	baseURL    string
	reqPath    string
}

// ProviderConfigurations struct
type OmniViewConfigurations struct {
	Server                string `koanf:"server"`
	MaxRetries            int    `koanf:"max-retries"`
	TimeoutInSeconds      int64  `koanf:"timeout-in-seconds"`
	RetryWaitMinInSeconds int64  `koanf:"retry-wait-min-in-seconds"`
	RetryWaitMaxInSeconds int64  `koanf:"retry-wait-max-in-seconds"`
}

// NewOmniViewService to call api client
func NewOmniViewService(l *logger.ContextLogger, omniView OmniViewConfigurations) *DefaultWebClient {
	client := retryablehttp.NewClient()
	// Set timeout for client
	client.HTTPClient = &http.Client{
		Timeout: time.Duration(omniView.TimeoutInSeconds) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// Configure retry policy
	client.RetryWaitMin = time.Duration(omniView.RetryWaitMinInSeconds) * time.Second
	client.RetryWaitMax = time.Duration(omniView.RetryWaitMaxInSeconds) * time.Second
	// Set MaxNumber of retries
	client.RetryMax = omniView.MaxRetries

	return &DefaultWebClient{
		log:        l,
		baseURL:    omniView.Server,
		httpClient: apmhttp.WrapClient(client.StandardClient()),
		reqPath:    "/v1/users/data",
	}
}

func (c *DefaultWebClient) ValidateToken(ctx context.Context, token string) (*User, error) {
	var res Response

	url := c.baseURL + c.reqPath

	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("omniview_client: error creating http request: %v", err)
	}

	// Set required headers
	req.Header.Add("Content-Type", "application/json")
	req.Header.Add("Authorization", "Bearer "+token)
	//req.Header.Add("X-Request-Id", tracingID)

	// Do request
	response, err := ctxhttp.Do(ctx, c.httpClient, req)

	if err != nil {
		return nil, fmt.Errorf("omniview_client: error doing request: %v", err)
	}
	// Defer closing of the response body
	defer func() {
		err := response.Body.Close()
		if err != nil {
			c.log.Error(logrus.ErrorLevel, "ValidateToken", "omniview_client: %v", err)
		}
	}()

	// Read response
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("omniview_client: error reading response: %v", err)
	}
	// If status is not a 2xx response return an error
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("omniview_client: service response with %d status code, response body: %v", response.StatusCode, string(body))
	}

	if err := json.Unmarshal(body, &res); err != nil {
		return nil, fmt.Errorf("omniview_client: error parsing response body: %v", err)
	}

	return &res.Data, nil
}
