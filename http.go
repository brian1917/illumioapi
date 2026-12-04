package illumioapi

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

var Verbose bool

func init() {
	if strings.ToLower(os.Getenv("ILLUMIOAPI_VERBOSE")) == "true" {
		Verbose = true
	}
}

// verboseLog prints a message to stdout if the ILLUMIOAPI_VERBOSE env variable is set to "true"
func verboseLog(m string) {
	if !Verbose {
		return
	}
	fmt.Printf("%s [ILLUMIOAPI VERBOSE] - %s\r\n", time.Now().Format("2006-01-02 15:04:05 "), m)
}

// verboseLogf prints a message to stdout using string formatting if the ILLUMIOAPI_VERBOSE env variable is set to "true"
func verboseLogf(format string, a ...any) {
	verboseLog(fmt.Sprintf(format, a...))
}

// APIResponse contains the information from the response of the API
type APIResponse struct {
	RespBody   string
	StatusCode int
	Header     http.Header
	Request    *http.Request
	ReqBody    string
	Warnings   []string
	// RequestID is the PCE's X-Request-Id response header, used by Illumio support to trace a request server-side.
	RequestID string
	// RetryLog holds one entry per failed attempt made before this response, oldest first. Empty if the call succeeded on the first try.
	RetryLog []RetryAttempt
}

// RetryAttempt records a single failed attempt that was retried by httpReq.
type RetryAttempt struct {
	Attempt    int
	StatusCode int
	RequestID  string
	Err        string
}

// Unexported struct for handling the asyncResults
type asyncResults struct {
	Href        string `json:"href"`
	JobType     string `json:"job_type"`
	Description string `json:"description"`
	Result      struct {
		Href    string `json:"href"`
		Message string `json:"message"`
	} `json:"result"`
	Status       string `json:"status"`
	RequestedAt  string `json:"requested_at"`
	TerminatedAt string `json:"terminated_at"`
	RequestedBy  struct {
		Href string `json:"href"`
	} `json:"requested_by"`
}

func (p *PCE) httpSetup(action, apiURL string, body []byte, async bool, headers map[string]string) (APIResponse, error) {

	// Get the base URL
	u, err := url.Parse(apiURL)
	if err != nil {
		return APIResponse{}, err
	}
	baseURL := "https://" + u.Host + "/api/v2"
	verboseLogf("httpSetup - base url: %s", baseURL)
	verboseLogf("httpSetup - async: %t", async)

	// Create body
	httpBody := bytes.NewBuffer(body)

	// Create HTTP client and request
	client := &http.Client{}

	// Create the http transport obect
	httpTransport := &http.Transport{}
	if p.DisableTLSChecking {
		httpTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	if p.Proxy != "" {
		proxyUrl, err := url.Parse(p.Proxy)
		if err != nil {
			return APIResponse{}, err
		}
		httpTransport.Proxy = http.ProxyURL(proxyUrl)
	}

	// Add to the client
	client.Transport = httpTransport

	req, err := http.NewRequest(action, apiURL, httpBody)
	if err != nil {
		return APIResponse{}, err
	}

	if os.Getenv("FORCE_ASYNC") == "true" {
		async = true
	}

	// Set basic authentication and headers
	req.SetBasicAuth(p.User, p.Key)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if async {
		req.Header.Set("Prefer", "respond-async")
	}

	// Make HTTP Request
	verboseLogf("httpSetup - making %s http request to %s", req.Method, req.URL)
	resp, err := client.Do(req)
	if err != nil {
		return APIResponse{}, err
	}
	defer resp.Body.Close()
	verboseLogf("httpSetup - http status code: %d", resp.StatusCode)

	// Strip base URL for async logging
	targetResource := strings.TrimPrefix(req.URL.String(), baseURL)

	// Process Async requests.
	// Poll only if the PCE accepted the request as an async job (202). Any other response is handled below like a normal response.
	if async && resp.StatusCode != http.StatusAccepted {
		verboseLogf("httpSetup - async was requested for %s but the response is not 202 - no polling", targetResource)
	}
	if async && resp.StatusCode == http.StatusAccepted {
		verboseLogf("httpSetup - starting async polling process for %s", targetResource)
		job, pollResp, err := p.asyncWait(client, baseURL, resp, targetResource)
		if err != nil {
			return pollResp, err
		}
		verboseLog("httpSetup - async polling done")

		finalReq, err := http.NewRequest("GET", baseURL+job.Result.Href, httpBody)
		if err != nil {
			return APIResponse{}, err
		}

		// Set basic authentication and headers
		finalReq.SetBasicAuth(p.User, p.Key)
		finalReq.Header.Set("Content-Type", "application/json")

		// Make HTTP Request
		verboseLogf("httpSetup - making http request to download async results from %s for %s", finalReq.URL.String(), targetResource)
		resp, err = client.Do(finalReq)
		if err != nil {
			return APIResponse{}, err
		}
		defer resp.Body.Close()
		verboseLogf("httpSetup - http status code: %d", resp.StatusCode)

	}

	// Process response
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return APIResponse{}, err
	}

	// Put relevant response info into struct
	var response APIResponse
	response.RespBody = string(data[:])
	response.StatusCode = resp.StatusCode
	response.Header = resp.Header
	response.Request = resp.Request
	response.RequestID = resp.Header.Get("X-Request-Id")

	// Check for a 200 response code
	if strconv.Itoa(resp.StatusCode)[0:1] != "2" {
		return response, errors.New("http status code of " + strconv.Itoa(response.StatusCode))
	}

	// Return data and nil error
	return response, nil
}

// httpReq makes an API call to the PCE with sepcified options
// httpAction must be GET, POST, PUT, or DELETE.
// apiURL is the full endpoint being called.
// PUT and POST methods should have a body that is JSON run through the json.marshal function so it's a []byte.
// async parameter should be set to true for any GET requests returning > 500 items.
func (p *PCE) httpReq(action, apiURL string, body []byte, async bool, headers map[string]string) (APIResponse, error) {

	// Make initial http call
	api, err := p.httpSetup(action, apiURL, body, async, headers)
	retry := 0
	var retryLog []RetryAttempt

	// Retry on 429 (rate limit), 5xx (server error), or a transport-level error with no response at all
	for isRetryableFailure(api, err) {
		// If we have already tried 6 times, exit
		if retry > 6 {
			api.RetryLog = retryLog
			if err != nil {
				return api, fmt.Errorf("received 6 errors with 30 second pauses between attempts - last status code %d - last error: %w", api.StatusCode, err)
			}
			return api, fmt.Errorf("received 6 errors with 30 second pauses between attempts - last status code %d", api.StatusCode)
		}
		// Record this failed attempt before retrying
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		retry++
		retryLog = append(retryLog, RetryAttempt{Attempt: retry, StatusCode: api.StatusCode, RequestID: api.RequestID, Err: errMsg})
		verboseLogf("httpReq - %s %s attempt %d failed (status code %d, error: %q) - retrying in 30 seconds", action, apiURL, retry, api.StatusCode, errMsg)
		// Sleep for 30 seconds
		time.Sleep(30 * time.Second)
		// Retry the API call
		api, err = p.httpSetup(action, apiURL, body, async, headers)
	}
	// Attach the retry history, if any, to the final response
	api.RetryLog = retryLog
	// Return once response is successful or a non-retryable failure
	return api, err
}

// isRetryableFailure determines if an API response/error should trigger a retry:
// 429, 5xx, or a transport-level error with no HTTP response at all.
// An async job that ended without a result is not retried: asyncWait already handled the errors that can pass.
func isRetryableFailure(api APIResponse, err error) bool {
	if isAsyncError(err) {
		return false
	}
	if api.StatusCode == 429 || api.StatusCode >= 500 {
		return true
	}
	return api.StatusCode == 0 && err != nil
}

// cleanFQDN cleans up the provided PCE FQDN in case of common errors
func (p *PCE) cleanFQDN() string {
	// Remove trailing slash if included
	p.FQDN = strings.TrimSuffix(p.FQDN, "/")
	// Remove HTTPS if included
	p.FQDN = strings.TrimPrefix(p.FQDN, "https://")
	return p.FQDN
}
