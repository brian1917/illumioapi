package illumioapi

import (
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testJobHref    = "/orgs/1/jobs/j1"
	testResultHref = "/orgs/1/datafiles/d1"
	testResultBody = `[{"href":"/orgs/1/workloads/w1"}]`
)

// fakePCE is a minimal PCE: one collection endpoint, one async job and one result file.
type fakePCE struct {
	srv *httptest.Server

	// Response to the collection request. Defaults to 202 with Location and Retry-After: 0.
	initialStatus  int
	initialHeaders map[string]string
	initialBody    string

	// Status code of the result download. Defaults to 200.
	downloadStatus int

	// poll returns the response to the n-th (1-based) job status request.
	// A status of -1 drops the connection. A status of -2 holds the request until the client gives up.
	// A status of -3 sends the headers and half of a body, then holds the request.
	poll func(n int) (status int, body string)

	mu                               sync.Mutex
	initial, polls, downloads, other int
}

func jobBody(status string) string {
	return `{"href":"` + testJobHref + `","status":"` + status + `"}`
}

func jobDone() string {
	return `{"href":"` + testJobHref + `","status":"done","result":{"href":"` + testResultHref + `"}}`
}

func newFakePCE(t *testing.T, poll func(n int) (int, string)) (*fakePCE, PCE) {
	t.Helper()
	f := &fakePCE{
		initialStatus:  http.StatusAccepted,
		downloadStatus: http.StatusOK,
		initialHeaders: map[string]string{"Location": testJobHref, "Retry-After": "0"},
		poll:           poll,
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		status, body := http.StatusNotFound, ""
		switch r.URL.Path {
		case "/api/v2/orgs/1/workloads":
			f.initial++
			for k, v := range f.initialHeaders {
				w.Header().Set(k, v)
			}
			status, body = f.initialStatus, f.initialBody
		case "/api/v2" + testJobHref:
			f.polls++
			status, body = f.poll(f.polls)
		case "/api/v2" + testResultHref:
			f.downloads++
			status, body = f.downloadStatus, testResultBody
		default:
			f.other++
		}
		f.mu.Unlock()

		switch status {
		case -1:
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
		case -2, -3:
			if status == -3 {
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"status":`))
				w.(http.Flusher).Flush()
			}
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		default:
			w.WriteHeader(status)
			w.Write([]byte(body))
		}
	}))
	t.Cleanup(f.srv.Close)

	host, port, err := net.SplitHostPort(strings.TrimPrefix(f.srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	portNum, _ := strconv.Atoi(port)
	return f, PCE{FQDN: host, Port: portNum, Org: 1, User: "user", Key: "key", DisableTLSChecking: true}
}

// fastPolling shortens the polling limits for one test: no backoff wait, and 1 s for one status request.
func fastPolling(t *testing.T) {
	t.Helper()
	minBackoff, interval, policy := asyncPollMinBackoff, asyncPollDefaultInterval, AsyncPolling
	t.Cleanup(func() {
		asyncPollMinBackoff, asyncPollDefaultInterval, AsyncPolling = minBackoff, interval, policy
	})
	asyncPollMinBackoff, asyncPollDefaultInterval = 0, 0
	// Start from the defaults, so that ILLUMIOAPI_ASYNC_ variables in the environment do not change the tests
	AsyncPolling = defaultAsyncPolicy()
	AsyncPolling.RequestTimeout = time.Second
}

func (f *fakePCE) counts() (initial, polls, downloads, other int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.initial, f.polls, f.downloads, f.other
}

// asyncGet makes one async collection request without the retry loop of httpReq.
// It fails the test if the call does not return, which is how a polling loop that never ends shows up.
func asyncGet(t *testing.T, p PCE, action string) (APIResponse, error) {
	t.Helper()
	type result struct {
		api APIResponse
		err error
	}
	done := make(chan result, 1)
	go func() {
		url := "https://" + p.FQDN + ":" + strconv.Itoa(p.Port) + "/api/v2/orgs/1/workloads"
		api, err := p.httpSetup(action, url, nil, true, map[string]string{"Content-Type": "application/json"})
		done <- result{api, err}
	}()
	select {
	case r := <-done:
		return r.api, r.err
	case <-time.After(10 * time.Second):
		t.Fatal("the request did not return within 10 seconds: polling does not end")
		return APIResponse{}, nil
	}
}

// sequence answers each poll with the next entry and repeats the last one.
func sequence(responses ...[2]string) func(n int) (int, string) {
	return func(n int) (int, string) {
		if n > len(responses) {
			n = len(responses)
		}
		status, _ := strconv.Atoi(responses[n-1][0])
		return status, responses[n-1][1]
	}
}

func TestAsyncPolling(t *testing.T) {
	ok := func(body string) [2]string { return [2]string{"200", body} }
	drop := [2]string{"-1", ""}
	hang := [2]string{"-2", ""}
	halfBody := [2]string{"-3", ""}
	fastPolling(t)

	tests := []struct {
		name      string
		poll      func(n int) (int, string)
		wantErr   string // substring of the error; empty means success
		wantPolls int
	}{
		// Jobs that complete.
		{"pending, running, done", sequence(ok(jobBody("pending")), ok(jobBody("running")), ok(jobDone())), "", 3},
		{"error_occurred is not final", sequence(ok(jobBody("error_occurred")), ok(jobDone())), "", 2},
		{"retrying is not final", sequence(ok(jobBody("retrying")), ok(jobDone())), "", 2},
		{"unknown status keeps polling", sequence(ok(jobBody("some_new_status")), ok(jobDone())), "", 2},

		// Jobs that end without a result.
		{"failed", sequence(ok(jobBody("running")), ok(`{"href":"`+testJobHref+`","status":"failed","result":{"message":"Illumio::ForbiddenError"}}`)), "Illumio::ForbiddenError", 2},
		{"canceled", sequence(ok(jobBody("canceled"))), "canceled", 1},
		{"done without result href", sequence(ok(jobBody("done"))), "result", 1},

		// Polls that cannot succeed.
		{"job not found", sequence([2]string{"404", `[{"token":"not_found"}]`}), "404", 1},
		{"not authorized", sequence([2]string{"401", ""}), "401", 1},

		// Polls that fail for a moment.
		{"one 503", sequence([2]string{"503", "<html>503</html>"}, ok(jobDone())), "", 2},
		{"one 429", sequence([2]string{"429", ""}, ok(jobDone())), "", 2},
		{"one dropped connection", sequence(drop, ok(jobDone())), "", 2},
		{"one html page with 200", sequence(ok("<html>maintenance</html>"), ok(jobDone())), "", 2},
		{"one 408", sequence([2]string{"408", ""}, ok(jobDone())), "", 2},
		{"one status request with no answer", sequence(hang, ok(jobDone())), "", 2},
		{"one status request with half a body", sequence(halfBody, ok(jobDone())), "", 2},

		// Polls that keep failing.
		{"503 forever", sequence([2]string{"503", ""}), "503", defaultAsyncPolicy().MaxFailures},
		{"no status forever", sequence(ok(`{}`)), "status", defaultAsyncPolicy().MaxFailures},
		{"failures do not add up across good polls", sequence(
			[2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, ok(jobBody("running")),
			[2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, [2]string{"503", ""}, ok(jobDone())), "", 14},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, p := newFakePCE(t, tc.poll)
			api, err := asyncGet(t, p, "GET")
			initial, polls, downloads, other := f.counts()

			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %s", err)
				}
				if api.RespBody != testResultBody {
					t.Errorf("response body = %q, want the result file", api.RespBody)
				}
				if downloads != 1 {
					t.Errorf("result downloads = %d, want 1", downloads)
				}
			} else {
				if err == nil {
					t.Fatalf("no error, want one that contains %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
				}
				if isRetryableFailure(api, err) {
					t.Errorf("httpReq would send the request again (status code %d, error %q)", api.StatusCode, err)
				}
				if downloads != 0 {
					t.Errorf("result downloads = %d, want 0", downloads)
				}
			}
			if polls != tc.wantPolls {
				t.Errorf("polls = %d, want %d", polls, tc.wantPolls)
			}
			if initial != 1 || other != 0 {
				t.Errorf("collection requests = %d, other requests = %d, want 1 and 0", initial, other)
			}
		})
	}
}

// A request that the PCE does not accept as an async job must be handled like a normal request.
func TestAsyncNotAccepted(t *testing.T) {
	tests := []struct {
		name          string
		action        string
		status        int
		body          string
		wantErr       string
		wantRetryable bool
	}{
		{"not authorized", "GET", 401, "", "401", false},
		{"server error stays retryable", "GET", 503, "", "503", true},
		{"synchronous response", "GET", 200, testResultBody, "", false},
		{"post answered with 201", "POST", 201, `{"href":"/orgs/1/workloads/w1"}`, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fastPolling(t)
			f, p := newFakePCE(t, sequence([2]string{"404", ""}))
			f.initialStatus, f.initialHeaders, f.initialBody = tc.status, nil, tc.body
			api, err := asyncGet(t, p, tc.action)
			initial, polls, downloads, other := f.counts()

			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("error = %v, want one that contains %q", err, tc.wantErr)
			}
			if api.StatusCode != tc.status {
				t.Errorf("status code = %d, want %d", api.StatusCode, tc.status)
			}
			if api.RespBody != tc.body {
				t.Errorf("response body = %q, want %q", api.RespBody, tc.body)
			}
			if got := isRetryableFailure(api, err); got != tc.wantRetryable {
				t.Errorf("isRetryableFailure = %t, want %t", got, tc.wantRetryable)
			}
			if initial != 1 || polls != 0 || downloads != 0 || other != 0 {
				t.Errorf("requests: collection %d, polls %d, downloads %d, other %d; want 1, 0, 0, 0", initial, polls, downloads, other)
			}
		})
	}
}

// The public entry point must return the job error at once: no second job, no 30 second pauses.
func TestAsyncFailedJobThroughGetCollection(t *testing.T) {
	fastPolling(t)
	f, p := newFakePCE(t, sequence([2]string{"200", `{"href":"` + testJobHref + `","status":"failed","result":{"message":"Illumio::ForbiddenError"}}`}))
	done := make(chan error, 1)
	go func() {
		var wklds []Workload
		_, err := p.GetCollection("workloads", true, nil, &wklds)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "Illumio::ForbiddenError") {
			t.Errorf("error = %v, want the job failure", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("GetCollection did not return within 10 seconds")
	}
	if initial, polls, _, _ := f.counts(); initial != 1 || polls != 1 {
		t.Errorf("collection requests = %d, polls = %d, want 1 and 1", initial, polls)
	}
}

// --- tests below use symbols added with the fix ---

func TestAsyncTimeout(t *testing.T) {
	fastPolling(t)
	AsyncPolling.JobTimeout = 200 * time.Millisecond

	_, p := newFakePCE(t, sequence([2]string{"200", jobBody("running")}))
	start := time.Now()
	api, err := asyncGet(t, p, "GET")
	if err == nil || !strings.Contains(err.Error(), "JobTimeout") || !strings.Contains(err.Error(), "running") {
		t.Fatalf("error = %v, want a timeout that names the last status", err)
	}
	if isRetryableFailure(api, err) {
		t.Error("httpReq would send the request again after a timeout")
	}
	if elapsed := time.Since(start); elapsed < AsyncPolling.JobTimeout || elapsed > 5*time.Second {
		t.Errorf("returned after %s, want about %s", elapsed, AsyncPolling.JobTimeout)
	}
}

// A time limit shorter than the poll interval still gives the job one status request, at the limit.
func TestAsyncTimeoutShorterThanInterval(t *testing.T) {
	fastPolling(t)
	AsyncPolling.JobTimeout = 150 * time.Millisecond

	for _, tc := range []struct {
		name    string
		answer  string
		wantErr bool
	}{{"job still running", jobBody("running"), true}, {"job done", jobDone(), false}} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := newFakePCE(t, sequence([2]string{"200", tc.answer}))
			f.initialHeaders["Retry-After"] = "30"
			start := time.Now()
			_, err := asyncGet(t, p, "GET")
			if (err != nil) != tc.wantErr || (err != nil && !strings.Contains(err.Error(), "JobTimeout")) {
				t.Errorf("error = %v, want a JobTimeout error: %t", err, tc.wantErr)
			}
			if _, polls, _, _ := f.counts(); polls != 1 {
				t.Errorf("polls = %d, want 1", polls)
			}
			if elapsed := time.Since(start); elapsed < AsyncPolling.JobTimeout || elapsed > 9*time.Second {
				t.Errorf("returned after %s, want about %s and much less than the 30 s interval", elapsed, AsyncPolling.JobTimeout)
			}
		})
	}
}

// A status request that gets no answer ends at RequestTimeout. After that the time limit applies.
func TestAsyncTimeoutWithNoAnswer(t *testing.T) {
	fastPolling(t)
	AsyncPolling.JobTimeout = 100 * time.Millisecond

	f, p := newFakePCE(t, sequence([2]string{"-2", ""}))
	start := time.Now()
	_, err := asyncGet(t, p, "GET")
	if err == nil || !strings.Contains(err.Error(), "JobTimeout") {
		t.Fatalf("error = %v, want a timeout", err)
	}
	if _, polls, _, _ := f.counts(); polls != 1 {
		t.Errorf("polls = %d, want 1", polls)
	}
	if elapsed := time.Since(start); elapsed < AsyncPolling.RequestTimeout || elapsed > AsyncPolling.RequestTimeout+5*time.Second {
		t.Errorf("returned after %s, want about %s", elapsed, AsyncPolling.RequestTimeout)
	}
}

// After a failed status request the client must wait, also if the PCE asked for no wait.
func TestAsyncBackoffTime(t *testing.T) {
	fastPolling(t)
	asyncPollMinBackoff = 40 * time.Millisecond

	f, p := newFakePCE(t, sequence([2]string{"503", ""}, [2]string{"503", ""}, [2]string{"200", jobDone()}))
	start := time.Now()
	if _, err := asyncGet(t, p, "GET"); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	// Waits: 0 (Retry-After), then 80 ms and 160 ms plus jitter
	if elapsed := time.Since(start); elapsed < 240*time.Millisecond {
		t.Errorf("returned after %s, want 240 ms or more", elapsed)
	}
	if _, polls, _, _ := f.counts(); polls != 3 {
		t.Errorf("polls = %d, want 3", polls)
	}
}

// An error on the download of the result is not an async job error: httpReq keeps its retry rules for it.
func TestAsyncResultDownloadError(t *testing.T) {
	fastPolling(t)
	for _, tc := range []struct {
		status        int
		wantRetryable bool
	}{{503, true}, {404, false}} {
		f, p := newFakePCE(t, sequence([2]string{"200", jobDone()}))
		f.downloadStatus = tc.status
		api, err := asyncGet(t, p, "GET")
		if err == nil || api.StatusCode != tc.status || isAsyncError(err) {
			t.Errorf("status code = %d, error = %v, want a plain %d error", api.StatusCode, err, tc.status)
		}
		if got := isRetryableFailure(api, err); got != tc.wantRetryable {
			t.Errorf("download status %d: isRetryableFailure = %t, want %t", tc.status, got, tc.wantRetryable)
		}
	}
}

func TestAsyncConcurrentRequests(t *testing.T) {
	fastPolling(t)
	const n = 8
	type result struct {
		body string
		err  error
	}
	results := make(chan result, n)
	for i := 0; i < n; i++ {
		_, p := newFakePCE(t, sequence([2]string{"503", ""}, [2]string{"200", jobBody("running")}, [2]string{"200", jobDone()}))
		go func() {
			var wklds []Workload
			api, err := p.GetCollection("workloads", true, nil, &wklds)
			results <- result{api.RespBody, err}
		}()
	}
	for i := 0; i < n; i++ {
		select {
		case r := <-results:
			if r.err != nil || r.body != testResultBody {
				t.Errorf("error = %v, body = %q, want the result file", r.err, r.body)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a request did not return within 5 seconds")
		}
	}
}

func TestAsyncAcceptedHeaders(t *testing.T) {
	fastPolling(t)

	t.Run("no Retry-After uses the default interval", func(t *testing.T) {
		asyncPollDefaultInterval = 150 * time.Millisecond
		defer func() { asyncPollDefaultInterval = 0 }()
		f, p := newFakePCE(t, sequence([2]string{"200", jobDone()}))
		f.initialHeaders = map[string]string{"Location": testJobHref}
		start := time.Now()
		if api, err := asyncGet(t, p, "GET"); err != nil || api.RespBody != testResultBody {
			t.Errorf("error = %v, body = %q, want the result file", err, api.RespBody)
		}
		if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
			t.Errorf("returned after %s, want the default interval of 150 ms or more", elapsed)
		}
	})
	t.Run("no Location", func(t *testing.T) {
		f, p := newFakePCE(t, sequence([2]string{"200", jobDone()}))
		f.initialHeaders = map[string]string{"Retry-After": "0"}
		api, err := asyncGet(t, p, "GET")
		if err == nil || !strings.Contains(err.Error(), "Location") {
			t.Errorf("error = %v, want one about the Location header", err)
		}
		if isRetryableFailure(api, err) {
			t.Error("httpReq would send the request again")
		}
		if _, polls, _, other := f.counts(); polls != 0 || other != 0 {
			t.Errorf("polls = %d, other requests = %d, want 0 and 0", polls, other)
		}
	})
}

func TestAsyncPollInterval(t *testing.T) {
	tests := []struct {
		retryAfter string
		want       time.Duration
	}{
		{"5", 5 * time.Second},
		{"30", 30 * time.Second},
		{"0", 0},
		{"", asyncPollDefaultInterval},
		{"-1", asyncPollDefaultInterval},
		{"Fri, 31 Dec 1999 23:59:59 GMT", asyncPollDefaultInterval},
		{"3599", 3599 * time.Second},
		{"3600", asyncPollMaxInterval},
		{"8000000000", asyncPollMaxInterval},          // would overflow the wait
		{"9223372036854775808", asyncPollMaxInterval}, // does not fit in an int64
		{"-9223372036854775809", asyncPollDefaultInterval},
	}
	for _, tc := range tests {
		if got := asyncPollInterval(tc.retryAfter); got != tc.want {
			t.Errorf("asyncPollInterval(%q) = %s, want %s", tc.retryAfter, got, tc.want)
		}
	}
}

func TestPollMachine(t *testing.T) {
	const maxFailures = 7
	// Each state that is not final, with each event
	steps := []struct {
		from     pollState
		failures int
		event    pollEvent
		want     pollState
	}{
		{pollWaiting, 0, pollJobActive, pollWaiting},
		{pollWaiting, 0, pollJobDone, pollDone},
		{pollWaiting, 0, pollJobFailed, pollFailed},
		{pollWaiting, 0, pollTransient, pollRetrying},
		{pollWaiting, 0, pollPermanent, pollFailed},
		{pollWaiting, 0, pollDeadline, pollFailed},
		{pollRetrying, 1, pollJobActive, pollWaiting},
		{pollRetrying, 1, pollJobDone, pollDone},
		{pollRetrying, 1, pollJobFailed, pollFailed},
		{pollRetrying, 1, pollTransient, pollRetrying},
		{pollRetrying, maxFailures - 1, pollTransient, pollFailed},
		{pollRetrying, maxFailures - 2, pollTransient, pollRetrying},
		{pollRetrying, 1, pollPermanent, pollFailed},
		{pollRetrying, 1, pollDeadline, pollFailed},
	}
	for _, s := range steps {
		m := pollMachine{state: s.from, failures: s.failures, maxFailures: maxFailures}
		if got := m.apply(s.event); got != s.want {
			t.Errorf("state %d, %d failures, event %d: got state %d, want %d", s.from, s.failures, s.event, got, s.want)
		}
	}

	// A good status request clears the failure count
	m := pollMachine{state: pollRetrying, failures: maxFailures - 1, maxFailures: maxFailures}
	m.apply(pollJobActive)
	if m.failures != 0 {
		t.Errorf("failures = %d after a good status request, want 0", m.failures)
	}

	// With maxFailures of zero the machine never gives up on failed status requests
	m = pollMachine{}
	for i := 0; i < 1000; i++ {
		if got := m.apply(pollTransient); got != pollRetrying {
			t.Fatalf("no failure limit: state %d after %d failures, want retrying", got, i+1)
		}
	}
	if got := m.apply(pollJobDone); got != pollDone {
		t.Errorf("no failure limit: state %d after done, want done", got)
	}

	// Final states do not change
	for _, final := range []pollState{pollDone, pollFailed} {
		for ev := pollJobActive; ev <= pollDeadline; ev++ {
			m := pollMachine{state: final}
			if got := m.apply(ev); got != final {
				t.Errorf("final state %d changed to %d on event %d", final, got, ev)
			}
		}
	}
}

func TestClassifyAsyncPoll(t *testing.T) {
	job := func(status, href, message string) asyncResults {
		j := asyncResults{Status: status}
		j.Result.Href, j.Result.Message = href, message
		return j
	}
	netErr := errors.New("connection reset by peer")
	tests := []struct {
		name   string
		status int
		err    error
		job    asyncResults
		want   pollEvent
	}{
		{"pending", 200, nil, job("pending", "", ""), pollJobActive},
		{"running", 200, nil, job("running", "", ""), pollJobActive},
		{"error_occurred", 200, nil, job("error_occurred", "", ""), pollJobActive},
		{"retrying", 200, nil, job("retrying", "", ""), pollJobActive},
		{"unknown status", 200, nil, job("some_new_status", "", ""), pollJobActive},
		{"done", 200, nil, job("done", testResultHref, ""), pollJobDone},
		{"done without result", 200, nil, job("done", "", ""), pollJobFailed},
		{"failed", 200, nil, job("failed", "", "Illumio::ForbiddenError"), pollJobFailed},
		{"canceled", 200, nil, job("canceled", "", ""), pollJobFailed},
		{"no status", 200, nil, job("", "", ""), pollTransient},
		{"body is not json", 200, errors.New("invalid character '<'"), asyncResults{}, pollTransient},
		{"no response", 0, netErr, asyncResults{}, pollTransient},
		{"408", 408, nil, asyncResults{}, pollTransient},
		{"429", 429, nil, asyncResults{}, pollTransient},
		{"500", 500, nil, asyncResults{}, pollTransient},
		{"502", 502, nil, asyncResults{}, pollTransient},
		{"503", 503, nil, asyncResults{}, pollTransient},
		{"400", 400, nil, asyncResults{}, pollPermanent},
		{"401", 401, nil, asyncResults{}, pollPermanent},
		{"403", 403, nil, asyncResults{}, pollPermanent},
		{"404", 404, nil, asyncResults{}, pollPermanent},
		{"302", 302, nil, asyncResults{}, pollPermanent},
	}
	for _, tc := range tests {
		got, reason := classifyAsyncPoll(APIResponse{StatusCode: tc.status}, tc.err, tc.job)
		if got != tc.want {
			t.Errorf("%s: event = %d, want %d", tc.name, got, tc.want)
		}
		if needReason := tc.want != pollJobActive && tc.want != pollJobDone; needReason != (reason != "") {
			t.Errorf("%s: reason = %q", tc.name, reason)
		}
	}
}

func TestPollWait(t *testing.T) {
	s := time.Second
	policy := defaultAsyncPolicy()
	tests := []struct {
		base     time.Duration
		failures int
		min, max time.Duration // the wait for rnd = 0 and the limit for rnd -> 1
	}{
		{5 * s, 0, 5 * s, 6 * s}, // the PCE interval plus up to 20 %
		{5 * s, 1, 10 * s, 12 * s},
		{5 * s, 2, 20 * s, 24 * s},
		{5 * s, 3, 40 * s, 48 * s},
		{5 * s, 4, 60 * s, 72 * s}, // 80 s is cut to MaxBackoff
		{5 * s, 50, 60 * s, 72 * s},
		{0, 0, 0, 0},
		{0, 1, 10 * s, 12 * s}, // with no PCE interval the backoff starts from asyncPollMinBackoff
		{1 * s, 2, 20 * s, 24 * s},
		{40 * s, 1, 60 * s, 72 * s},
		{90 * s, 0, 90 * s, 108 * s}, // a PCE interval above MaxBackoff is kept
		{90 * s, 3, 90 * s, 108 * s},
		{asyncPollMaxInterval, 60, asyncPollMaxInterval, asyncPollMaxInterval + asyncPollMaxInterval/5},
	}
	for _, tc := range tests {
		if got := pollWait(policy, tc.base, tc.failures, 0); got != tc.min {
			t.Errorf("pollWait(%s, %d, 0) = %s, want %s", tc.base, tc.failures, got, tc.min)
		}
		for _, rnd := range []float64{0.25, 0.5, 0.75, 0.999999} {
			if got := pollWait(policy, tc.base, tc.failures, rnd); got < tc.min || got > tc.max || got < tc.base {
				t.Errorf("pollWait(%s, %d, %v) = %s, want %s to %s", tc.base, tc.failures, rnd, got, tc.min, tc.max)
			}
		}
	}

	// The jitter must change the wait
	if pollWait(policy, 5*s, 0, 0) == pollWait(policy, 5*s, 0, 0.9) || pollWait(policy, 5*s, 2, 0) == pollWait(policy, 5*s, 2, 0.9) {
		t.Error("pollWait does not depend on the random number")
	}
	for i := 0; i < 100; i++ {
		if r := pollRandFloat(); r < 0 || r >= 1 {
			t.Fatalf("pollRandFloat() = %v, want a number in [0,1)", r)
		}
	}

	// The time that the default number of failed status requests in a row take, with the PCE interval of 5 s and no jitter.
	// It must not be shorter than the 210 s that httpReq gives a failing request (7 pauses of 30 s).
	total := time.Duration(0)
	for failures := 0; failures < policy.MaxFailures; failures++ {
		total += pollWait(policy, 5*s, failures, 0)
	}
	if total < 210*s {
		t.Errorf("%d failed status requests take %s, want 210 s or more", policy.MaxFailures, total)
	}
}

// The settings change the wait. Zero switches a setting off.
func TestPollWaitSettings(t *testing.T) {
	s := time.Second
	tests := []struct {
		name       string
		maxBackoff time.Duration
		jitter     float64
		base       time.Duration
		failures   int
		min, max   time.Duration // the wait for rnd = 0 and the limit for rnd -> 1
	}{
		{"no jitter", 60 * s, 0, 5 * s, 0, 5 * s, 5 * s},
		{"no jitter with backoff", 60 * s, 0, 5 * s, 2, 20 * s, 20 * s},
		{"jitter 0.5", 60 * s, 0.5, 5 * s, 0, 5 * s, 7500 * time.Millisecond},
		{"full jitter", 60 * s, 1, 5 * s, 0, 5 * s, 10 * s},
		{"full jitter with backoff", 60 * s, 1, 5 * s, 4, 60 * s, 120 * s},
		{"no backoff", 0, 0, 5 * s, 6, 5 * s, 5 * s},
		{"no backoff keeps a longer PCE interval", 0, 0, 30 * s, 6, 30 * s, 30 * s},
		{"no backoff still waits if the PCE asked for no wait", 0, 0, 0, 3, 5 * s, 5 * s},
		{"backoff limit below the interval is no backoff", 2 * s, 0, 5 * s, 3, 5 * s, 5 * s},
		{"backoff limit below 5 s does not shorten the wait after a failure", 2 * s, 0, 1 * s, 1, 5 * s, 5 * s},
		{"no backoff with a PCE interval below 5 s", 0, 0, 1 * s, 4, 5 * s, 5 * s},
		{"PCE interval below 5 s with no failure is kept", 0, 0, 1 * s, 0, 1 * s, 1 * s},
		{"backoff limit 20 s", 20 * s, 0, 5 * s, 1, 10 * s, 10 * s},
		{"backoff limit 20 s is reached", 20 * s, 0, 5 * s, 5, 20 * s, 20 * s},
		{"backoff limit 15 s cuts 20 s", 15 * s, 0, 5 * s, 2, 15 * s, 15 * s},
		{"backoff limit 10 min", 600 * s, 0, 5 * s, 6, 320 * s, 320 * s},
		{"backoff limit 10 min is reached", 600 * s, 0.2, 5 * s, 40, 600 * s, 720 * s},
		{"largest values do not overflow", time.Duration(math.MaxInt64), 1, asyncPollMaxInterval, 1000, time.Duration(math.MaxInt64 / 2), time.Duration(math.MaxInt64)},
	}
	for _, tc := range tests {
		policy := AsyncPolicy{MaxBackoff: tc.maxBackoff, Jitter: tc.jitter}.normalized()
		if got := pollWait(policy, tc.base, tc.failures, 0); got != tc.min && tc.name != "largest values do not overflow" {
			t.Errorf("%s: pollWait with rnd 0 = %s, want %s", tc.name, got, tc.min)
		}
		for _, rnd := range []float64{0, 0.5, 0.999999} {
			if got := pollWait(policy, tc.base, tc.failures, rnd); got < tc.min || got > tc.max || got < tc.base {
				t.Errorf("%s: pollWait with rnd %v = %s, want %s to %s", tc.name, rnd, got, tc.min, tc.max)
			}
		}
	}
}

func TestAsyncPolicyFromEnv(t *testing.T) {
	def := defaultAsyncPolicy()
	if def.JobTimeout != 0 || def.RequestTimeout != 60*time.Second || def.MaxFailures != 7 || def.MaxBackoff != 60*time.Second || def.Jitter != 0.2 {
		t.Fatalf("defaults changed: %+v", def)
	}
	with := func(change func(*AsyncPolicy)) AsyncPolicy {
		policy := defaultAsyncPolicy()
		change(&policy)
		return policy
	}
	tests := []struct {
		name     string
		env      map[string]string
		want     AsyncPolicy
		problems []string // one part of each expected message
	}{
		{"nothing set", nil, def, nil},
		{"empty values", map[string]string{"ILLUMIOAPI_ASYNC_TIMEOUT": "", "ILLUMIOAPI_ASYNC_JITTER": "  "}, def, nil},
		{"all set", map[string]string{
			"ILLUMIOAPI_ASYNC_TIMEOUT":         "30m",
			"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "2m30s",
			"ILLUMIOAPI_ASYNC_MAX_FAILURES":    "12",
			"ILLUMIOAPI_ASYNC_MAX_BACKOFF":     "5m",
			"ILLUMIOAPI_ASYNC_JITTER":          "0.5",
		}, AsyncPolicy{JobTimeout: 30 * time.Minute, RequestTimeout: 150 * time.Second, MaxFailures: 12, MaxBackoff: 5 * time.Minute, Jitter: 0.5}, nil},
		{"all off", map[string]string{
			"ILLUMIOAPI_ASYNC_TIMEOUT":         "0",
			"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "0",
			"ILLUMIOAPI_ASYNC_MAX_FAILURES":    "0",
			"ILLUMIOAPI_ASYNC_MAX_BACKOFF":     "0s",
			"ILLUMIOAPI_ASYNC_JITTER":          "0",
		}, AsyncPolicy{}, nil},
		{"seconds without a unit", map[string]string{"ILLUMIOAPI_ASYNC_TIMEOUT": "1800", "ILLUMIOAPI_ASYNC_MAX_BACKOFF": " 90 "},
			with(func(c *AsyncPolicy) { c.JobTimeout = 30 * time.Minute; c.MaxBackoff = 90 * time.Second }), nil},
		{"jitter limits", map[string]string{"ILLUMIOAPI_ASYNC_JITTER": "1"}, with(func(c *AsyncPolicy) { c.Jitter = 1 }), nil},
		{"one bad value does not stop the others", map[string]string{"ILLUMIOAPI_ASYNC_TIMEOUT": "soon", "ILLUMIOAPI_ASYNC_MAX_FAILURES": "3"},
			with(func(c *AsyncPolicy) { c.MaxFailures = 3 }), []string{`ILLUMIOAPI_ASYNC_TIMEOUT="soon"`}},
		{"negative values", map[string]string{
			"ILLUMIOAPI_ASYNC_TIMEOUT":         "-5m",
			"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "-1",
			"ILLUMIOAPI_ASYNC_MAX_FAILURES":    "-1",
			"ILLUMIOAPI_ASYNC_MAX_BACKOFF":     "-1s",
			"ILLUMIOAPI_ASYNC_JITTER":          "-0.1",
		}, def, []string{"ILLUMIOAPI_ASYNC_TIMEOUT", "ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT", "ILLUMIOAPI_ASYNC_MAX_FAILURES", "ILLUMIOAPI_ASYNC_MAX_BACKOFF", "ILLUMIOAPI_ASYNC_JITTER"}},
		{"jitter as a percentage", map[string]string{"ILLUMIOAPI_ASYNC_JITTER": "20"}, def, []string{"from 0 to 1"}},
		{"jitter with a percent sign", map[string]string{"ILLUMIOAPI_ASYNC_JITTER": "20%"}, def, []string{"ILLUMIOAPI_ASYNC_JITTER"}},
		{"jitter that is not a number", map[string]string{"ILLUMIOAPI_ASYNC_JITTER": "NaN"}, def, []string{"ILLUMIOAPI_ASYNC_JITTER"}},
		{"jitter that is infinite", map[string]string{"ILLUMIOAPI_ASYNC_JITTER": "+Inf"}, def, []string{"ILLUMIOAPI_ASYNC_JITTER"}},
		{"failures that are not whole", map[string]string{"ILLUMIOAPI_ASYNC_MAX_FAILURES": "2.5"}, def, []string{"whole number"}},
		{"failures with a unit", map[string]string{"ILLUMIOAPI_ASYNC_MAX_FAILURES": "7x"}, def, []string{"ILLUMIOAPI_ASYNC_MAX_FAILURES"}},
		{"failures too large", map[string]string{"ILLUMIOAPI_ASYNC_MAX_FAILURES": "99999999999999999999"}, def, []string{"ILLUMIOAPI_ASYNC_MAX_FAILURES"}},
		{"duration with a wrong unit", map[string]string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "2 minutes"}, def, []string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT"}},
		{"duration in days", map[string]string{"ILLUMIOAPI_ASYNC_TIMEOUT": "1d"}, def, []string{"ILLUMIOAPI_ASYNC_TIMEOUT"}},
		{"seconds too large", map[string]string{"ILLUMIOAPI_ASYNC_TIMEOUT": "9223372037"}, def, []string{"ILLUMIOAPI_ASYNC_TIMEOUT"}},
		{"largest seconds", map[string]string{"ILLUMIOAPI_ASYNC_TIMEOUT": "9223372036"}, with(func(c *AsyncPolicy) { c.JobTimeout = 9223372036 * time.Second }), nil},
		{"duration too large", map[string]string{"ILLUMIOAPI_ASYNC_TIMEOUT": "9999999999h"}, def, []string{"ILLUMIOAPI_ASYNC_TIMEOUT"}},
		{"fraction of a second", map[string]string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "1.5s"}, with(func(c *AsyncPolicy) { c.RequestTimeout = 1500 * time.Millisecond }), nil},
		{"fraction without a unit", map[string]string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "1.5"}, def, []string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT"}},
		// ParseDuration reads these as zero, which would switch the limit off without a message
		{"negative part of a nanosecond", map[string]string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "-0.1ns"}, def, []string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT"}},
		{"negative zero", map[string]string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "-0", "ILLUMIOAPI_ASYNC_MAX_BACKOFF": "-0s"}, def, []string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT", "ILLUMIOAPI_ASYNC_MAX_BACKOFF"}},
		{"plus sign", map[string]string{"ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT": "+90"}, with(func(c *AsyncPolicy) { c.RequestTimeout = 90 * time.Second }), nil},
	}
	for _, tc := range tests {
		got, problems := asyncPolicyFromEnv(func(name string) string { return tc.env[name] })
		if got != tc.want {
			t.Errorf("%s: policy = %+v, want %+v", tc.name, got, tc.want)
		}
		if got != got.normalized() {
			t.Errorf("%s: policy %+v from the environment is not normalized", tc.name, got)
		}
		if len(problems) != len(tc.problems) {
			t.Errorf("%s: problems = %q, want %d", tc.name, problems, len(tc.problems))
			continue
		}
		for i, part := range tc.problems {
			if !strings.Contains(problems[i], part) || !strings.Contains(problems[i], "ignoring") {
				t.Errorf("%s: problem %q does not contain %q", tc.name, problems[i], part)
			}
		}
	}
}

// A value that cannot be used gives one line of warning, and the other values are used.
func TestLoadAsyncPolicyWarnings(t *testing.T) {
	env := map[string]string{"ILLUMIOAPI_ASYNC_JITTER": "20", "ILLUMIOAPI_ASYNC_TIMEOUT": "soon", "ILLUMIOAPI_ASYNC_MAX_FAILURES": "3"}
	var warnings strings.Builder
	policy := loadAsyncPolicy(func(name string) string { return env[name] }, &warnings)
	if want := (AsyncPolicy{RequestTimeout: 60 * time.Second, MaxFailures: 3, MaxBackoff: 60 * time.Second, Jitter: 0.2}); policy != want {
		t.Errorf("policy = %+v, want %+v", policy, want)
	}
	lines := strings.Split(strings.TrimSpace(warnings.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], `illumioapi: ignoring ILLUMIOAPI_ASYNC_TIMEOUT="soon"`) || !strings.HasPrefix(lines[1], `illumioapi: ignoring ILLUMIOAPI_ASYNC_JITTER="20"`) {
		t.Errorf("warnings = %q, want one line for each of the 2 bad values", warnings.String())
	}

	warnings.Reset()
	if policy := loadAsyncPolicy(func(string) string { return "" }, &warnings); policy != defaultAsyncPolicy() || warnings.Len() != 0 {
		t.Errorf("nothing set: policy = %+v, warnings = %q", policy, warnings.String())
	}
}

func TestAsyncPolicyNormalized(t *testing.T) {
	def := defaultAsyncPolicy()
	if def.normalized() != def {
		t.Errorf("the defaults change when normalized: %+v", def.normalized())
	}
	if got := (AsyncPolicy{}).normalized(); got != (AsyncPolicy{}) {
		t.Errorf("the zero policy changes when normalized: %+v", got)
	}
	bad := AsyncPolicy{JobTimeout: -1, RequestTimeout: -time.Second, MaxFailures: -3, MaxBackoff: -time.Hour, Jitter: -0.5}
	if got := bad.normalized(); got != (AsyncPolicy{}) {
		t.Errorf("negative values: got %+v, want all off", got)
	}
	for in, want := range map[float64]float64{0: 0, 0.2: 0.2, 1: 1, 1.5: 1, 20: 1, math.Inf(1): 1, math.Inf(-1): 0, math.NaN(): 0} {
		if got := (AsyncPolicy{Jitter: in}).normalized().Jitter; got != want {
			t.Errorf("Jitter %v: got %v, want %v", in, got, want)
		}
	}
	// A policy with bad values must not give a wait that is negative or shorter than the PCE interval
	for _, policy := range []AsyncPolicy{bad, {Jitter: math.NaN()}, {Jitter: math.Inf(1), MaxBackoff: time.Duration(math.MaxInt64)}} {
		for failures := 0; failures < 70; failures++ {
			for _, base := range []time.Duration{0, 5 * time.Second, asyncPollMaxInterval} {
				if got := pollWait(policy.normalized(), base, failures, 0.999999); got < base || (failures > 0 && got < asyncPollMinBackoff) {
					t.Fatalf("policy %+v, base %s, %d failures: wait %s", policy, base, failures, got)
				}
			}
		}
	}
}

// MaxFailures sets the number of failed status requests in a row that end the polling.
func TestAsyncMaxFailuresSetting(t *testing.T) {
	down := [2]string{"503", ""}
	t.Run("limit of 2", func(t *testing.T) {
		fastPolling(t)
		AsyncPolling.MaxFailures = 2
		f, p := newFakePCE(t, sequence(down))
		_, err := asyncGet(t, p, "GET")
		if err == nil || !strings.Contains(err.Error(), "2 status requests in a row failed") {
			t.Errorf("error = %v, want 2 failed status requests", err)
		}
		if _, polls, _, _ := f.counts(); polls != 2 {
			t.Errorf("polls = %d, want 2", polls)
		}
	})
	t.Run("limit of 1", func(t *testing.T) {
		fastPolling(t)
		AsyncPolling.MaxFailures = 1
		f, p := newFakePCE(t, sequence(down, [2]string{"200", jobDone()}))
		if _, err := asyncGet(t, p, "GET"); err == nil {
			t.Error("no error, want the first failed status request to end the polling")
		}
		if _, polls, _, _ := f.counts(); polls != 1 {
			t.Errorf("polls = %d, want 1", polls)
		}
	})
	t.Run("no limit", func(t *testing.T) {
		fastPolling(t)
		AsyncPolling.MaxFailures = 0
		responses := make([][2]string, 0, 31)
		for i := 0; i < 30; i++ {
			responses = append(responses, down)
		}
		f, p := newFakePCE(t, sequence(append(responses, [2]string{"200", jobDone()})...))
		if _, err := asyncGet(t, p, "GET"); err != nil {
			t.Errorf("unexpected error: %s", err)
		}
		if _, polls, _, _ := f.counts(); polls != 31 {
			t.Errorf("polls = %d, want 31", polls)
		}
	})
	t.Run("no limit still ends at JobTimeout", func(t *testing.T) {
		fastPolling(t)
		AsyncPolling.MaxFailures = 0
		AsyncPolling.JobTimeout = 200 * time.Millisecond
		_, p := newFakePCE(t, sequence(down))
		if _, err := asyncGet(t, p, "GET"); err == nil || !strings.Contains(err.Error(), "JobTimeout") {
			t.Errorf("error = %v, want a JobTimeout error", err)
		}
	})
}

// RequestTimeout sets how long one status request can take. Zero means no limit.
func TestAsyncRequestTimeoutSetting(t *testing.T) {
	// The fake PCE holds the first status request for 5 s, or until the client gives up
	for _, tc := range []struct {
		name     string
		timeout  time.Duration
		min, max time.Duration
	}{
		{"300 ms", 300 * time.Millisecond, 300 * time.Millisecond, 3 * time.Second},
		{"no limit", 0, 4500 * time.Millisecond, 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fastPolling(t)
			AsyncPolling.RequestTimeout = tc.timeout
			f, p := newFakePCE(t, sequence([2]string{"-2", ""}, [2]string{"200", jobDone()}))
			start := time.Now()
			if _, err := asyncGet(t, p, "GET"); err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if elapsed := time.Since(start); elapsed < tc.min || elapsed > tc.max {
				t.Errorf("returned after %s, want %s to %s", elapsed, tc.min, tc.max)
			}
			if _, polls, _, _ := f.counts(); polls != 2 {
				t.Errorf("polls = %d, want 2", polls)
			}
		})
	}
}

// MaxBackoff sets the wait after failed status requests.
// The exact waits are in TestPollWaitSettings. This test shows that asyncWait uses the setting.
func TestAsyncBackoffSettings(t *testing.T) {
	down := [2]string{"503", ""}
	failThenDone := sequence(down, down, down, down, down, [2]string{"200", jobDone()})
	for _, tc := range []struct {
		name       string
		maxBackoff time.Duration
		min, max   time.Duration
	}{
		// Waits with a start value of 50 ms: 0, then 100, 200, 400, 800 and 1600 ms
		{"backoff to 60 s", 60 * time.Second, 3100 * time.Millisecond, 30 * time.Second},
		// Waits: 0, then 100 ms and 4 times 120 ms. The upper limit is far below the 3100 ms of the case above.
		{"backoff to 120 ms", 120 * time.Millisecond, 580 * time.Millisecond, 2500 * time.Millisecond},
		// Waits: 0, then 5 times 50 ms
		{"no backoff", 0, 250 * time.Millisecond, 2500 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fastPolling(t)
			asyncPollMinBackoff = 50 * time.Millisecond
			AsyncPolling.MaxBackoff, AsyncPolling.Jitter = tc.maxBackoff, 0
			_, p := newFakePCE(t, failThenDone)
			start := time.Now()
			if _, err := asyncGet(t, p, "GET"); err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if elapsed := time.Since(start); elapsed < tc.min || elapsed > tc.max {
				t.Errorf("returned after %s, want %s to %s", elapsed, tc.min, tc.max)
			}
		})
	}
}

// Bad values set in code must not change the result of a healthy request.
func TestAsyncBadPolicyInCode(t *testing.T) {
	fastPolling(t)
	AsyncPolling = AsyncPolicy{JobTimeout: -time.Hour, RequestTimeout: -1, MaxFailures: -1, MaxBackoff: -1, Jitter: math.NaN()}
	f, p := newFakePCE(t, sequence([2]string{"200", jobBody("running")}, [2]string{"503", ""}, [2]string{"200", jobDone()}))
	if _, err := asyncGet(t, p, "GET"); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if _, polls, _, _ := f.counts(); polls != 3 {
		t.Errorf("polls = %d, want 3", polls)
	}
}

// A negative jitter set in code must not make the wait shorter than the interval the PCE asked for.
func TestAsyncNegativeJitterInCode(t *testing.T) {
	fastPolling(t)
	AsyncPolling.Jitter = -1000
	f, p := newFakePCE(t, sequence([2]string{"200", jobDone()}))
	f.initialHeaders["Retry-After"] = "1"
	start := time.Now()
	if _, err := asyncGet(t, p, "GET"); err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("returned after %s, want 1 s or more", elapsed)
	}
}
