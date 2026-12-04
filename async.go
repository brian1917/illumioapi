package illumioapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AsyncPolicy holds the limits for polling an async job. Zero switches a limit off.
type AsyncPolicy struct {
	// JobTimeout is the longest time to wait for a job to finish. Zero means no limit.
	// The last status request starts when this time is over, and can add up to RequestTimeout.
	JobTimeout time.Duration
	// RequestTimeout is the time limit of one status request. Zero means no limit:
	// a status request that gets no answer then never ends.
	RequestTimeout time.Duration
	// MaxFailures is the number of failed status requests in a row before giving up. Zero means never give up.
	MaxFailures int
	// MaxBackoff is the upper limit of the wait after a failed status request, before jitter.
	// The wait doubles for each failure in a row up to this value.
	// Zero, or a value below the poll interval or below 5 seconds, means no backoff:
	// the wait after a failed status request is then the poll interval, but not less than 5 seconds.
	// Only the last status request, at JobTimeout, can come sooner.
	MaxBackoff time.Duration
	// Jitter is the share of each wait that is added to it at random, from 0 to 1,
	// so that clients started together drift apart. Zero means no jitter.
	Jitter float64
}

// AsyncPolling is the policy for all async requests. Each job reads it one time, when the job starts.
// Set it before making requests: it is not safe to change while requests are in progress.
//
// The defaults can be changed with environment variables. Durations are Go durations ("90s", "30m") or seconds ("90").
//
//	ILLUMIOAPI_ASYNC_TIMEOUT          JobTimeout      default 0 (no limit)
//	ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT  RequestTimeout  default 60s
//	ILLUMIOAPI_ASYNC_MAX_FAILURES     MaxFailures     default 7 (about 4 to 5 minutes)
//	ILLUMIOAPI_ASYNC_MAX_BACKOFF      MaxBackoff      default 60s
//	ILLUMIOAPI_ASYNC_JITTER           Jitter          default 0.2
//
// A value that cannot be used is reported on stderr and the default is kept.
var AsyncPolling = defaultAsyncPolicy()

func defaultAsyncPolicy() AsyncPolicy {
	return AsyncPolicy{
		RequestTimeout: 60 * time.Second,
		MaxFailures:    7,
		MaxBackoff:     60 * time.Second,
		Jitter:         0.2,
	}
}

func init() {
	AsyncPolling = loadAsyncPolicy(os.Getenv, os.Stderr)
}

// loadAsyncPolicy returns the policy from the environment and writes one line to warnings for each value that cannot be used.
func loadAsyncPolicy(getenv func(string) string, warnings io.Writer) AsyncPolicy {
	policy, problems := asyncPolicyFromEnv(getenv)
	for _, problem := range problems {
		fmt.Fprintln(warnings, "illumioapi: "+problem)
	}
	return policy
}

// asyncPolicyFromEnv returns the default policy with the values of the ILLUMIOAPI_ASYNC_ environment variables.
// It also returns one message for each value that cannot be used.
func asyncPolicyFromEnv(getenv func(string) string) (AsyncPolicy, []string) {
	policy := defaultAsyncPolicy()
	var problems []string
	read := func(name, want string, set func(value string) bool) {
		if value := strings.TrimSpace(getenv(name)); value != "" && !set(value) {
			problems = append(problems, fmt.Sprintf("ignoring %s=%q: want %s", name, value, want))
		}
	}
	duration := func(target *time.Duration) func(string) bool {
		return func(value string) bool {
			d, ok := parseAsyncDuration(value)
			if ok {
				*target = d
			}
			return ok
		}
	}
	const durationHelp = `a duration such as "90s" or "30m", or a number of seconds, not negative`
	read("ILLUMIOAPI_ASYNC_TIMEOUT", durationHelp, duration(&policy.JobTimeout))
	read("ILLUMIOAPI_ASYNC_REQUEST_TIMEOUT", durationHelp, duration(&policy.RequestTimeout))
	read("ILLUMIOAPI_ASYNC_MAX_FAILURES", "a whole number, not negative", func(value string) bool {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			return false
		}
		policy.MaxFailures = n
		return true
	})
	read("ILLUMIOAPI_ASYNC_MAX_BACKOFF", durationHelp, duration(&policy.MaxBackoff))
	read("ILLUMIOAPI_ASYNC_JITTER", "a number from 0 to 1", func(value string) bool {
		f, err := strconv.ParseFloat(value, 64)
		if err != nil || !(f >= 0 && f <= 1) { // the negated form also refuses NaN
			return false
		}
		policy.Jitter = f
		return true
	})
	return policy, problems
}

// parseAsyncDuration reads a Go duration or a whole number of seconds. Negative values are refused.
func parseAsyncDuration(value string) (time.Duration, bool) {
	if strings.HasPrefix(value, "-") { // also "-0.1ns", which ParseDuration reads as zero
		return 0, false
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds > int64(math.MaxInt64/time.Second) {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
	}
	d, err := time.ParseDuration(value)
	return d, err == nil
}

// normalized returns the policy with values that make no sense replaced: negative limits are off, and Jitter is kept in 0 to 1.
func (c AsyncPolicy) normalized() AsyncPolicy {
	if c.JobTimeout < 0 {
		c.JobTimeout = 0
	}
	if c.RequestTimeout < 0 {
		c.RequestTimeout = 0
	}
	if c.MaxFailures < 0 {
		c.MaxFailures = 0
	}
	if c.MaxBackoff < 0 {
		c.MaxBackoff = 0
	}
	if !(c.Jitter >= 0) { // negative or NaN
		c.Jitter = 0
	}
	if c.Jitter > 1 {
		c.Jitter = 1
	}
	return c
}

// Guards for polling an async job. They are not settings. They are variables so that tests can shorten them.
var (
	asyncPollMinBackoff      = 5 * time.Second // the backoff after a failure starts at twice this value, or twice the PCE interval if that is longer
	asyncPollDefaultInterval = 5 * time.Second // used if the PCE sends no usable Retry-After header
	asyncPollMaxInterval     = time.Hour       // a longer Retry-After is cut to this value
)

// pollState is the state of a polling operation.
type pollState int

const (
	pollWaiting  pollState = iota // the job is not final and the last status request worked
	pollRetrying                  // the last status request failed in a way that can pass
	pollDone                      // final: the result is ready
	pollFailed                    // final: there will be no result
)

// pollEvent is the outcome of one status request, or of the time limit.
type pollEvent int

const (
	pollJobActive pollEvent = iota // the job is not final yet
	pollJobDone                    // the job is done and has a result
	pollJobFailed                  // the PCE ended the job without a result
	pollTransient                  // the status request failed in a way that can pass (408, 429, 5xx, network)
	pollPermanent                  // the status request failed in a way that will not pass (other 4xx)
	pollDeadline                   // JobTimeout is over
)

// pollMachine is the state machine of a polling operation.
//
//	waiting  --active-->    waiting
//	waiting  --transient--> retrying
//	retrying --active-->    waiting
//	retrying --transient--> retrying, or failed after maxFailures in a row
//	any      --done-->      done
//	any      --job failed, permanent, deadline--> failed
//
// done and failed are final.
type pollMachine struct {
	state       pollState
	failures    int // failed status requests in a row
	maxFailures int // give up at this number of failures in a row. Zero means never give up.
}

// apply moves the machine to its next state and returns it.
func (m *pollMachine) apply(ev pollEvent) pollState {
	if m.state == pollDone || m.state == pollFailed {
		return m.state
	}
	switch ev {
	case pollJobActive:
		m.state, m.failures = pollWaiting, 0
	case pollJobDone:
		m.state = pollDone
	case pollTransient:
		m.failures++
		m.state = pollRetrying
		if m.maxFailures > 0 && m.failures >= m.maxFailures {
			m.state = pollFailed
		}
	default: // pollJobFailed, pollPermanent, pollDeadline
		m.state = pollFailed
	}
	return m.state
}

// classifyAsyncPoll turns the answer to one job status request into an event.
// The second return value says why, for events that are not pollJobActive or pollJobDone.
func classifyAsyncPoll(api APIResponse, err error, job asyncResults) (pollEvent, string) {
	httpStatus := "http status code of " + strconv.Itoa(api.StatusCode)
	switch {
	case api.StatusCode == http.StatusRequestTimeout || isRetryableFailure(api, err): // 408, 429, 5xx, or no response at all
		if api.StatusCode == 0 {
			return pollTransient, err.Error()
		}
		return pollTransient, httpStatus
	case api.StatusCode < 200 || api.StatusCode > 299:
		return pollPermanent, httpStatus
	case err != nil: // the body could not be read or is not JSON
		return pollTransient, err.Error()
	case job.Status == "done" && job.Result.Href != "":
		return pollJobDone, ""
	case job.Status == "done":
		return pollJobFailed, "done without a result"
	case job.Status == "failed" || job.Status == "canceled":
		if job.Result.Message != "" {
			return pollJobFailed, job.Status + ": " + job.Result.Message
		}
		return pollJobFailed, job.Status
	case job.Status == "":
		return pollTransient, "no job status in the response"
	default: // pending, running, error_occurred, retrying, or a status this client does not know
		return pollJobActive, ""
	}
}

// pollWait returns how long to wait before the next status request.
// base is the interval the PCE asked for. failures is the number of failed status requests in a row.
// rnd is a random number in [0,1).
//
// With no failures the wait is base. With failures it starts from base, or from asyncPollMinBackoff if that is longer,
// and doubles for each failure up to policy.MaxBackoff. A MaxBackoff below the start value does not shorten the wait.
// Up to policy.Jitter of the wait is then added. The wait is never shorter than base.
// policy must be normalized.
func pollWait(policy AsyncPolicy, base time.Duration, failures int, rnd float64) time.Duration {
	wait := base
	if failures > 0 {
		if wait < asyncPollMinBackoff {
			wait = asyncPollMinBackoff
		}
		limit := policy.MaxBackoff
		if limit < wait {
			limit = wait
		}
		for i := 0; i < failures && wait < limit; i++ {
			if wait > limit/2 { // also keeps the doubling from overflowing
				wait = limit
				break
			}
			wait *= 2
		}
	}
	// The sum must not overflow, also for the largest wait
	jitter := rnd * policy.Jitter * float64(wait)
	if jitter >= float64(math.MaxInt64-wait) {
		return math.MaxInt64
	}
	return wait + time.Duration(jitter)
}

// asyncPollInterval returns the time between status requests from the Retry-After header of the 202 response.
func asyncPollInterval(retryAfter string) time.Duration {
	// For a number that is too large, ParseInt returns the largest int64 and a range error
	seconds, err := strconv.ParseInt(retryAfter, 10, 64)
	if (err != nil && !errors.Is(err, strconv.ErrRange)) || seconds < 0 {
		return asyncPollDefaultInterval
	}
	if seconds >= int64(asyncPollMaxInterval/time.Second) {
		return asyncPollMaxInterval
	}
	return time.Duration(seconds) * time.Second
}

// pollRand is the random source for the jitter. The global source of math/rand is not seeded before Go 1.20.
var pollRand = struct {
	sync.Mutex
	r *rand.Rand
}{r: rand.New(rand.NewSource(time.Now().UnixNano()))}

func pollRandFloat() float64 {
	pollRand.Lock()
	defer pollRand.Unlock()
	return pollRand.r.Float64()
}

// asyncError says that an async job did not produce a result. httpReq does not send the request again for it.
type asyncError struct {
	msg string
}

func (e *asyncError) Error() string {
	return e.msg
}

// asyncWait polls an async job until it is final. accepted is the 202 response that started the job.
// It returns the job when the result is ready. In all other cases it returns an error and the response of the last status request.
func (p *PCE) asyncWait(client *http.Client, baseURL string, accepted *http.Response, targetResource string) (asyncResults, APIResponse, error) {
	jobHref := accepted.Header.Get("Location")
	if jobHref == "" {
		return asyncResults{}, APIResponse{}, &asyncError{msg: "async request for " + targetResource + " was accepted without a Location header"}
	}

	// The PCE says how long to wait between status requests
	base := asyncPollInterval(accepted.Header.Get("Retry-After"))
	policy := AsyncPolling.normalized()
	limit := policy.JobTimeout
	verboseLogf("asyncWait - job %s for %s - poll interval %s - policy %+v", jobHref, targetResource, base, policy)

	machine := pollMachine{maxFailures: policy.MaxFailures}
	var job asyncResults
	var api APIResponse
	lastStatus := "unknown"
	start := time.Now()

	for attempt := 1; ; attempt++ {
		wait := pollWait(policy, base, machine.failures, pollRandFloat())

		// With a time limit, the wait is cut so that the last status request starts when the limit is reached.
		event, reason := pollDeadline, ""
		remaining := limit - time.Since(start)
		if limit <= 0 || remaining > 0 {
			if limit > 0 && wait > remaining {
				wait = remaining
			}
			verboseLogf("asyncWait - job %s - status request %d in %s", jobHref, attempt, wait)
			time.Sleep(wait)
			var err error
			job, api, err = p.asyncPoll(client, baseURL+jobHref, policy.RequestTimeout)
			event, reason = classifyAsyncPoll(api, err, job)
			if job.Status != "" {
				lastStatus = job.Status
			}
		}

		switch machine.apply(event) {
		case pollDone:
			verboseLogf("asyncWait - job %s done after %d status requests", jobHref, attempt)
			return job, api, nil
		case pollFailed:
			msg := "async job " + jobHref + " "
			switch event {
			case pollJobFailed:
				msg += reason
			case pollPermanent:
				msg += "status request returned " + reason
			case pollDeadline:
				msg += fmt.Sprintf("not done after %s (JobTimeout, ILLUMIOAPI_ASYNC_TIMEOUT) - last job status: %s", limit, lastStatus)
			default:
				msg += fmt.Sprintf("%d status requests in a row failed - last error: %s - last job status: %s", machine.failures, reason, lastStatus)
			}
			verboseLogf("asyncWait - %s", msg)
			return job, api, &asyncError{msg: msg}
		case pollRetrying:
			verboseLogf("asyncWait - job %s - status request %d failed (%s) - %d in a row", jobHref, attempt, reason, machine.failures)
		}
	}
}

// asyncPoll makes one job status request. A timeout of zero means no time limit.
func (p *PCE) asyncPoll(client *http.Client, url string, timeout time.Duration) (job asyncResults, api APIResponse, err error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return job, api, err
	}
	req.SetBasicAuth(p.User, p.Key)
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return job, api, err
	}
	defer resp.Body.Close()
	verboseLogf("asyncPoll - http status code: %d", resp.StatusCode)

	data, err := io.ReadAll(resp.Body)
	api = APIResponse{RespBody: string(data), StatusCode: resp.StatusCode, Header: resp.Header, Request: resp.Request, RequestID: resp.Header.Get("X-Request-Id")}
	if err != nil {
		return job, api, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		err = json.Unmarshal(data, &job)
	}
	return job, api, err
}

// isAsyncError reports if err says that an async job did not produce a result.
func isAsyncError(err error) bool {
	var asyncErr *asyncError
	return errors.As(err, &asyncErr)
}
