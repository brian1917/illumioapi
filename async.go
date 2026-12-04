package illumioapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

// AsyncTimeout is the longest time to wait for an async job to finish. Zero means no limit.
// The last status request starts when this time is over, and can add up to one minute.
// It can be set with the ILLUMIOAPI_ASYNC_TIMEOUT environment variable, for example "30m".
// Set it before making requests: it is not safe to change while requests are in progress.
var AsyncTimeout time.Duration

func init() {
	if d, err := time.ParseDuration(os.Getenv("ILLUMIOAPI_ASYNC_TIMEOUT")); err == nil && d > 0 {
		AsyncTimeout = d
	}
}

// Limits for polling an async job. They are variables so that tests can shorten them.
var (
	asyncPollMaxFailures     = 7                // failed status requests in a row before giving up (about 4 to 5 minutes)
	asyncPollMinBackoff      = 5 * time.Second  // the backoff after a failure starts at twice this value, or twice the PCE interval if that is longer
	asyncPollMaxWait         = 60 * time.Second // upper limit of the backoff, before jitter
	asyncPollTimeout         = 60 * time.Second // time limit of one status request
	asyncPollDefaultInterval = 5 * time.Second  // used if the PCE sends no usable Retry-After header
	asyncPollMaxInterval     = time.Hour        // a longer Retry-After is cut to this value
)

// asyncPollJitter is the share of each wait that is added to it at random, so that clients started together drift apart.
const asyncPollJitter = 0.2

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
	pollDeadline                   // AsyncTimeout is over
)

// pollMachine is the state machine of a polling operation.
//
//	waiting  --active-->    waiting
//	waiting  --transient--> retrying
//	retrying --active-->    waiting
//	retrying --transient--> retrying, or failed after asyncPollMaxFailures in a row
//	any      --done-->      done
//	any      --job failed, permanent, deadline--> failed
//
// done and failed are final.
type pollMachine struct {
	state    pollState
	failures int // failed status requests in a row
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
		if m.failures >= asyncPollMaxFailures {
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
// With no failures the wait is base. With failures it doubles for each failure up to asyncPollMaxWait.
// Up to asyncPollJitter of the wait is then added. The wait is never shorter than base.
func pollWait(base time.Duration, failures int, rnd float64) time.Duration {
	wait := base
	if failures > 0 {
		if wait < asyncPollMinBackoff {
			wait = asyncPollMinBackoff
		}
		limit := asyncPollMaxWait
		if limit < wait {
			limit = wait
		}
		for i := 0; i < failures && wait < limit; i++ {
			wait *= 2
		}
		if wait > limit {
			wait = limit
		}
	}
	return wait + time.Duration(rnd*asyncPollJitter*float64(wait))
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
	limit := AsyncTimeout
	verboseLogf("asyncWait - job %s for %s - poll interval %s", jobHref, targetResource, base)

	var machine pollMachine
	var job asyncResults
	var api APIResponse
	lastStatus := "unknown"
	start := time.Now()

	for attempt := 1; ; attempt++ {
		wait := pollWait(base, machine.failures, pollRandFloat())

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
			job, api, err = p.asyncPoll(client, baseURL+jobHref, asyncPollTimeout)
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
				msg += fmt.Sprintf("not done after %s (AsyncTimeout) - last job status: %s", limit, lastStatus)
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

// asyncPoll makes one job status request.
func (p *PCE) asyncPoll(client *http.Client, url string, timeout time.Duration) (job asyncResults, api APIResponse, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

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
