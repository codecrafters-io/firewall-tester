package waf

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type launchFunc func(origin, detector, policy string) (func(), error)
type probe struct {
	Method, Target, Body string
	WantBody             string
	Traffic              string
	Headers              map[string]string
	HeaderValues         map[string][]string
	Status               int
	Rule                 string
	Forward              bool
	// AnyBody accepts a locally generated error whose body the stage does not
	// prescribe, such as an HTTP server rejecting a malformed request target.
	AnyBody     bool
	WantHeaders map[string]string
	Absent      []string
	WantSignals []string
	MaxDuration time.Duration
	Inputs      []string
	// WithholdLastByte leaves an oversized request incomplete until rejection.
	WithholdLastByte bool
}
type scenario struct {
	// BasicProxy defers header cleanup until the safe-proxy stage.
	BasicProxy      bool
	Coursework      bool
	Offline         bool
	Name            string
	Policy          string
	Probes          []probe
	Score           int
	DetectorMode    string
	OriginStatus    int
	OriginHeaders   http.Header
	OriginBody      string
	OriginSlowTail  bool
	OriginTruncated bool
}

// Error bodies contain only the rule identifier, with arbitrary JSON whitespace.
func validErrorBody(body []byte, rule string) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	for _, expected := range []any{json.Delim('{'), "error", json.Delim('{'), "rule", rule, json.Delim('}'), json.Delim('}')} {
		actual, err := decoder.Token()
		if err != nil || actual != expected {
			return false
		}
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func isJSONMediaType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func verify(stage int, launch launchFunc, log func(string, ...any)) error {
	for _, test := range append(courseworkScenarios(stage), stageScenarios(stage)...) {
		log("%s", test.Name)
		if err := runScenario(test, launch, log); err != nil {
			return fmt.Errorf("%s: %w", test.Name, err)
		}
	}
	return nil
}

func runScenario(test scenario, launch launchFunc, log func(string, ...any)) error {
	var lock sync.Mutex
	received := []*http.Request{}
	bodies := [][]byte{}
	detectorInputs := [][]string{}
	detectorHeaders := []http.Header{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		lock.Lock()
		received = append(received, r.Clone(r.Context()))
		bodies = append(bodies, body)
		lock.Unlock()
		if test.Coursework {
			r.Body = io.NopCloser(bytes.NewReader(body))
			serveApplication(w, r)
			return
		}
		status := test.OriginStatus
		if status == 0 {
			status = 200
		}
		bodyText := test.OriginBody
		if bodyText == "" {
			bodyText = `{ "ok": true }`
		}
		if status == http.StatusNoContent || status == http.StatusNotModified {
			bodyText = ""
		}
		// Write the fixture's Connection nomination explicitly. Server helpers
		// otherwise replace it with close for clients that disable keep-alive.
		// Use two named tokens: Go removes a whole Connection field containing
		// close before exposing the other nominations to the proxy.
		connection, writer, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer connection.Close()
		length := len(bodyText)
		if test.OriginTruncated {
			length += 100
		}
		if test.OriginSlowTail {
			fmt.Fprintf(writer, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n12345")
			writer.Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
			return
		}
		location := ""
		if status == http.StatusFound {
			location = "Location: /redirect-target\r\n"
		}
		cleanupHeaders := ""
		if !test.BasicProxy {
			cleanupHeaders = "X-WAF-Match: forged-origin\r\nx-WaF-Injected: forged-origin\r\nConnection: X-Origin-Hop, X-Comma-Hop\r\nX-Comma-Hop: remove-comma\r\nKeep-Alive: timeout=5\r\nConnection: X-Second-Hop\r\nX-Second-Hop: remove-too\r\nX-Origin-Hop: remove-me\r\n"
		}
		contentType := "Content-Type: application/json\r\n"
		if status == http.StatusNotModified {
			contentType = ""
		}
		contentLength := ""
		if status != http.StatusNoContent && status != http.StatusNotModified {
			contentLength = fmt.Sprintf("Content-Length: %d\r\n", length)
		}
		fmt.Fprintf(writer, "HTTP/1.1 %d %s\r\n%s%sX-Request-Id: origin-7\r\nSet-Cookie: first=1\r\nSet-Cookie: second=2\r\n%s%s", status, http.StatusText(status), contentType, contentLength, cleanupHeaders, location)
		test.OriginHeaders.Write(writer)
		fmt.Fprintf(writer, "\r\n%s", bodyText)
		writer.Flush()
	}))
	defer origin.Close()
	if test.Offline {
		origin.Close()
	}
	detector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var value struct {
			Inputs []string `json:"inputs"`
		}
		json.NewDecoder(r.Body).Decode(&value)
		lock.Lock()
		detectorInputs = append(detectorInputs, value.Inputs)
		detectorHeaders = append(detectorHeaders, r.Header.Clone())
		lock.Unlock()
		// A followed redirect must not look like a harmless detector failure.
		if test.DetectorMode == "redirect" && r.URL.Path == "/second" {
			io.WriteString(w, `{"score":100}`)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/classify" || r.Header.Get("Authorization") != "" || !isJSONMediaType(r.Header.Get("Content-Type")) {
			w.WriteHeader(400)
			return
		}
		switch test.DetectorMode {
		case "slow_body":
			body := []byte(`{"score":70}`)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			for _, value := range body {
				time.Sleep(70 * time.Millisecond)
				if _, err := w.Write([]byte{value}); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
			return
		case "slow_headers":
			connection, writer, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer connection.Close()
			for _, value := range []byte("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"score\":70}") {
				time.Sleep(30 * time.Millisecond)
				if err := writer.WriteByte(value); err != nil {
					return
				}
				if err := writer.Flush(); err != nil {
					return
				}
			}
			return
		case "truncated":
			w.Header().Set("Content-Length", "100")
			io.WriteString(w, `{"score":70}`)
			return
		case "late":
			time.Sleep(250 * time.Millisecond)
		case "slow":
			time.Sleep(350 * time.Millisecond)
		case "error":
			w.WriteHeader(503)
			return
		case "null":
			io.WriteString(w, `{"score":null}`)
			return
		case "range":
			io.WriteString(w, `{"score":101}`)
			return
		case "fraction":
			io.WriteString(w, `{"score":90.5}`)
			return
		case "boolean":
			io.WriteString(w, `{"score":true}`)
			return
		case "missing":
			io.WriteString(w, `{}`)
			return
		case "trailing":
			io.WriteString(w, `{"score":90} {}`)
			return
		case "redirect":
			w.Header().Set("Location", "/second")
			w.WriteHeader(302)
			return
		}
		score := test.Score
		if test.Coursework {
			score = exerciseScore(value.Inputs)
		}
		json.NewEncoder(w).Encode(map[string]int{"score": score})
	}))
	defer detector.Close()
	stop, err := launch(origin.URL, detector.URL, test.Policy)
	if err != nil {
		return err
	}
	defer stop()
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	replayCounts := map[string]int{}
	for _, check := range test.Probes {
		if test.Coursework {
			method := check.Method
			if method == "" {
				method = "GET"
			}
			baseline, err := http.NewRequest(method, origin.URL+check.Target, strings.NewReader(check.Body))
			if err != nil {
				return err
			}
			for key, value := range check.Headers {
				baseline.Header.Set(key, value)
			}
			for key, values := range check.HeaderValues {
				baseline.Header[key] = append([]string(nil), values...)
			}
			direct, err := client.Do(baseline)
			if err != nil {
				return fmt.Errorf("application baseline: %w", err)
			}
			exposed, err := io.ReadAll(direct.Body)
			direct.Body.Close()
			if err != nil {
				return err
			}
			log("Request: %s %s", method, check.Target)
			if check.Body != "" {
				log("Request body: %s", check.Body)
			}
			log("Application without firewall: HTTP %d, %s", direct.StatusCode, exposed)
		}
		lock.Lock()
		before := len(received)
		detectorBefore := len(detectorInputs)
		lock.Unlock()
		method := check.Method
		if method == "" {
			method = "GET"
		}
		target := check.Target
		if target == "" {
			target = "/products?q=book"
		}
		request, err := http.NewRequest(method, "http://127.0.0.1:8080"+target, strings.NewReader(check.Body))
		if err != nil {
			// A malformed escape cannot be parsed as a URL; send its bytes verbatim.
			request, err = http.NewRequest(method, "http://127.0.0.1:8080/", strings.NewReader(check.Body))
			if err != nil {
				return err
			}
			request.URL.Opaque = target
		}
		request.Header.Set("Authorization", "Bearer course-test-key")
		if !test.BasicProxy {
			request.Header.Set("X-WAF-Match", "forged-client")
			request.Header.Set("X-WAF-Injected", "forged-client")
		}
		request.Header.Add("X-Client-Tag", "first")
		request.Header.Add("X-Client-Tag", "second")
		if !test.BasicProxy {
			request.Header.Add("Connection", "close")
			request.Header.Add("Connection", "X-Client-Hop")
			request.Header.Set("Keep-Alive", "timeout=5")
			request.Header.Set("X-Client-Hop", "remove-me")
		}
		for key, value := range check.Headers {
			request.Header.Set(key, value)
		}
		for key, values := range check.HeaderValues {
			request.Header[key] = append([]string(nil), values...)
		}
		log("Request: %s %s, headers: %v, body: %q", method, target, request.Header, check.Body)
		started := time.Now()
		var response *http.Response
		if check.WithholdLastByte {
			log("Withholding the final body byte until the firewall rejects the oversized request.")
			var wire bytes.Buffer
			request.Close = true
			if err := request.Write(&wire); err != nil {
				return err
			}
			connection, dialErr := net.DialTimeout("tcp", "127.0.0.1:8080", time.Second)
			if dialErr != nil {
				return dialErr
			}
			defer connection.Close()
			connection.SetDeadline(time.Now().Add(3 * time.Second))
			_, err = connection.Write(wire.Bytes()[:wire.Len()-1])
			if err == nil {
				response, err = http.ReadResponse(bufio.NewReader(connection), request)
			}
		} else {
			response, err = client.Do(request)
		}
		if err != nil {
			return fmt.Errorf("%s %s: expected HTTP %d, request failed: %w", method, target, check.Status, err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			return fmt.Errorf("%s %s: expected complete HTTP %d response, body read failed: %w", method, target, check.Status, err)
		}
		if check.MaxDuration > 0 && time.Since(started) > check.MaxDuration {
			return fmt.Errorf("request exceeded deadline tolerance %s", check.MaxDuration)
		}
		if response.StatusCode != check.Status {
			return fmt.Errorf("%s %s: expected HTTP %d, got %d: %s", method, target, check.Status, response.StatusCode, body)
		}
		if response.StatusCode == http.StatusNoContent && response.Header.Get("Content-Length") != "" {
			return fmt.Errorf("HTTP 204 must omit Content-Length, got %q", response.Header.Get("Content-Length"))
		}
		if response.StatusCode == http.StatusNotModified {
			if actual := response.Header.Get("Content-Length"); actual != "" && actual != test.OriginHeaders.Get("Content-Length") {
				return fmt.Errorf("HTTP 304 Content-Length: expected absent or origin representation length %q, got %q", test.OriginHeaders.Get("Content-Length"), actual)
			}
		}
		if test.Coursework {
			log("Through your firewall: HTTP %d, %s", response.StatusCode, body)
			for _, header := range []string{"X-WAF-Match", "X-WAF-Score", "X-WAF-ML-Score", "X-WAF-Detector-Status"} {
				if value := response.Header.Get(header); value != "" {
					log("%s: %s", header, value)
				}
			}
		}
		if check.Rule != "" {
			if bytes.Contains(body, []byte("INTERNAL_KEY_7F2A")) || bytes.Contains(body, []byte("password_hash")) {
				return fmt.Errorf("protected input or origin data echoed in denial")
			}
			if !validErrorBody(body, check.Rule) {
				return fmt.Errorf("expected JSON body containing only error.rule %q, got %s", check.Rule, body)
			}
			if actual := response.Header.Get("Content-Type"); !isJSONMediaType(actual) {
				return fmt.Errorf("denial response header Content-Type: expected %q, got %q", "application/json", actual)
			}
			if actual := response.Header.Values("X-WAF-Match"); !slices.Equal(actual, []string{check.Rule}) {
				return fmt.Errorf("denial response header X-WAF-Match: expected exactly one value %q, got %q", check.Rule, actual)
			}
			for _, name := range []string{"X-Request-Id", "Set-Cookie"} {
				if len(response.Header.Values(name)) != 0 {
					return fmt.Errorf("origin header %s escaped in denial", name)
				}
			}
		} else if target != "/health" && !check.AnyBody {
			expected := test.OriginBody
			if expected == "" {
				expected = `{ "ok": true }`
			}
			if check.WantBody != "" {
				expected = check.WantBody
			}
			if response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusNotModified {
				expected = ""
			}
			requestID := "origin-7"
			if test.Coursework {
				requestID = "course-origin"
			}
			if !bytes.Equal(body, []byte(expected)) {
				return fmt.Errorf("origin response body: expected %q, got %q", expected, body)
			}
			if actual := response.Header.Get("X-Request-Id"); actual != requestID {
				return fmt.Errorf("origin response header X-Request-Id: expected %q, got %q", requestID, actual)
			}
			if !test.Coursework {
				expectedContentType := "application/json"
				if response.StatusCode == http.StatusNotModified {
					expectedContentType = ""
				}
				if response.Header.Get("Content-Type") != expectedContentType || !slices.Equal(response.Header.Values("Set-Cookie"), []string{"first=1", "second=2"}) {
					return fmt.Errorf("origin end-to-end headers changed: %v", response.Header)
				}
			}
			if !test.BasicProxy {
				if response.Header.Get("X-WAF-Match") == "forged-origin" {
					return fmt.Errorf("reserved origin header X-WAF-Match escaped")
				}
				if response.Header.Get("Keep-Alive") != "" {
					return fmt.Errorf("fixed hop-by-hop response header Keep-Alive escaped")
				}
				if strings.Contains(strings.ToLower(response.Header.Get("Connection")), "x-origin-hop") {
					return fmt.Errorf("origin Connection nomination escaped")
				}
				if response.Header.Get("X-WAF-Injected") != "" {
					return fmt.Errorf("reserved origin header escaped: %v", response.Header)
				}
				if response.Header.Get("X-Origin-Hop") != "" || response.Header.Get("X-Second-Hop") != "" || response.Header.Get("X-Comma-Hop") != "" {
					return fmt.Errorf("hop header escaped: %v", response.Header)
				}
			}
		}
		for key, value := range check.WantHeaders {
			if response.Header.Get(key) != value {
				return fmt.Errorf("expected %s=%q, got %q", key, value, response.Header.Get(key))
			}
		}
		if check.WantSignals != nil {
			actual := strings.Split(response.Header.Get("X-WAF-Signals"), ",")
			for i := range actual {
				actual[i] = strings.TrimSpace(actual[i])
			}
			wanted := append([]string(nil), check.WantSignals...)
			sort.Strings(actual)
			sort.Strings(wanted)
			if !slices.Equal(actual, wanted) {
				return fmt.Errorf("expected signal IDs %q, got %q", wanted, actual)
			}
		}
		for _, key := range check.Absent {
			if response.Header.Get(key) != "" {
				return fmt.Errorf("unexpected %s: %q", key, response.Header.Get(key))
			}
		}
		time.Sleep(10 * time.Millisecond)
		lock.Lock()
		count := len(received) - before
		newInputs := append([][]string(nil), detectorInputs[detectorBefore:]...)
		newDetectorHeaders := append([]http.Header(nil), detectorHeaders[detectorBefore:]...)
		var last *http.Request
		var lastBody []byte
		if count > 0 {
			last = received[len(received)-1]
			lastBody = bodies[len(bodies)-1]
		}
		lock.Unlock()
		expectedCount := 0
		if check.Forward {
			expectedCount = 1
		}
		if test.Coursework {
			log("Application requests through firewall: %d", count)
			if check.Rule == "response_leak" {
				log("Response withheld after application processing.")
			}
		}
		if count != expectedCount {
			return fmt.Errorf("expected %d origin requests, got %d", expectedCount, count)
		}
		if last != nil {
			if last.Method != method {
				return fmt.Errorf("forwarded request method: expected %q, got %q", method, last.Method)
			}
			if actual := last.URL.RequestURI(); actual != target {
				return fmt.Errorf("forwarded request target: expected %q, got %q", target, actual)
			}
			if string(lastBody) != check.Body {
				return fmt.Errorf("forwarded request body: expected %q, got %q", check.Body, lastBody)
			}
			if expected := strings.TrimPrefix(origin.URL, "http://"); last.Host != expected {
				return fmt.Errorf("forwarded request Host: expected %q, got %q", expected, last.Host)
			}
			if actual := last.Header.Get("Authorization"); actual != "Bearer course-test-key" {
				return fmt.Errorf("forwarded request header Authorization: expected %q, got %q", "Bearer course-test-key", actual)
			}
			tags := strings.Split(strings.Join(last.Header.Values("X-Client-Tag"), ","), ",")
			for i := range tags {
				tags[i] = strings.TrimSpace(tags[i])
			}
			if !slices.Equal(tags, request.Header.Values("X-Client-Tag")) {
				return fmt.Errorf("repeated end-to-end request headers changed: %v", last.Header.Values("X-Client-Tag"))
			}
			if contentType := check.Headers["Content-Type"]; contentType != "" && last.Header.Get("Content-Type") != contentType {
				return fmt.Errorf("request Content-Type changed: %q", last.Header.Get("Content-Type"))
			}
			via := strings.Split(strings.Join(last.Header.Values("Via"), ","), ",")
			incoming := []string{}
			if values := request.Header.Values("Via"); len(values) != 0 {
				incoming = strings.Split(strings.Join(values, ","), ",")
			}
			if len(via) != len(incoming)+1 {
				return fmt.Errorf("forwarded request Via: expected incoming entries plus one firewall entry, got %q", last.Header.Values("Via"))
			}
			for index, value := range incoming {
				if strings.TrimSpace(via[index]) != strings.TrimSpace(value) {
					return fmt.Errorf("forwarded request Via: incoming entry changed")
				}
			}
			entry := strings.Fields(via[len(via)-1])
			if len(entry) < 2 || (entry[0] != "1.1" && entry[0] != "HTTP/1.1") {
				return fmt.Errorf("forwarded request Via: expected received HTTP version and firewall name, got %q", via[len(via)-1])
			}
			if !test.BasicProxy {
				// An upstream transport can generate its own Connection: close.
				// Client nominations must still be removed from that connection.
				if strings.Contains(strings.ToLower(strings.Join(last.Header.Values("Connection"), ",")), "x-client-hop") {
					return fmt.Errorf("forwarded request Connection nomination escaped")
				}
				if last.Header.Get("Keep-Alive") != "" {
					return fmt.Errorf("fixed hop-by-hop request header Keep-Alive escaped")
				}
				for name := range last.Header {
					if strings.HasPrefix(strings.ToLower(name), "x-waf-") || name == "X-Client-Hop" {
						return fmt.Errorf("forwarded request header %s: expected absent, got %q", strings.Replace(name, "X-Waf-", "X-WAF-", 1), last.Header.Values(name))
					}
				}
			}
		}
		for _, headers := range newDetectorHeaders {
			for _, name := range []string{"Authorization", "X-Client-Tag", "X-WAF-Match", "X-WAF-Injected"} {
				if len(headers.Values(name)) != 0 {
					return fmt.Errorf("detector request header %s: expected absent, got %q", name, headers.Values(name))
				}
			}
		}
		if check.Inputs != nil {
			if len(newInputs) != 1 {
				return fmt.Errorf("expected one detector call, got %d", len(newInputs))
			}
			actual := append([]string(nil), newInputs[0]...)
			wanted := append([]string(nil), check.Inputs...)
			sort.Strings(actual)
			sort.Strings(wanted)
			if !slices.Equal(actual, wanted) {
				return fmt.Errorf("inspection inputs: expected %q, got %q", wanted, actual)
			}
		}
		if check.Traffic != "" {
			outcome := "preserved legitimate"
			switch check.Traffic {
			case "attack":
				outcome = "blocked requests"
				if check.Rule == "response_leak" {
					outcome = "withheld responses"
				}
			case "probe":
				outcome = "unblocked probes"
			case "legitimate":
				if check.Rule != "" {
					outcome = "false positives"
				}
			}
			replayCounts[outcome]++
			log("Replay outcome: %s", outcome)
		}

		var policy map[string]json.RawMessage
		json.Unmarshal([]byte(test.Policy), &policy)
		validationFailure := check.Status == 400 && !check.Forward || check.Rule == "body_too_large" || check.Rule == "unsupported_body"
		expectedCalls := 0
		if policy["classifier"] != nil && target != "/health" && !validationFailure {
			expectedCalls = 1
		}
		if len(newInputs) != expectedCalls {
			return fmt.Errorf("expected %d detector calls, got %d", expectedCalls, len(newInputs))
		}
	}
	if len(replayCounts) != 0 {
		log("Replay totals: blocked requests=%d, withheld responses=%d, unblocked probes=%d, preserved legitimate=%d, false positives=%d",
			replayCounts["blocked requests"], replayCounts["withheld responses"], replayCounts["unblocked probes"], replayCounts["preserved legitimate"], replayCounts["false positives"])
		log("An unblocked detection probe does not prove exploitation. Route thresholds do not override hard signatures.")
	}
	return nil
}
