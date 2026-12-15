package waf

import (
	"strings"
	"testing"
)

// Each reported broken implementation fails in the stage that introduces its rule.
func TestGraderRejectsFeedbackGaps(t *testing.T) {
	for _, check := range []struct {
		name         string
		stage        int
		scenario     string
		replacements []string
		failure      string
	}{
		// An oversized request cannot require the withheld final byte.
		{name: "unbounded request read", stage: 9, scenario: "oversized request rejects before the withheld tail",
			replacements: []string{`if inspection and length > inspection["max_body_bytes"]:`, "if inspection and length > inspection[\"max_body_bytes\"]:\n                self.rfile.read(length)"},
			failure:      "expected HTTP 413, request failed:"},
		// Origin cookies must not escape through a response denial.
		{name: "cookie on response denial", stage: 10, scenario: "nested response JSON strings are inspected",
			replacements: []string{`self.send_header("Content-Type", "application/json")`, "self.send_header(\"Content-Type\", \"application/json\")\n            self.send_header(\"Set-Cookie\", \"first=1\")"},
			failure:      "origin header Set-Cookie escaped in denial"},
		// Decoded strings must be inspected inside nested response arrays.
		{name: "top-level response strings only", stage: 10, scenario: "nested response JSON strings are inspected",
			replacements: []string{`return [text for item in value for text in strings(item)]`, `return [item for item in value if isinstance(item, str)]`},
			failure:      "expected HTTP 403, got 200"},
		// A route replaces the default heuristic medium threshold.
		{name: "default heuristic medium on route", stage: 8, scenario: "route heuristic medium overrides the default",
			replacements: []string{"thresholds = route\n                        break", "thresholds = dict(route, heuristic_medium=decisions[\"default\"][\"heuristic_medium\"])\n                        break"},
			failure:      "expected HTTP 200, got 403"},
		// Client metadata must stay off detector requests.
		{name: "client header on detector request", stage: 7, scenario: "classifier protocol and inclusive cutoff",
			replacements: []string{`{"Content-Type": "application/json"}`, `{"Content-Type": "application/json", "X-Client-Tag": "a"}`},
			failure:      "detector request header X-Client-Tag: expected absent"},
		// Origin diagnostic headers are stripped from application errors too.
		{name: "origin match on HTTP 400", stage: 3, scenario: "origin errors are relayed",
			replacements: []string{`if key.lower() not in excluded and not key.lower().startswith("x-waf-"):`, `if key.lower() not in excluded and (not key.lower().startswith("x-waf-") or (response.status == 400 and key.lower() == "x-waf-match")):`},
			failure:      "reserved origin header X-WAF-Match escaped"},
		// The fixed request list removes Connection independently of its tokens.
		{name: "request Connection forwarded", stage: 3, scenario: "proxy preserves JSON escapes",
			replacements: []string{`excluded = HOP_HEADERS | {name.strip().lower() for name in ",".join(self.headers.get_all("Connection", [])).split(",")}`, `excluded = (HOP_HEADERS - {"connection"}) | {name.strip().lower() for name in ",".join(self.headers.get_all("Connection", [])).split(",")}`},
			failure:      "forwarded request Connection nomination escaped"},
		// The fixed response list removes Keep-Alive without a nomination.
		{name: "response Keep-Alive forwarded", stage: 3, scenario: "proxy preserves JSON escapes",
			replacements: []string{`excluded = HOP_HEADERS | {name.strip().lower() for name in ",".join(response.headers.get_all("Connection", [])).split(",")}`, `excluded = (HOP_HEADERS - {"keep-alive"}) | {name.strip().lower() for name in ",".join(response.headers.get_all("Connection", [])).split(",")}`},
			failure:      "fixed hop-by-hop response header Keep-Alive escaped"},
		// Every repeated request Connection field contributes nominations.
		{name: "first request Connection only", stage: 3, scenario: "proxy preserves JSON escapes",
			replacements: []string{`self.headers.get_all("Connection", [])`, `self.headers.get_all("Connection", [])[:1]`},
			failure:      "forwarded request header X-Client-Hop: expected absent"},
		// A response Connection field can nominate several header names.
		{name: "unsplit response Connection", stage: 3, scenario: "proxy preserves JSON escapes",
			replacements: []string{`",".join(response.headers.get_all("Connection", [])).split(",")`, `[",".join(response.headers.get_all("Connection", []))]`},
			failure:      "hop header escaped"},
		// Complete HTTP 500 responses retain their application status.
		{name: "HTTP 500 changed to 502", stage: 2, scenario: "complete origin HTTP 500 is relayed",
			replacements: []string{`self.send_response(response.status)`, `self.send_response(502 if response.status == 500 else response.status)`},
			failure:      "expected HTTP 500, got 502"},
		// Decoding a JSON escape before forwarding changes the request bytes.
		{name: "JSON escape rewritten", stage: 2, scenario: "proxy preserves JSON escapes",
			replacements: []string{`connection.putheader("Content-Length", str(len(body)))`, "body = body.replace(b\"\\\\u0061\", b\"a\")\n                connection.putheader(\"Content-Length\", str(len(body)))"},
			failure:      "forwarded request body:"},
		// Health handlers do not contact a reachable origin.
		{name: "health contacts origin", stage: 1, scenario: "health does not contact a reachable origin",
			replacements: []string{`if self.command == "GET" and self.path == "/health":`, "if self.command == \"GET\" and self.path == \"/health\":\n                upstream = http.client.HTTPConnection(origin.hostname, origin.port, timeout=1)\n                upstream.request(\"GET\", \"/health\")\n                upstream.getresponse().read()\n                upstream.close()"},
			failure:      "expected 0 origin requests, got 1"},
		// ML matches honor log mode in the ML stage itself.
		{name: "ML blocks in log mode", stage: 7, scenario: "ML match in log mode forwards unchanged",
			replacements: []string{`if policy.get("mode", "block") == "block":`, `if policy.get("mode", "block") == "block" or match == "ml_score":`},
			failure:      "expected HTTP 200, got 403"},
		// Every forwarded request adds a Via entry.
		{name: "missing Via", stage: 2, scenario: "proxy preserves JSON escapes",
			replacements: []string{`connection.putheader("Via", self.request_version.removeprefix("HTTP/") + " course-waf")`, `pass`},
			failure:      "forwarded request Via:"},
		// Adding Via must preserve the existing forwarding chain.
		{name: "overwritten Via", stage: 2, scenario: "proxy appends Via",
			replacements: []string{`key.lower() != "host"`, `key.lower() not in {"host", "via"}`},
			failure:      "forwarded request Via:"},
		// HTTP 204 forbids Content-Length even when the value is zero.
		{name: "Content-Length on 204", stage: 2, scenario: "HTTP 204 omits Content-Length",
			replacements: []string{`if response.status not in (204, 304):`, `if response.status != 304:`},
			failure:      "HTTP 204 must omit Content-Length"},
		// HTTP 304 cannot claim an unknown representation has zero length.
		{name: "zero Content-Length on 304", stage: 2, scenario: "HTTP 304 omits unknown representation length",
			replacements: []string{`if response.status not in (204, 304):`, `if response.status != 204:`},
			failure:      "HTTP 304 Content-Length:"},
	} {
		t.Run(check.name, func(t *testing.T) {
			// Arrange
			var selected *scenario
			for _, candidate := range stageScenarios(check.stage) {
				if candidate.Name == check.scenario {
					selected = &candidate
					break
				}
			}
			if selected == nil {
				t.Fatalf("stage %d is missing scenario %q", check.stage, check.scenario)
			}
			launch := mutatedReference(t, check.replacements...)
			// Act
			err := runScenario(*selected, launch, t.Logf)
			// Assert
			if err == nil || !strings.Contains(err.Error(), check.failure) {
				t.Fatalf("expected rejection containing %q, got %v", check.failure, err)
			}
		})
	}
}

// Case-equivalent JSON media types are accepted on detector calls and denials.
func TestGraderAcceptsCaseEquivalentJSONMediaTypes(t *testing.T) {
	for _, check := range []struct {
		name             string
		stage            int
		old, replacement string
	}{
		{"denial", 4, `self.send_header("Content-Type", "application/json")`, `self.send_header("Content-Type", "Application/JSON")`},
		{"detector", 7, `{"Content-Type": "application/json"}`, `{"Content-Type": "Application/JSON"}`},
	} {
		t.Run(check.name, func(t *testing.T) {
			// Arrange
			launch := mutatedReference(t, check.old, check.replacement)
			// Act
			err := verify(check.stage, launch, t.Logf)
			// Assert
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
