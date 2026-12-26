package paysig

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestProtocolAndFlow(t *testing.T) {
	raw, err := os.ReadFile("testdata/protocol-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	v := map[string]json.RawMessage{}
	json.Unmarshal(raw, &v)
	str := func(k string) string { var s string; json.Unmarshal(v[k], &s); return s }
	if SignRequest(str("secret"), str("ts"), str("nonce"), "POST", "/api/v2/checkouts", []byte(str("body")), str("idem")) != str("apiSignature") {
		t.Fatal("backend signature mismatch")
	}
	h := http.Header{}
	h.Set("PaySig-Timestamp", str("ts"))
	h.Set("PaySig-Signature", str("webhookSignature"))
	var e Event
	json.Unmarshal(v["event"], &e)
	h.Set("PaySig-Event-Id", e.ID)
	now, _ := time.Parse(time.RFC3339, e.CreatedAt)
	if _, err = VerifyWebhook([]byte(str("raw")), h, str("hook"), str("project"), now); err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyWebhook([]byte(str("raw")+" "), h, str("hook"), str("project"), now); err == nil {
		t.Fatal("tamper accepted")
	}
	if _, err = VerifyWebhook([]byte(str("raw")), h, str("hook"), str("project"), now.Add(301*time.Second)); err == nil {
		t.Fatal("stale accepted")
	}
	if _, err = VerifyWebhook([]byte(str("raw")), h, str("hook"), str("checkout"), now); err == nil {
		t.Fatal("wrong project accepted")
	}
	c := Checkout{ID: str("checkout"), URL: "https://checkout.paysig.io/c/" + strings.Repeat("a", 64), AmountUSD: "25.00", OrderReference: "test-1", Status: "paid"}
	calls := 0
	nonces := []string{}
	client, _ := New(str("key"), str("secret"), roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("PaySig-Signature") != SignRequest(str("secret"), r.Header.Get("PaySig-Timestamp"), r.Header.Get("PaySig-Nonce"), r.Method, r.URL.Path, body, r.Header.Get("Idempotency-Key")) {
			t.Fatal("HTTP signing mismatch")
		}
		nonces = append(nonces, r.Header.Get("PaySig-Nonce"))
		if r.Method == "POST" && string(body) != `{"amount_usd":"25.00","order_reference":"test-1"}` {
			t.Fatal("USD-only body mismatch")
		}
		data, _ := json.Marshal(c)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data))), Header: http.Header{}}, nil
	}))
	for i := 0; i < 2; i++ {
		if _, err = client.CreateCheckout(context.Background(), "25", "test-1", "order-1"); err != nil {
			t.Fatal(err)
		}
	}
	if nonces[0] == nonces[1] {
		t.Fatal("nonce reused")
	}
	if _, err = client.GetCheckout(context.Background(), c.ID); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatal(calls)
	}
	if state, err := AssertPaidCheckout(c, c.ID, "test-1", "25"); state != "paid" || err != nil {
		t.Fatal(err)
	}
	c.Status = "paid_late"
	if state, _ := AssertPaidCheckout(c, c.ID, "test-1", "25"); state != "review" {
		t.Fatal("late fulfilment")
	}
	c.Status = "partially_paid"
	if _, err = AssertPaidCheckout(c, c.ID, "test-1", "25"); err == nil {
		t.Fatal("partial fulfilment")
	}
	for _, amount := range []string{"0", "-1", "1.001", "10000000.01"} {
		if _, err = USD(amount); err == nil {
			t.Fatal("invalid USD accepted")
		}
	}
	redirects := 0
	blocked, _ := New(str("key"), str("secret"), roundTrip(func(r *http.Request) (*http.Response, error) {
		redirects++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://evil.example/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	}))
	if _, err = blocked.GetCheckout(context.Background(), c.ID); err == nil || redirects != 1 {
		t.Fatal("redirect followed")
	}
}
