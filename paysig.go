// Package paysig implements PaySig's server-side checkout and webhook protocol.
package paysig

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var idPattern = regexp.MustCompile(`(?i)^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$`)
var amountPattern = regexp.MustCompile(`^\d{1,8}(?:\.\d{1,2})?$`)
var keyPattern = regexp.MustCompile(`^ps_pk_[a-f0-9]{48}$`)
var urlPattern = regexp.MustCompile(`^https://checkout\.paysig\.io/c/[a-f0-9]{64}$`)

func USD(value string) (string, error) {
	if !amountPattern.MatchString(value) {
		return "", errors.New("use a positive USD decimal string with at most two decimals")
	}
	parts := strings.SplitN(value, ".", 2)
	whole, _ := strconv.ParseInt(parts[0], 10, 64)
	fraction := "00"
	if len(parts) == 2 {
		fraction = parts[1] + strings.Repeat("0", 2-len(parts[1]))
	}
	f, _ := strconv.ParseInt(fraction, 10, 64)
	cents := whole*100 + f
	if cents <= 0 || cents > 1000000000 {
		return "", errors.New("USD amount must be between 0.01 and 10000000.00")
	}
	return fmt.Sprintf("%d.%02d", cents/100, cents%100), nil
}
func SignRequest(secret, timestamp, nonce, method, path string, rawBody []byte, idempotency string) string {
	hash := sha256.Sum256(rawBody)
	message := strings.Join([]string{timestamp, nonce, strings.ToUpper(method), path, hex.EncodeToString(hash[:]), idempotency}, "\n")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

type Checkout struct {
	ID             string `json:"id"`
	URL            string `json:"checkout_url"`
	AmountUSD      string `json:"amount_usd"`
	OrderAmountUSD string `json:"order_amount_usd"`
	CustomerFeeUSD string `json:"customer_fee_usd"`
	OrderReference string `json:"order_reference"`
	Status         string `json:"status"`
	InvoiceID      string `json:"invoiceId"`
	Network        string `json:"network"`
	AssetID        string `json:"assetId"`
	CryptoAmount   string `json:"cryptoAmount"`
}
type Event struct {
	ID          string                     `json:"id"`
	Type        string                     `json:"type"`
	ProjectID   string                     `json:"projectId"`
	CreatedAt   string                     `json:"createdAt"`
	Data        map[string]json.RawMessage `json:"data"`
	Environment string                     `json:"environment"`
	LiveMode    *bool                      `json:"livemode"`
}

func VerifyWebhook(raw []byte, headers http.Header, secret, projectID string, now time.Time) (Event, error) {
	var e Event
	ts := headers.Get("PaySig-Timestamp")
	sig := headers.Get("PaySig-Signature")
	seconds, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || len(ts) != 10 || len(secret) < 16 || len(raw) > 131072 || now.Unix()-seconds > 300 || seconds-now.Unix() > 300 || !regexp.MustCompile(`^v1=[a-f0-9]{64}$`).MatchString(sig) {
		return e, errors.New("invalid webhook authentication")
	}
	actual, err := hex.DecodeString(sig[3:])
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(raw)
	if err != nil || subtle.ConstantTimeCompare(actual, mac.Sum(nil)) != 1 {
		return e, errors.New("invalid webhook signature")
	}
	if json.Unmarshal(raw, &e) != nil || !idPattern.MatchString(projectID) || e.ID == "" || e.ID != headers.Get("PaySig-Event-Id") || e.ProjectID != projectID || e.Type == "" || e.Data == nil || (e.LiveMode != nil && !*e.LiveMode) || (e.Environment != "" && e.Environment != "mainnet") {
		return e, errors.New("webhook identity mismatch")
	}
	return e, nil
}
func AssertPaidCheckout(c Checkout, id, reference, amount string) (string, error) {
	expected, err := USD(amount)
	if err != nil {
		return "", err
	}
	base := c.OrderAmountUSD
	if base == "" {
		base = c.AmountUSD
	}
	actual, err := USD(base)
	if err != nil || c.ID != id || c.OrderReference != reference || actual != expected {
		return "", errors.New("checkout identity or amount mismatch")
	}
	if c.Status == "paid_late" {
		return "review", nil
	}
	if c.Status != "paid" {
		return "", errors.New("payment is not fully confirmed")
	}
	return "paid", nil
}

type Client struct {
	key    string
	secret string
	http   *http.Client
}

func New(apiKey, apiSecret string, transport http.RoundTripper) (*Client, error) {
	if !keyPattern.MatchString(apiKey) || len(apiSecret) < 16 {
		return nil, errors.New("configure project credentials")
	}
	return &Client{apiKey, apiSecret, &http.Client{Transport: transport, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) request(ctx context.Context, method, path string, payload any, idempotency string) (Checkout, error) {
	var result Checkout
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			return result, err
		}
	}
	nonceBytes := make([]byte, 16)
	if _, err = rand.Read(nonceBytes); err != nil {
		return result, err
	}
	nonce := hex.EncodeToString(nonceBytes)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, method, "https://paysig.io"+path, bytes.NewReader(body))
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("PaySig-Key", c.key)
	req.Header.Set("PaySig-Timestamp", ts)
	req.Header.Set("PaySig-Nonce", nonce)
	req.Header.Set("PaySig-Signature", SignRequest(c.secret, ts, nonce, method, path, body, idempotency))
	req.Header.Set("Idempotency-Key", idempotency)
	response, err := c.http.Do(req)
	if err != nil {
		return result, errors.New("PaySig connection failed; retry the same order")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return result, fmt.Errorf("PaySig request failed (HTTP %d); retry the same order", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 262145))
	if err != nil || len(raw) > 262144 {
		return result, errors.New("invalid or oversized PaySig response")
	}
	if err = json.Unmarshal(raw, &result); err != nil {
		return result, errors.New("invalid PaySig response")
	}
	return result, nil
}
func (c *Client) CreateCheckout(ctx context.Context, amount, reference, idempotency string) (Checkout, error) {
	var empty Checkout
	usd, err := USD(amount)
	if err != nil {
		return empty, err
	}
	if len(reference) > 100 || !regexp.MustCompile(`^[!-~]{1,100}$`).MatchString(idempotency) {
		return empty, errors.New("use an order reference and stable Idempotency-Key up to 100 characters")
	}
	payload := struct {
		Amount    string `json:"amount_usd"`
		Reference string `json:"order_reference"`
	}{usd, reference}
	result, err := c.request(ctx, "POST", "/api/v2/checkouts", payload, idempotency)
	if err != nil {
		return empty, err
	}
	base := result.OrderAmountUSD
	if base == "" {
		base = result.AmountUSD
	}
	actual, err := USD(base)
	if err != nil || !idPattern.MatchString(result.ID) || !urlPattern.MatchString(result.URL) || result.OrderReference != reference || actual != usd {
		return empty, errors.New("created checkout does not match the order")
	}
	return result, nil
}
func (c *Client) GetCheckout(ctx context.Context, id string) (Checkout, error) {
	if !idPattern.MatchString(id) {
		return Checkout{}, errors.New("invalid checkout ID")
	}
	return c.request(ctx, "GET", "/api/v2/checkouts/"+id, nil, "")
}
