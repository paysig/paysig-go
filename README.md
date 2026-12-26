# PaySig Go SDK

**Beta distribution:** Check the [official releases](https://github.com/paysig/paysig-go/releases) for the verified distribution channels and current registry status. Registry install commands below apply only after that version is confirmed published there. Source and attached local packages can be used while registry setup is pending.

Go 1.22+, no third-party dependencies. Suitable for net/http, Gin, Echo and Fiber server applications.

Install the explicit beta:

```sh
go get paysig.io/sdk/go@v0.2.0-beta.1
```

```go

import (

    "context"

    "os"

    paysig "paysig.io/sdk/go"

)

// Inside your server handler/service:

api, err := paysig.New(os.Getenv("PAYSIG_API_KEY"), os.Getenv("PAYSIG_API_SECRET"), nil)

if err != nil { /* handle configuration error */ }

checkout, err := api.CreateCheckout(context.Background(), "25.00", "ORDER-1001", "checkout-order-1001")

// Handle err; save checkout.ID with the order before redirecting to checkout.URL.

```

For webhooks, bound the body with http.MaxBytesReader, keep the original bytes and call VerifyWebhook(raw,r.Header,webhookSecret,projectID,time.Now()). Fetch api.GetCheckout(ctx,savedID), then AssertPaidCheckout(checkout,savedID,savedReference,savedUSD). Never disable the default HTTPS transport. A custom RoundTripper is for tests or a trusted server transport only.

## Payment rules

This is a server-side beta SDK. API secrets and webhook secrets stay on your server. Do not embed them in browser JavaScript, Android/iOS applications, public repositories or checkout URLs. No recovery phrase or private key is used.

- Use the USD total calculated from your trusted order database, as a string with at most two decimal places. Supported range: $0.01–$10,000,000. No FX conversion or floating-point crypto amounts.

- Create a stable Idempotency-Key per order; persist it BEFORE sending. Retry the exact same order/body with that key. A new request gets a fresh nonce automatically. The SDK does not automatically retry or maintain your order database.

- Persist the returned checkout ID with the order before redirecting the customer to checkout_url. Do not send a token, chain or receiving address when creating a USD checkout; the customer chooses an enabled combined method on PaySig checkout.

- Verify webhooks using the exact raw request bytes, before JSON parsing. Supply the separate webhook signing secret, expected project ID, and the PaySig-Timestamp, PaySig-Signature and PaySig-Event-Id headers. The default timestamp window is five minutes.

- Fulfil only invoice.paid, not payment.confirmed (which may be partial). Match data.checkoutId to your saved order, fetch it with getCheckout, and use assertPaidCheckout with the saved ID, reference and USD amount. A paid_late checkout returns review and must not automatically fulfil.

- Durable event deduplication and atomic order updates are YOUR application's responsibility. Use a database unique constraint on the event ID plus an order lock/transaction. Acknowledge 2xx only after the event is durably accepted. Never mark an order paid from a browser return or client-submitted status.

- A customer fee configured in PaySig is separate from the base order value. Verification compares order_amount_usd where available, not the fee-inclusive total.

- HTTPS certificate validation and redirect refusal are enabled by default. API errors do not echo secrets or response bodies. API responses are bounded to 256 KiB; webhook payloads to 128 KiB.

- No automated blockchain refunds, subscription charges, wallet signing or mainnet/testnet switch. The CMS checkout currently returns to the verified merchant homepage; a custom thank-you/cancel URL is not part of this API.

## Release and verification

This is a beta release. Protocol tests cover checkout/status matching, request and webhook authentication, partial/late-payment handling and stable idempotency keys. Durable order locking and event deduplication remain the merchant backend's responsibility. Confirm the publisher and exact beta version when installing. See the repository release for validation scope.

Public documentation: https://docs.paysig.io/sdks

Publisher: PaySig Technologies Ltd. Support: support@paysig.io.

MIT license. Requires an active verified PaySig project, connected wallet, accepted currencies and separate API/webhook credentials.

