package outbound

import (
	"context"
	"net/http/httptrace"
	"sync/atomic"
)

// withSentTrace returns ctx with a trace that records when the request headers were
// written to a connection: from then on, a failure leaves it open whether the server
// processed the request. The trace callbacks may run on the transport's goroutines,
// so the flag is atomic.
func withSentTrace(ctx context.Context) (context.Context, func() bool) {
	var sent atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteHeaders: func() { sent.Store(true) },
	})
	return ctx, sent.Load
}
