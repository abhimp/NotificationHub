package hub

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	webpush "github.com/SherClockHolmes/webpush-go"
)

// recordSize is the padded size of the encrypted push record. 4096 is the
// protocol maximum, but some push services (notably Apple) reject records
// that large once headers are added, so stay well below it.
const recordSize = 3072

// maxPayload leaves room for the 16-byte AEAD tag and the padding delimiter.
const maxPayload = recordSize - 100

// pushPayload is what travels through the push service: no description
// and no link (the app fetches those from the hub when opened).
type pushPayload struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Body  string `json:"body"`
	TS    int64  `json:"ts"`
}

// encodePayload marshals p, trimming the body until the result fits.
func encodePayload(p pushPayload) []byte {
	for {
		b, _ := json.Marshal(p)
		if len(b) <= maxPayload || p.Body == "" {
			return b
		}
		r := []rune(p.Body)
		cut := len(r) - 50
		if cut < 0 {
			cut = 0
		}
		p.Body = string(r[:cut]) + "…"
		if cut == 0 {
			p.Body = ""
		}
	}
}

type pushResult struct {
	sent      int
	delivered int
	gone      []string // subscription IDs the push service reported as gone
}

// Pusher delivers encrypted, VAPID-signed Web Push messages.
type Pusher struct {
	subject string
	client  *http.Client
}

func NewPusher(subject string) *Pusher {
	// webpush-go prepends "mailto:" itself unless the subject is https:.
	subject = strings.TrimPrefix(subject, "mailto:")
	return &Pusher{subject: subject, client: &http.Client{Timeout: 15 * time.Second}}
}

func (p *Pusher) Send(ctx context.Context, keys VAPIDKeys, subs []Subscription, payload []byte) pushResult {
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		res = pushResult{sent: len(subs)}
		sem = make(chan struct{}, 8)
	)
	for _, s := range subs {
		wg.Add(1)
		go func(s Subscription) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// webpush-go pads the message buffer in place, so each send
			// needs its own copy.
			msg := append([]byte(nil), payload...)
			resp, err := webpush.SendNotificationWithContext(ctx, msg, &webpush.Subscription{
				Endpoint: s.Endpoint,
				Keys:     webpush.Keys{P256dh: s.P256dh, Auth: s.Auth},
			}, &webpush.Options{
				HTTPClient:      p.client,
				Subscriber:      p.subject,
				VAPIDPublicKey:  keys.Public,
				VAPIDPrivateKey: keys.Private,
				TTL:             24 * 60 * 60,
				Urgency:         webpush.UrgencyHigh,
				RecordSize:      recordSize,
			})
			if err != nil {
				log.Printf("push %s: %v", s.ID, err)
				return
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			mu.Lock()
			defer mu.Unlock()
			switch {
			case resp.StatusCode >= 200 && resp.StatusCode < 300:
				res.delivered++
			case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
				res.gone = append(res.gone, s.ID)
			default:
				log.Printf("push %s: push service returned %s", s.ID, resp.Status)
			}
		}(s)
	}
	wg.Wait()
	return res
}

func GenerateVAPID() (VAPIDKeys, error) {
	priv, pub, err := webpush.GenerateVAPIDKeys()
	return VAPIDKeys{Public: pub, Private: priv}, err
}
