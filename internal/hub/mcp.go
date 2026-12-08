package hub

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// MCP (Model Context Protocol) endpoint for senders: POST /mcp, JSON-RPC 2.0
// over the Streamable HTTP transport, authenticated with the sender key as
// "Authorization: Bearer <key>". It exposes one tool, send_notification,
// which does the same as POST /api/notify. Stateless: no sessions, no
// server-initiated messages, so GET (SSE) is not offered.

// mcpVersions are the protocol revisions this server speaks; the first is
// answered when a client asks for one we don't know.
var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

var sendNotificationTool = map[string]any{
	"name":  "send_notification",
	"title": "Send notification",
	"description": "Send a push notification to the phones and computers of the Notify Hub user this sender belongs to. " +
		"Only the title and body appear in the push notification; the description (Markdown) and url are shown " +
		"when the notification is opened in the app.",
	"inputSchema": map[string]any{
		"type": "object",
		"properties": map[string]any{
			"body":        map[string]any{"type": "string", "description": "Short message shown in the push notification (up to 500 characters)."},
			"title":       map[string]any{"type": "string", "description": "Optional title, shown after the sender's name (up to 100 characters)."},
			"description": map[string]any{"type": "string", "description": "Optional details in Markdown (up to 10000 characters). Not sent in the push; shown when the notification is opened in the app."},
			"url":         map[string]any{"type": "string", "description": "Optional absolute http(s) link shown with the notification; it opens in a new tab."},
			"expires_in":  map[string]any{"type": "string", "description": "How long the notification stays in the inbox before it is archived, e.g. \"30m\", \"12h\" or \"3d\". Default 3d; between 1m and 90d."},
		},
		"required":             []string{"body"},
		"additionalProperties": false,
	},
	"annotations": map[string]any{
		"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true,
	},
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
)

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := map[string]any{"jsonrpc": "2.0", "id": id}
	if code != 0 {
		resp["error"] = map[string]any{"code": code, "message": msg}
	} else {
		resp["result"] = result
	}
	writeJSON(w, http.StatusOK, resp)
}

func toolText(text string, isError bool, structured any) map[string]any {
	r := map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
	if structured != nil {
		r["structuredContent"] = structured
	}
	return r
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	// Browsers must not be able to drive this endpoint from other sites.
	if o := r.Header.Get("Origin"); o != "" {
		if u, err := url.Parse(o); err != nil || !strings.EqualFold(u.Host, r.Host) {
			writeErr(w, http.StatusForbidden, "origin not allowed")
			return
		}
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, "use POST (this server doesn't open an SSE stream)")
		return
	}
	if s.limited(w, r, s.limAPI, "") {
		return
	}
	sender, ok := s.senderByKey(bearer(r))
	if !ok {
		if s.limited(w, r, s.limAuthFail, "") {
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="notifyhub"`)
		writeErr(w, http.StatusUnauthorized, "invalid, revoked or missing sender key")
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, requestMaxBody))
	if err != nil {
		writeRPC(w, nil, nil, rpcInvalidRequest, "request too large")
		return
	}
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '[' {
		writeRPC(w, nil, nil, rpcInvalidRequest, "batch requests are not supported")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeRPC(w, nil, nil, rpcParseError, "parse error")
		return
	}
	if req.JSONRPC != "2.0" {
		writeRPC(w, req.ID, nil, rpcInvalidRequest, "jsonrpc must be \"2.0\"")
		return
	}
	// Notifications and responses (no id) are accepted without a reply.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &p)
		version := mcpVersions[0]
		for _, v := range mcpVersions {
			if v == p.ProtocolVersion {
				version = v
			}
		}
		writeRPC(w, req.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "notifyhub", "title": "Notify Hub", "version": s.version},
			"instructions": fmt.Sprintf("Use send_notification to send a push notification to the devices of Notify Hub user %q (sender %q).",
				sender.User, sender.Name),
		}, 0, "")
	case "ping":
		writeRPC(w, req.ID, map[string]any{}, 0, "")
	case "tools/list":
		writeRPC(w, req.ID, map[string]any{"tools": []any{sendNotificationTool}}, 0, "")
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			writeRPC(w, req.ID, nil, rpcInvalidParams, "invalid params")
			return
		}
		if p.Name != "send_notification" {
			writeRPC(w, req.ID, nil, rpcInvalidParams, "unknown tool: "+p.Name)
			return
		}
		var in sendInput
		dec := json.NewDecoder(bytes.NewReader(p.Arguments))
		dec.DisallowUnknownFields()
		if len(p.Arguments) == 0 || dec.Decode(&in) != nil {
			writeRPC(w, req.ID, toolText("Invalid arguments: expected body (required), and optionally title, description, url, expires_in.", true, nil), 0, "")
			return
		}
		if !s.limNotify.allow(clientIP(r, s.cfg.TrustProxy), s.now()) {
			writeRPC(w, req.ID, toolText("Rate limit exceeded; try again in a minute.", true, nil), 0, "")
			return
		}
		msg, err := s.send(r.Context(), sender, in)
		if err != nil {
			var ae *apiError
			if errors.As(err, &ae) {
				writeRPC(w, req.ID, toolText(ae.msg, true, nil), 0, "")
				return
			}
			writeRPC(w, req.ID, toolText("Internal error while sending.", true, nil), 0, "")
			return
		}
		text := fmt.Sprintf("Notification sent (id %s): delivered to %d of %d device subscription(s). It stays in the inbox until %s.",
			msg.ID, msg.Delivered, msg.Sent, msg.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"))
		writeRPC(w, req.ID, toolText(text, false, map[string]any{
			"id": msg.ID, "sent": msg.Sent, "delivered": msg.Delivered, "expiresAt": msg.ExpiresAt,
		}), 0, "")
	default:
		writeRPC(w, req.ID, nil, rpcMethodNotFound, "method not found: "+req.Method)
	}
}
