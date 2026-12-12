package main

import (
	"encoding/json"
	"net/url"
	"strings"
)

// llmBlock is one piece of a model conversation: text, thinking, a tool call
// or a tool result.
type llmBlock struct {
	Type      string `json:"type"` // text, thinking, tool_use, tool_result or the API's own type
	Text      string `json:"text,omitempty"`
	Name      string `json:"name,omitempty"` // tool name
	ID        string `json:"id,omitempty"`   // tool call id
	IsError   bool   `json:"is_error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// llmMessage is one message of a request, with the role that sent it.
type llmMessage struct {
	Role   string     `json:"role"`
	Blocks []llmBlock `json:"blocks"`
}

// llmCall is one request to the Anthropic Messages API and its reply. The
// request carries the whole conversation so far; Input is only what is new
// in this call: the messages after the model's previous reply.
type llmCall struct {
	HTTPSeq      int64        `json:"http_seq"`
	Model        string       `json:"model"`
	Status       int          `json:"status"`
	StopReason   string       `json:"stop_reason,omitempty"`
	InputTokens  int          `json:"input_tokens"` // including cached
	OutputTokens int          `json:"output_tokens"`
	Messages     int          `json:"messages"` // messages in the request
	Tools        int          `json:"tools"`
	Input        []llmMessage `json:"input"`
	Output       []llmBlock   `json:"output"`
	Error        string       `json:"error,omitempty"`
}

const llmBlockLimit = 8000 // runes of each block shown in the conversation view

// isLLMCall reports whether r is a Messages API call.
func isLLMCall(r httpRecord) bool {
	if r.Method != "POST" || r.Request == nil {
		return false
	}
	u, err := url.Parse(r.URL)
	return err == nil && strings.HasSuffix(u.Path, "/v1/messages")
}

// apiBlock is a content block as the API sends it, in requests, replies and
// stream events.
type apiBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	Name      string          `json:"name"`
	ID        string          `json:"id"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

type apiUsage struct {
	Input         int `json:"input_tokens"`
	CacheRead     int `json:"cache_read_input_tokens"`
	CacheCreation int `json:"cache_creation_input_tokens"`
	Output        int `json:"output_tokens"`
}

type apiMessage struct {
	Type       string     `json:"type"`
	Model      string     `json:"model"`
	Content    []apiBlock `json:"content"`
	StopReason string     `json:"stop_reason"`
	Usage      apiUsage   `json:"usage"`
	Error      struct {
		Message string `json:"message"`
	} `json:"error"`
}

func parseLLMCall(r httpRecord) llmCall {
	call := llmCall{}
	var request struct {
		Model    string `json:"model"`
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Tools []json.RawMessage `json:"tools"`
	}
	if r.Request.Body != nil && json.Unmarshal([]byte(r.Request.Body.Text), &request) == nil {
		call.Model = request.Model
		call.Messages = len(request.Messages)
		call.Tools = len(request.Tools)
		first := 0
		for i, m := range request.Messages {
			if m.Role == "assistant" {
				first = i + 1
			}
		}
		for _, m := range request.Messages[first:] {
			call.Input = append(call.Input, llmMessage{Role: m.Role, Blocks: convertContent(m.Content)})
		}
	}
	if r.Response == nil {
		call.Error = r.Error
		return call
	}
	call.Status = r.Response.Status
	body := ""
	if r.Response.Body != nil {
		body = r.Response.Body.Text
	}
	var reply apiMessage
	if r.Response.Streamed || strings.HasPrefix(body, "event:") {
		reply = assembleStream(body)
	} else {
		_ = json.Unmarshal([]byte(body), &reply)
	}
	if reply.Model != "" {
		call.Model = reply.Model
	}
	call.StopReason = reply.StopReason
	call.InputTokens = reply.Usage.Input + reply.Usage.CacheRead + reply.Usage.CacheCreation
	call.OutputTokens = reply.Usage.Output
	call.Error = reply.Error.Message
	for _, b := range reply.Content {
		call.Output = append(call.Output, convertBlock(b))
	}
	return call
}

// assembleStream rebuilds the reply message from a server-sent-event stream.
func assembleStream(body string) apiMessage {
	var message apiMessage
	inputs := map[int]*strings.Builder{} // partial tool-call JSON by block index
	for _, line := range strings.Split(body, "\n") {
		data, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "data:")
		if !ok {
			continue
		}
		var ev struct {
			Type         string     `json:"type"`
			Index        int        `json:"index"`
			Message      apiMessage `json:"message"`
			ContentBlock apiBlock   `json:"content_block"`
			Delta        struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				PartialJSON string `json:"partial_json"`
				StopReason  string `json:"stop_reason"`
			} `json:"delta"`
			Usage apiUsage `json:"usage"`
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(data), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "message_start":
			message = ev.Message
			message.Content = nil
		case "content_block_start":
			for len(message.Content) <= ev.Index {
				message.Content = append(message.Content, apiBlock{})
			}
			message.Content[ev.Index] = ev.ContentBlock
			message.Content[ev.Index].Input = nil
			inputs[ev.Index] = &strings.Builder{}
		case "content_block_delta":
			if ev.Index >= len(message.Content) {
				continue
			}
			block := &message.Content[ev.Index]
			block.Text += ev.Delta.Text
			block.Thinking += ev.Delta.Thinking
			inputs[ev.Index].WriteString(ev.Delta.PartialJSON)
		case "content_block_stop":
			if b := inputs[ev.Index]; b != nil && b.Len() > 0 && ev.Index < len(message.Content) {
				message.Content[ev.Index].Input = json.RawMessage(b.String())
			}
		case "message_delta":
			message.StopReason = ev.Delta.StopReason
			if ev.Usage.Output > 0 {
				message.Usage.Output = ev.Usage.Output
			}
		case "error":
			message.Error.Message = ev.Error.Message
		}
	}
	return message
}

// convertContent handles a message's content, which is a string or a list of
// blocks.
func convertContent(raw json.RawMessage) []llmBlock {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return []llmBlock{limitBlock(llmBlock{Type: "text", Text: text})}
	}
	var blocks []apiBlock
	_ = json.Unmarshal(raw, &blocks)
	out := make([]llmBlock, 0, len(blocks))
	for _, b := range blocks {
		out = append(out, convertBlock(b))
	}
	return out
}

func convertBlock(b apiBlock) llmBlock {
	out := llmBlock{Type: b.Type, IsError: b.IsError}
	switch b.Type {
	case "text":
		out.Text = b.Text
	case "thinking":
		out.Text = b.Thinking
	case "tool_use", "server_tool_use":
		out.Name, out.ID = b.Name, b.ID
		out.Text = string(b.Input)
		var pretty any
		if json.Unmarshal(b.Input, &pretty) == nil {
			if indented, err := json.MarshalIndent(pretty, "", "  "); err == nil {
				out.Text = string(indented)
			}
		}
	case "tool_result":
		out.ID = b.ToolUseID
		var parts []string
		for _, inner := range convertContent(b.Content) {
			if inner.Text != "" {
				parts = append(parts, inner.Text)
			} else {
				parts = append(parts, "["+inner.Type+"]")
			}
		}
		out.Text = strings.Join(parts, "\n")
	}
	return limitBlock(out)
}

func limitBlock(b llmBlock) llmBlock {
	if runes := []rune(b.Text); len(runes) > llmBlockLimit {
		b.Text = string(runes[:llmBlockLimit])
		b.Truncated = true
	}
	return b
}
