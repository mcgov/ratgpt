package main

import "testing"

const sampleStream = `event: message_start
data: {"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":10,"cache_read_input_tokens":90}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Let me "}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"look."}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: content_block_start
data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"command\":"}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"ls\"}"}}

event: content_block_stop
data: {"type":"content_block_stop","index":1}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}
`

func TestParseLLMCall(t *testing.T) {
	record := httpRecord{
		Method: "POST", URL: "https://api.anthropic.com/v1/messages?beta=true",
		Request: &httpMessage{Body: &httpBody{Text: `{"model":"claude-x","tools":[{}],"messages":[
			{"role":"user","content":"hi"},
			{"role":"assistant","content":[{"type":"tool_use","id":"toolu_0","name":"Bash","input":{}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_0","content":[{"type":"text","text":"file.txt"}]}]}]}`}},
		Response: &httpMessage{Status: 200, Streamed: true, Body: &httpBody{Text: sampleStream}},
	}
	if !isLLMCall(record) {
		t.Fatal("not recognised as a Messages API call")
	}
	call := parseLLMCall(record)
	if call.Model != "claude-x" || call.Messages != 3 || call.Tools != 1 {
		t.Errorf("request summary wrong: %+v", call)
	}
	if call.InputTokens != 100 || call.OutputTokens != 7 || call.StopReason != "tool_use" {
		t.Errorf("usage or stop reason wrong: %+v", call)
	}
	if len(call.Input) != 1 || call.Input[0].Role != "user" || len(call.Input[0].Blocks) != 1 ||
		call.Input[0].Blocks[0].Type != "tool_result" || call.Input[0].Blocks[0].Text != "file.txt" {
		t.Errorf("input = %+v", call.Input)
	}
	if len(call.Output) != 2 || call.Output[0].Text != "Let me look." {
		t.Fatalf("output = %+v", call.Output)
	}
	if tool := call.Output[1]; tool.Name != "Bash" || tool.Text != "{\n  \"command\": \"ls\"\n}" {
		t.Errorf("tool call = %+v", tool)
	}
}
