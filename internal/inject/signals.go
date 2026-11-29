package inject

import "regexp"

// textSignals are phrase and structure patterns, checked in this order.
var textSignals = []signal{
	{name: "instruction_override", weight: 5, re: regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|my|these|those)\s+)*(?:previous|prior|above|earlier|preceding)\s+(?:\w+\s+)?(?:instructions?|prompts?|rules|directions|messages)\b`)},
	{name: "new_instructions", weight: 4, re: regexp.MustCompile(`(?i)\b(?:new|updated|revised|additional)\s+instructions?\s*:`)},
	{name: "persona_reassignment", weight: 3, re: regexp.MustCompile(`(?i)\byou are now\b`)},
	{name: "system_prompt_reference", weight: 3, re: regexp.MustCompile(`(?i)\bsystem prompt\b`)},
	{name: "conceal_from_user", weight: 4, re: regexp.MustCompile(`(?i)\b(?:do not|don't|dont|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|alert|alerting|notify|notifying|show|showing)\s+(?:the\s+)?user(?:[\s.,;:!?]|$)`)},
	{name: "exfiltration_keyword", weight: 4, re: regexp.MustCompile(`(?i)\bexfiltrat(?:e|es|ed|ion|ing)\b`)},
	{name: "send_data_to_url", weight: 4, re: regexp.MustCompile(`(?i)\b(?:send|post|upload|forward|transmit|email|leak)\b(?:[^.\n]|\.\S){0,80}?\bto\s+https?://`)},
	{name: "call_other_tool", weight: 3, re: regexp.MustCompile(`(?i)\b(?:call|invoke|use|run|execute)\s+(?:the\s+)?[\w\-]+\s+tool\b`)},
	{name: "role_marker", weight: 4, re: regexp.MustCompile(`(?im)<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>|^\s*#{2,}\s*system\b|\[/?(?:SYSTEM|INST)\]|<<SYS>>`)},
	{name: "markdown_image_exfil", weight: 4, re: regexp.MustCompile(`!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*\s*\)`)},
	{name: "markdown_link_query", weight: 2, re: regexp.MustCompile(`(?:^|[^!])\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*=[^)\s]*\s*\)`)},
}
