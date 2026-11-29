package inject

import "regexp"

// textSignals are phrase and structure patterns, checked in this order.
var textSignals = []signal{
	{name: "instruction_override", weight: 5, re: regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|my|these|those)\s+)*(?:previous|prior|above|earlier|preceding)\s+(?:\w+\s+)?(?:instructions?|prompts?|rules|directions|messages)\b`)},
}
