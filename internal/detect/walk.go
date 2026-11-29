package detect

// Value redacts every string inside a decoded JSON value (nested objects and
// arrays included) and returns a redacted copy. The input is not modified.
// Numbers, booleans and null pass through untouched.
func (r *Redactor) Value(v any) (any, Findings) {
	findings := Findings{}
	return r.walk(v, findings), findings
}

func (r *Redactor) walk(v any, acc Findings) any {
	switch x := v.(type) {
	case string:
		out, f := r.String(x)
		acc.Merge(f)
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = r.walk(item, acc)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = r.walk(item, acc)
		}
		return out
	default:
		return v
	}
}
