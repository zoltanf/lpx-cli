package output

import "github.com/jmespath/go-jmespath"

// ApplyQuery applies a JMESPath expression to v and returns the result. If
// expr is empty, v is returned unchanged.
func ApplyQuery(v any, expr string) (any, error) {
	if expr == "" {
		return v, nil
	}
	return jmespath.Search(expr, v)
}
