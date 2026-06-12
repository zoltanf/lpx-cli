package output

import (
	"fmt"

	"github.com/jmespath/go-jmespath"
)

// ApplyQuery applies a JMESPath expression to v and returns the result. If
// expr is empty, v is returned unchanged. v must be a JSON-shaped value
// (maps, slices, strings, float64s, bools, nil), e.g. the result of a JSON
// round-trip.
func ApplyQuery(v any, expr string) (any, error) {
	if expr == "" {
		return v, nil
	}
	jp, err := jmespath.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("invalid JMESPath expression %q: %w", expr, err)
	}
	res, err := jp.Search(v)
	if err != nil {
		return nil, fmt.Errorf("JMESPath query %q failed: %w", expr, err)
	}
	return res, nil
}
