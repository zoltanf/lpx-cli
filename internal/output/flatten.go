package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

// This file holds the flattening helpers shared by the table and CSV
// renderers: extracting column order from encoded JSON (Go maps are
// unordered, but the encoded bytes are not) and formatting individual cells.

// objectKeys returns the top-level keys of the JSON object in data, in
// encounter order.
func objectKeys(data []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil { // consume '{'
		return nil, fmt.Errorf("parse object: %w", err)
	}
	return readObjectKeys(dec)
}

// unionKeys returns the union of the keys of all objects in the JSON array in
// data, in encounter order: keys of the first element first, then keys new
// elements introduce, in the order they appear.
func unionKeys(data []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil { // consume '['
		return nil, fmt.Errorf("parse array: %w", err)
	}
	seen := make(map[string]bool)
	var keys []string
	for dec.More() {
		if _, err := dec.Token(); err != nil { // consume '{'
			return nil, fmt.Errorf("parse array element: %w", err)
		}
		elemKeys, err := readObjectKeys(dec)
		if err != nil {
			return nil, err
		}
		for _, k := range elemKeys {
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	return keys, nil
}

// readObjectKeys reads the keys of a JSON object whose opening '{' delimiter
// has already been consumed from dec, skipping the values.
func readObjectKeys(dec *json.Decoder) ([]string, error) {
	var keys []string
	for {
		t, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("parse object key: %w", err)
		}
		if d, ok := t.(json.Delim); ok && d == '}' {
			return keys, nil
		}
		key, ok := t.(string)
		if !ok {
			return nil, fmt.Errorf("parse object key: unexpected token %v", t)
		}
		keys = append(keys, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, fmt.Errorf("parse value of key %q: %w", key, err)
		}
	}
}

// asObjectSlice reports whether every element of items is a JSON object and,
// if so, returns the elements as maps.
func asObjectSlice(items []any) ([]map[string]any, bool) {
	maps := make([]map[string]any, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			return nil, false
		}
		maps = append(maps, m)
	}
	return maps, true
}

// formatCell renders a single JSON-shaped value as a table/CSV cell. Nested
// objects and arrays become compact JSON; nil becomes the empty string.
func formatCell(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default: // map[string]any, []any
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprintf("%v", t)
		}
		return string(b)
	}
}
