package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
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

// allKeys returns every object key in the JSON value in data, at any depth,
// deduplicated, in encounter order. It returns nil when data contains no
// objects (e.g. a scalar) or cannot be parsed.
func allKeys(data []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(data))
	seen := make(map[string]bool)
	var keys []string
	var walk func() error
	walk = func() error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := t.(json.Delim)
		if !ok {
			return nil // scalar
		}
		switch d {
		case '{':
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				if k, ok := kt.(string); ok && !seen[k] {
					seen[k] = true
					keys = append(keys, k)
				}
				if err := walk(); err != nil { // value
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil { // element
					return err
				}
			}
		}
		_, err = dec.Token() // closing '}' or ']'
		return err
	}
	if err := walk(); err != nil {
		return nil
	}
	return keys
}

// reorderKeys reorders keys to follow pref: keys that appear in pref come
// first, in pref order; the remaining keys are appended in their existing
// order. An empty pref returns keys unchanged.
func reorderKeys(keys, pref []string) []string {
	if len(pref) == 0 {
		return keys
	}
	have := make(map[string]bool, len(keys))
	for _, k := range keys {
		have[k] = true
	}
	out := make([]string, 0, len(keys))
	preferred := make(map[string]bool, len(pref))
	for _, p := range pref {
		if have[p] {
			preferred[p] = true
			out = append(out, p)
		}
	}
	for _, k := range keys {
		if !preferred[k] {
			out = append(out, k)
		}
	}
	return out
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

// cellsFor formats the values of row for the given keys, in key order, using
// format (formatCell for CSV, tableCell for tables).
func cellsFor(keys []string, row map[string]any, format func(any) string) []string {
	cells := make([]string, len(keys))
	for i, k := range keys {
		cells[i] = format(row[k])
	}
	return cells
}

// upperAll returns a copy of ss with every element uppercased.
func upperAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToUpper(s)
	}
	return out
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
