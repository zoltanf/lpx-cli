package output

import (
	"io"

	"gopkg.in/yaml.v3"
)

// renderYAML writes the JSON-encoded value in data as YAML with 2-space
// indentation. YAML is a superset of JSON, so decoding into a yaml.Node and
// re-encoding preserves the key order of the encoded bytes (i.e. struct
// field order) and uses json tag names for keys.
func renderYAML(w io.Writer, data []byte) error {
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return err
	}
	// The decoder records JSON's flow style on every node; clear it so the
	// encoder emits idiomatic block YAML.
	clearStyle(&node)
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(&node); err != nil {
		_ = enc.Close()
		return err
	}
	return enc.Close()
}

// clearStyle recursively resets the style of n and its children, letting the
// YAML encoder choose quoting and block/flow layout itself.
func clearStyle(n *yaml.Node) {
	n.Style = 0
	for _, c := range n.Content {
		clearStyle(c)
	}
}
