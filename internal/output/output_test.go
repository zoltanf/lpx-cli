package output

import (
	"bytes"
	"strings"
	"testing"
)

// user is a sample API-style value with json tags, as later commands will
// pass (vault entries, enterprise users, ...).
type user struct {
	Name     string   `json:"name"`
	Age      int      `json:"age"`
	Disabled bool     `json:"disabled"`
	Tags     []string `json:"tags,omitempty"`
}

var users = []user{
	{Name: "alice", Age: 30, Disabled: false},
	{Name: "bob", Age: 25, Disabled: true, Tags: []string{"admin", "ops"}},
}

func render(t *testing.T, v any, format Format, query string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, v, format, query); err != nil {
		t.Fatalf("Render(%v, %q): %v", format, query, err)
	}
	return buf.String()
}

func TestParseFormat(t *testing.T) {
	tests := []struct {
		in      string
		want    Format
		wantErr bool
	}{
		{"", FormatAuto, false},
		{"table", FormatTable, false},
		{"json", FormatJSON, false},
		{"yaml", FormatYAML, false},
		{"csv", FormatCSV, false},
		{"JSON", FormatJSON, false},
		{" table ", FormatTable, false},
		{"xml", FormatAuto, true},
		{"jsonl", FormatAuto, true},
	}
	for _, tt := range tests {
		got, err := ParseFormat(tt.in)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseFormat(%q): expected error, got nil", tt.in)
			} else if !strings.Contains(err.Error(), "table, json, yaml, csv") {
				t.Errorf("ParseFormat(%q): error %q does not list valid formats", tt.in, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseFormat(%q): %v", tt.in, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ParseFormat(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestRenderJSONSlice(t *testing.T) {
	got := render(t, users, FormatJSON, "")
	want := `[
  {
    "name": "alice",
    "age": 30,
    "disabled": false
  },
  {
    "name": "bob",
    "age": 25,
    "disabled": true,
    "tags": [
      "admin",
      "ops"
    ]
  }
]
`
	if got != want {
		t.Errorf("json slice:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderJSONSingleStruct(t *testing.T) {
	got := render(t, users[0], FormatJSON, "")
	want := "{\n  \"name\": \"alice\",\n  \"age\": 30,\n  \"disabled\": false\n}\n"
	if got != want {
		t.Errorf("json struct:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderJSONScalar(t *testing.T) {
	if got := render(t, "hello", FormatJSON, ""); got != "\"hello\"\n" {
		t.Errorf("json scalar: got %q", got)
	}
	if got := render(t, 42, FormatJSON, ""); got != "42\n" {
		t.Errorf("json int: got %q", got)
	}
}

func TestRenderYAMLSlice(t *testing.T) {
	got := render(t, users, FormatYAML, "")
	// Field names must come from the json tags (round-trip through JSON).
	for _, want := range []string{"name: alice", "age: 30", "disabled: true", "- admin"} {
		if !strings.Contains(got, want) {
			t.Errorf("yaml slice: missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Name:") {
		t.Errorf("yaml slice: Go field names leaked into output:\n%s", got)
	}
}

func TestRenderYAMLSingleStruct(t *testing.T) {
	got := render(t, users[0], FormatYAML, "")
	want := "name: alice\nage: 30\ndisabled: false\n"
	if got != want {
		t.Errorf("yaml struct:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderYAMLScalar(t *testing.T) {
	if got := render(t, 42, FormatYAML, ""); got != "42\n" {
		t.Errorf("yaml scalar: got %q", got)
	}
}

func TestRenderTableSlice(t *testing.T) {
	got := render(t, users, FormatTable, "")
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("table slice: want 3 lines (header + 2 rows), got %d:\n%s", len(lines), got)
	}
	// Header: union of keys in encounter order, uppercase. "tags" only
	// appears on the second element (omitempty), so it must come last.
	header := strings.Fields(lines[0])
	wantHeader := []string{"NAME", "AGE", "DISABLED", "TAGS"}
	if strings.Join(header, " ") != strings.Join(wantHeader, " ") {
		t.Errorf("table header: got %v, want %v", header, wantHeader)
	}
	row1 := strings.Fields(lines[1])
	if row1[0] != "alice" || row1[1] != "30" || row1[2] != "false" {
		t.Errorf("table row 1: got %v", row1)
	}
	// Nested array inside a cell renders as compact JSON.
	if !strings.Contains(lines[2], `["admin","ops"]`) {
		t.Errorf("table row 2: nested array not compact JSON: %q", lines[2])
	}
}

func TestRenderTableSingleStruct(t *testing.T) {
	got := render(t, users[1], FormatTable, "")
	lines := strings.Split(strings.TrimRight(got, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("table struct: want 4 KEY/value lines, got %d:\n%s", len(lines), got)
	}
	// No header; two columns per line, keys uppercase in declaration order.
	wantKeys := []string{"NAME", "AGE", "DISABLED", "TAGS"}
	wantVals := []string{"bob", "25", "true", `["admin","ops"]`}
	for i, line := range lines {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != wantKeys[i] || f[1] != wantVals[i] {
			t.Errorf("table struct line %d: got %q, want %q %q", i, line, wantKeys[i], wantVals[i])
		}
	}
}

func TestRenderTableScalar(t *testing.T) {
	if got := render(t, "hello", FormatTable, ""); got != "hello\n" {
		t.Errorf("table string: got %q", got)
	}
	if got := render(t, 42, FormatTable, ""); got != "42\n" {
		t.Errorf("table int: got %q", got)
	}
}

func TestRenderTableEmptySlice(t *testing.T) {
	if got := render(t, []user{}, FormatTable, ""); got != "" {
		t.Errorf("table empty slice: got %q, want empty", got)
	}
}

func TestRenderCSVSlice(t *testing.T) {
	got := render(t, users, FormatCSV, "")
	want := "NAME,AGE,DISABLED,TAGS\n" +
		"alice,30,false,\n" +
		"bob,25,true,\"[\"\"admin\"\",\"\"ops\"\"]\"\n"
	if got != want {
		t.Errorf("csv slice:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderCSVSingleStruct(t *testing.T) {
	got := render(t, users[0], FormatCSV, "")
	want := "NAME,AGE,DISABLED\nalice,30,false\n"
	if got != want {
		t.Errorf("csv struct:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderCSVEmptySlice(t *testing.T) {
	if got := render(t, []user{}, FormatCSV, ""); got != "" {
		t.Errorf("csv empty slice: got %q, want empty", got)
	}
}

func TestQueryProjection(t *testing.T) {
	// Acceptance example shape: lpx vault ls -o json -q '[].name'.
	got := render(t, users, FormatJSON, "[].name")
	want := "[\n  \"alice\",\n  \"bob\"\n]\n"
	if got != want {
		t.Errorf("query [].name json:\ngot:\n%s\nwant:\n%s", got, want)
	}
	// The same projection must render in table format (list of scalars).
	if got := render(t, users, FormatTable, "[].name"); got != "alice\nbob\n" {
		t.Errorf("query [].name table: got %q", got)
	}
	// ... and CSV (one record per element).
	if got := render(t, users, FormatCSV, "[].name"); got != "alice\nbob\n" {
		t.Errorf("query [].name csv: got %q", got)
	}
}

func TestQueryFilter(t *testing.T) {
	got := render(t, users, FormatJSON, "[?disabled]")
	if !strings.Contains(got, "bob") || strings.Contains(got, "alice") {
		t.Errorf("query [?disabled]: got:\n%s", got)
	}
	// Table render of a filter result must work too.
	tbl := render(t, users, FormatTable, "[?disabled]")
	lines := strings.Split(strings.TrimRight(tbl, "\n"), "\n")
	if len(lines) != 2 {
		t.Errorf("query [?disabled] table: want header + 1 row, got:\n%s", tbl)
	}
}

func TestQueryScalarResult(t *testing.T) {
	if got := render(t, users, FormatJSON, "length(@)"); got != "2\n" {
		t.Errorf("query length(@) json: got %q", got)
	}
	if got := render(t, users, FormatTable, "length(@)"); got != "2\n" {
		t.Errorf("query length(@) table: got %q", got)
	}
	if got := render(t, users, FormatYAML, "length(@)"); got != "2\n" {
		t.Errorf("query length(@) yaml: got %q", got)
	}
	if got := render(t, users, FormatCSV, "length(@)"); got != "2\n" {
		t.Errorf("query length(@) csv: got %q", got)
	}
}

func TestQueryColumnOrderStable(t *testing.T) {
	// Query results pass through Go maps (unordered); column order must
	// still be deterministic across renders.
	first := render(t, users, FormatCSV, "[?age >= `20`]")
	for i := 0; i < 10; i++ {
		if got := render(t, users, FormatCSV, "[?age >= `20`]"); got != first {
			t.Fatalf("csv column order unstable on run %d:\ngot:\n%s\nfirst:\n%s", i, got, first)
		}
	}
	firstTbl := render(t, users, FormatTable, "[?age >= `20`]")
	for i := 0; i < 10; i++ {
		if got := render(t, users, FormatTable, "[?age >= `20`]"); got != firstTbl {
			t.Fatalf("table column order unstable on run %d:\ngot:\n%s\nfirst:\n%s", i, got, firstTbl)
		}
	}
}

func TestAutoFormatNonTTY(t *testing.T) {
	// A bytes.Buffer is not a terminal, so FormatAuto must produce JSON.
	got := render(t, users[0], FormatAuto, "")
	if !strings.HasPrefix(got, "{\n  \"name\": \"alice\"") {
		t.Errorf("auto format on non-TTY: expected JSON, got:\n%s", got)
	}
}

func TestIsTerminalNonFile(t *testing.T) {
	if IsTerminal(&bytes.Buffer{}) {
		t.Error("IsTerminal(bytes.Buffer) = true, want false")
	}
}

func TestRenderBadFormat(t *testing.T) {
	var buf bytes.Buffer
	err := Render(&buf, users, Format("xml"), "")
	if err == nil {
		t.Fatal("Render with bad format: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "table, json, yaml, csv") {
		t.Errorf("bad format error %q does not list valid formats", err)
	}
}

func TestRenderBadQuery(t *testing.T) {
	var buf bytes.Buffer
	err := Render(&buf, users, FormatJSON, "[?broken")
	if err == nil {
		t.Fatal("Render with bad query: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "JMESPath") {
		t.Errorf("bad query error %q does not mention JMESPath", err)
	}
	if buf.Len() != 0 {
		t.Errorf("bad query wrote output before failing: %q", buf.String())
	}
}

func TestRenderNestedObjectCell(t *testing.T) {
	type item struct {
		Name string            `json:"name"`
		Meta map[string]string `json:"meta"`
	}
	got := render(t, []item{{Name: "a", Meta: map[string]string{"k": "v"}}}, FormatTable, "")
	if !strings.Contains(got, `{"k":"v"}`) {
		t.Errorf("nested object cell not compact JSON:\n%s", got)
	}
}
