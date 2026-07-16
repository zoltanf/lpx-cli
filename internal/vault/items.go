// Package vault adapts ansd/lastpass-go accounts into lpx's listing and
// detail views: conversion to output-friendly shapes, path-glob filtering,
// lookup by id/name/path, and sort order. All functions here are pure; the
// network round-trips live in the auth package (auth.VaultClient) and the
// cli package.
package vault

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/zoltanf/lpx-cli/internal/lastpass"

	"github.com/zoltanf/lpx-cli/internal/vault/notes"
)

// secureNoteURL is the synthetic URL LastPass assigns to Secure Notes.
const secureNoteURL = "http://sn"

// Item is the lpx view of a vault account, shaped for output rendering.
// The json tags exist for potential future direct rendering of Items; the
// current renderers go through cli's lsRow (ls) and Detail (show) instead.
type Item struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	FullPath string `json:"path"`  // "Share/Group/Name" or "Group/Name" or "Name"
	Group    string `json:"group"` // folder path within the vault or share
	Share    string `json:"share"` // "Shared-..." or "" for the personal vault
	Username string `json:"username,omitempty"`
	URL      string `json:"url,omitempty"` // the synthetic "http://sn" is omitted
	// NoteType is the parsed Secure Note type (e.g. "Server"). Pinned
	// behavior: a free-text Secure Note (no "NoteType:" prefix) keeps an
	// empty NoteType even though it is still a secure note.
	NoteType     string `json:"note_type,omitempty"`
	LastModified string `json:"last_modified,omitempty"` // RFC3339, "" if unparsable
}

// Detail is the full single-item view rendered by `lpx vault show`. lpx is a
// secrets CLI, so the password is included (as `lpass show` does).
type Detail struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	FullPath string `json:"path"`
	Group    string `json:"group,omitempty"`
	Share    string `json:"share,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	URL      string `json:"url,omitempty"` // the synthetic "http://sn" is omitted
	NoteType string `json:"note_type,omitempty"`
	// Fields holds the structured fields of a typed Secure Note (from
	// notes.Parse); omitted for everything else.
	Fields map[string]string `json:"fields,omitempty"`
	// Notes is the free-text body: for a typed Secure Note the part after
	// "Notes:", otherwise Account.Notes verbatim.
	Notes        string `json:"notes,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

// IsSecureNote reports whether the account is a Secure Note (typed or
// free-text), i.e. carries the synthetic "http://sn" URL.
func IsSecureNote(a *lastpass.Account) bool {
	return a.URL == secureNoteURL
}

// FromAccount converts a lastpass account into an Item.
func FromAccount(a *lastpass.Account) Item {
	it := Item{
		ID:           a.ID,
		Name:         a.Name,
		FullPath:     joinPath(a.Share, a.Group, a.Name),
		Group:        a.Group,
		Share:        a.Share,
		Username:     a.Username,
		LastModified: rfc3339FromUnix(a.LastModifiedGMT),
	}
	if IsSecureNote(a) {
		noteType, _, _ := notes.Parse(a.Notes)
		it.NoteType = noteType
	} else {
		it.URL = a.URL
	}
	return it
}

// FromAccounts converts every account. The result is never nil, so an empty
// vault renders as JSON [] rather than null.
func FromAccounts(accounts []*lastpass.Account) []Item {
	items := make([]Item, 0, len(accounts))
	for _, a := range accounts {
		items = append(items, FromAccount(a))
	}
	return items
}

// DetailFromAccount converts a lastpass account into the full show view.
func DetailFromAccount(a *lastpass.Account) Detail {
	d := Detail{
		ID:           a.ID,
		Name:         a.Name,
		FullPath:     joinPath(a.Share, a.Group, a.Name),
		Group:        a.Group,
		Share:        a.Share,
		Username:     a.Username,
		Password:     a.Password,
		LastModified: rfc3339FromUnix(a.LastModifiedGMT),
	}
	if IsSecureNote(a) {
		noteType, fields, body := notes.Parse(a.Notes)
		// For an untyped (free-text) note Parse returns ("", nil, Notes),
		// so Notes carries the whole body either way.
		d.NoteType = noteType
		d.Fields = fields
		d.Notes = body
	} else {
		d.URL = a.URL
		d.Notes = a.Notes
	}
	return d
}

// joinPath joins the non-empty path segments with "/".
func joinPath(segments ...string) string {
	nonEmpty := make([]string, 0, len(segments))
	for _, s := range segments {
		if s != "" {
			nonEmpty = append(nonEmpty, s)
		}
	}
	return strings.Join(nonEmpty, "/")
}

// rfc3339FromUnix converts a unix-seconds string (LastPass server timestamp)
// to RFC3339 UTC. Empty, unparsable, or non-positive input yields "" —
// LastPass uses "0" for never-set timestamps.
func rfc3339FromUnix(s string) string {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format(time.RFC3339)
}

// globMetachars are the characters that make a pattern a glob rather than a
// plain substring.
const globMetachars = "*?[{"

// Filter selects the items whose FullPath matches pattern.
//
// Matching rules (pinned by tests):
//   - empty pattern: all items.
//   - pattern without glob metacharacters (* ? [ {): case-insensitive
//     substring match against FullPath (`lpx vault ls vpn` ergonomics).
//   - otherwise: doublestar glob match (case-sensitive) where `*` does NOT
//     cross "/" and `**` does, so `Shared-*/*` lists the top level of every
//     shared folder and `Shared-*/**` everything inside them.
//
// An invalid glob pattern is an error.
func Filter(items []Item, pattern string) ([]Item, error) {
	if pattern == "" {
		return items, nil
	}
	match := func(path string) (bool, error) {
		return doublestar.Match(pattern, path)
	}
	if !strings.ContainsAny(pattern, globMetachars) {
		needle := strings.ToLower(pattern)
		match = func(path string) (bool, error) {
			return strings.Contains(strings.ToLower(path), needle), nil
		}
	} else if !doublestar.ValidatePattern(pattern) {
		return nil, fmt.Errorf("invalid path glob %q", pattern)
	}
	out := make([]Item, 0, len(items))
	for _, it := range items {
		ok, err := match(it.FullPath)
		if err != nil {
			return nil, fmt.Errorf("invalid path glob %q: %w", pattern, err)
		}
		if ok {
			out = append(out, it)
		}
	}
	return out, nil
}

// NotFoundError is returned by Find when nothing matches the query.
type NotFoundError struct {
	Query string
}

func (e *NotFoundError) Error() string {
	return fmt.Sprintf("no vault item matches %q — try `lpx vault ls` to list items", e.Query)
}

// Find resolves idOrName against items: exact ID match first, then exact
// FullPath match, then case-insensitive exact Name match. Multiple path or
// name matches are an error listing the candidates; no match yields a
// *NotFoundError.
func Find(items []Item, idOrName string) (Item, error) {
	for _, it := range items {
		if it.ID == idOrName {
			return it, nil
		}
	}
	var matches []Item
	for _, it := range items {
		if it.FullPath == idOrName {
			matches = append(matches, it)
		}
	}
	if len(matches) == 0 {
		for _, it := range items {
			if strings.EqualFold(it.Name, idOrName) {
				matches = append(matches, it)
			}
		}
	}
	switch len(matches) {
	case 0:
		return Item{}, &NotFoundError{Query: idOrName}
	case 1:
		return matches[0], nil
	}
	var b strings.Builder
	for _, m := range matches {
		fmt.Fprintf(&b, "\n  %s  %s", m.ID, m.FullPath)
	}
	return Item{}, fmt.Errorf("%q is ambiguous — use the ID:%s", idOrName, b.String())
}

// FindAccount resolves idOrName with Find's rules and returns the matching
// original *lastpass.Account: the write paths (edit, rm) must flow from the
// library's Account, not from lpx's read-only view structs.
func FindAccount(accounts []*lastpass.Account, idOrName string) (*lastpass.Account, error) {
	it, err := Find(FromAccounts(accounts), idOrName)
	if err != nil {
		return nil, err
	}
	for _, a := range accounts {
		if a.ID == it.ID {
			return a, nil
		}
	}
	// Unreachable: Find only returns items derived from accounts, and the
	// ID tier matches the first account with that ID, just like this loop.
	return nil, &NotFoundError{Query: idOrName}
}

// Sort orders items by FullPath, case-insensitive and stable: items whose
// paths differ only in case keep their input order.
func Sort(items []Item) {
	slices.SortStableFunc(items, func(a, b Item) int {
		return strings.Compare(strings.ToLower(a.FullPath), strings.ToLower(b.FullPath))
	})
}
