// Vault write helpers: building lastpass.Account values for `lpx vault add`
// (and later edit). The functions here are pure — validation and payload
// construction only; the network write is the library's client.Add, invoked
// by the cli package.

package vault

import (
	"errors"
	"fmt"
	"strings"

	"github.com/zoltanf/lpx-cli/internal/lastpass"

	"github.com/zoltanf/lpx-cli/internal/vault/notes"
)

// sharePrefix marks the first path segment as a shared folder.
const sharePrefix = "Shared-"

// AddSecureNoteParams describes a typed or free-text Secure Note to create.
type AddSecureNoteParams struct {
	// Path is the full item path: [Shared-folder/]group.../title.
	Path string
	// TypeShort is the template short name ("server", "ssh-key", "generic").
	// Empty means a truly untyped free-text note (raw body, no NoteType
	// header); "generic" produces a typed note with "NoteType:Generic".
	TypeShort string
	// Fields holds templated and custom fields, keyed by display field name.
	// Field names not in the template are serialized as custom fields after
	// the templated ones (sorted) — that is valid wire format, so they are
	// accepted silently here; the CLI layer warns about likely typos.
	Fields map[string]string
	// Notes is the free-text Notes body.
	Notes string
}

// AddPasswordParams describes a plain password item to create.
type AddPasswordParams struct {
	Path, Username, Password, URL, Notes string
}

// SplitPath splits an item path into its shared folder, group, and item name:
// "Shared-IT/Sub/Name" → ("Shared-IT", "Sub", "Name"). A first segment
// without the "Shared-" prefix means the personal vault (share ""). The last
// segment is always the item name, the middle segments the group path. An
// empty item name (empty path, trailing slash, or a bare shared-folder path)
// is an error, as is any empty intermediate segment ("A//B", "/Name").
func SplitPath(p string) (share, group, name string, err error) {
	segments := strings.Split(p, "/")
	if strings.HasPrefix(segments[0], sharePrefix) {
		share = segments[0]
		segments = segments[1:]
		if len(segments) == 0 {
			return "", "", "", fmt.Errorf("invalid path %q: names only a shared folder — append the item name", p)
		}
	}
	name = segments[len(segments)-1]
	if name == "" {
		return "", "", "", fmt.Errorf("invalid path %q: item name must not be empty", p)
	}
	for _, segment := range segments[:len(segments)-1] {
		if segment == "" {
			return "", "", "", fmt.Errorf("invalid path %q: path contains an empty segment", p)
		}
	}
	group = strings.Join(segments[:len(segments)-1], "/")
	return share, group, name, nil
}

// BuildSecureNoteAccount validates p against the template registry and
// returns the *lastpass.Account ready for client.Add: URL "http://sn", empty
// Username/Password, and Notes carrying the serialized extra body.
//
// Pinned behavior: TypeShort "generic" yields a typed note with a
// "NoteType:Generic" header and the Notes body (plan §6.3); an empty
// TypeShort yields a raw free-text body with no header at all. An unknown
// TypeShort is an error listing the valid short names; structured fields
// without a note type are an error.
func BuildSecureNoteAccount(p AddSecureNoteParams) (*lastpass.Account, error) {
	share, group, name, err := SplitPath(p.Path)
	if err != nil {
		return nil, err
	}

	body := p.Notes
	if p.TypeShort != "" {
		tmpl, ok := notes.TemplateByShortName(p.TypeShort)
		if !ok {
			return nil, fmt.Errorf("unknown note type %q (valid types: %s)",
				p.TypeShort, strings.Join(notes.ShortNames(), ", "))
		}
		body, err = notes.Serialize(tmpl.Name, p.Fields, p.Notes)
		if err != nil {
			return nil, err
		}
	} else if len(p.Fields) > 0 {
		return nil, errors.New("structured fields require a note type")
	}

	return &lastpass.Account{
		Name:  name,
		URL:   secureNoteURL,
		Group: group,
		Share: share,
		Notes: body,
	}, nil
}

// BuildPasswordAccount returns the *lastpass.Account for a plain password
// item: name/group/share from SplitPath, URL stored verbatim.
func BuildPasswordAccount(p AddPasswordParams) (*lastpass.Account, error) {
	share, group, name, err := SplitPath(p.Path)
	if err != nil {
		return nil, err
	}
	return &lastpass.Account{
		Name:     name,
		Username: p.Username,
		Password: p.Password,
		URL:      p.URL,
		Group:    group,
		Share:    share,
		Notes:    p.Notes,
	}, nil
}
