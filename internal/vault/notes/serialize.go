package notes

import "errors"

// ErrNotImplemented is returned by every M0 stub in this package.
var ErrNotImplemented = errors.New("not implemented yet — see project plan milestone M2")

// Serialize renders a Secure Note's structured fields into the "extra" body
// string that LastPass expects, ready for AES-CBC encryption.
//
//	NoteType:<Type Name>
//	Language:en-US
//	<FieldName>:<single-line value>
//	Notes:<free-text body, may contain newlines>
//
// Rules (per project plan §6.1): NoteType line first; Language always included;
// empty templated fields are omitted; Notes is multi-line; SSH Key's Private
// Key field is also multi-line and uses escaped \n.
//
// M0: stub.
func Serialize(_ string, _ map[string]string, _ string) (string, error) {
	return "", ErrNotImplemented
}
