// Package notes implements the LastPass Secure Note wire format: the 19
// template definitions, serializing structured fields into the encrypted
// "extra" body, and parsing that body back into fields.
//
// The format is specified in docs/project-plan.md §6 and matches what the
// upstream lastpass-cli (notes.c) and the web vault emit.
package notes

// Template defines one Secure Note type (e.g. "Server", "SSH Key").
type Template struct {
	Name      string   // displayed name; rendered as NoteType:<this>
	ShortName string   // CLI flag value: --type=<this>
	Fields    []string // ordered field names; order matters for serialize round-trip
}

// Templates lists the 19 Secure Note templates, verbatim from upstream
// lastpass-cli notes.c (commit 667da1f). Field names must match exactly,
// including spaces and case — they are part of the wire format.
var Templates = []Template{
	{"American Express", "amex", nil},
	{"Bank Account", "bank", []string{
		"Bank Name", "Account Type", "Routing Number", "Account Number",
		"SWIFT Code", "IBAN Number", "Pin", "Branch Address", "Branch Phone",
	}},
	{"Credit Card", "credit-card", []string{
		"Name on Card", "Type", "Number", "Security Code",
		"Start Date", "Expiration Date",
	}},
	{"Database", "database", []string{
		"Type", "Hostname", "Port", "Database",
		"Username", "Password", "SID", "Alias",
	}},
	{"Driver's License", "drivers-license", []string{
		"Number", "Expiration Date", "License Class", "Name", "Address",
		"City / Town", "State", "ZIP / Postal Code", "Country",
		"Date of Birth", "Sex", "Height",
	}},
	{"Email Account", "email", []string{
		"Username", "Password", "Server", "Port", "Type",
		"SMTP Server", "SMTP Port",
	}},
	{"Health Insurance", "health-insurance", []string{
		"Company", "Company Phone", "Policy Type", "Policy Number",
		"Group ID", "Member Name", "Member ID",
		"Physician Name", "Physician Phone", "Physician Address", "Co-pay",
	}},
	{"Instant Messenger", "im", []string{
		"Type", "Username", "Password", "Server", "Port",
	}},
	{"Insurance", "insurance", []string{
		"Company", "Policy Type", "Policy Number", "Expiration",
		"Agent Name", "Agent Phone", "URL",
	}},
	{"Mastercard", "mastercard", nil},
	{"Membership", "membership", []string{
		"Organization", "Membership Number", "Member Name",
		"Start Date", "Expiration Date", "Website", "Telephone", "Password",
	}},
	{"Passport", "passport", []string{
		"Type", "Name", "Country", "Number", "Sex", "Nationality",
		"Date of Birth", "Issued Date", "Expiration Date",
	}},
	{"Server", "server", []string{
		"Hostname", "Username", "Password",
	}},
	{"Social Security", "ssn", []string{"Name", "Number"}},
	{"Software License", "software-license", []string{
		"License Key", "Licensee", "Version", "Publisher",
		"Support Email", "Website", "Price",
		"Purchase Date", "Order Number", "Number of Licenses", "Order Total",
	}},
	{"SSH Key", "ssh-key", []string{
		"Bit Strength", "Format", "Passphrase", "Private Key",
		"Public Key", "Hostname", "Date",
	}},
	{"VISA", "visa", nil},
	{"Wi-Fi Password", "wifi", []string{
		"SSID", "Password", "Connection Type", "Connection Mode",
		"Authentication", "Encryption", "Use 802.1X", "FIPS Mode",
		"Key Type", "Protected", "Key Index",
	}},
	{"Generic", "generic", nil},
}

// TemplateByShortName looks up a template by its CLI short name
// (e.g. "ssh-key"). The second return value reports whether it was found.
func TemplateByShortName(shortName string) (Template, bool) {
	for _, t := range Templates {
		if t.ShortName == shortName {
			return t, true
		}
	}
	return Template{}, false
}

// TemplateByName looks up a template by its display name — the value that
// appears after "NoteType:" in the extra body (e.g. "SSH Key"). The second
// return value reports whether it was found.
func TemplateByName(name string) (Template, bool) {
	for _, t := range Templates {
		if t.Name == name {
			return t, true
		}
	}
	return Template{}, false
}

// ShortNames returns all template short names in Templates order, for CLI
// help text and flag validation.
func ShortNames() []string {
	names := make([]string, len(Templates))
	for i, t := range Templates {
		names[i] = t.ShortName
	}
	return names
}
