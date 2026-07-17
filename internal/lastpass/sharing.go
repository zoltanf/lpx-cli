package lastpass

// lpx feature (not in upstream ansd/lastpass-go): individual item sharing —
// sending an item to a person and accepting/rejecting an incoming offer. See
// docs/individual-sharing.md for the captured wire protocol. The receiving of
// *already-accepted* offers needs nothing here (it rides the normal blob once
// logged in as method=web); this file adds the send and accept/reject flows.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // LastPass uses RSA-OAEP-SHA1 (matches lastpass-cli cipher.c); interop-mandated, not a security choice of ours
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ShareOffer is one incoming share offer as reported by getReceivedShareInfo.php.
type ShareOffer struct {
	AID       string // the shared item's account id
	Email     string // who shared it
	State     string // "0" pending, "1" accepted
	ShareDate string
	Date      string
}

// Accepted reports whether the offer has already been accepted.
func (o ShareOffer) Accepted() bool { return o.State == "1" }

// parsePubKeyHex decodes a LastPass hex-encoded RSA public key (PKIX/DER, the
// emailokpubkeyhex field of showshare.php getclientdata) into an *rsa.PublicKey.
func parsePubKeyHex(pubkeyHex string) (*rsa.PublicKey, error) {
	der, err := hex.DecodeString(strings.TrimSpace(pubkeyHex))
	if err != nil {
		return nil, fmt.Errorf("decode recipient public key hex: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse recipient public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("recipient public key is %T, not RSA", pub)
	}
	return rsaPub, nil
}

// encryptSharingKeyForRecipient produces the sharekeyenchex value: the raw
// 32-byte sharing key, RSA-OAEP-SHA1 encrypted with the recipient's public key,
// hex-encoded. (Individual item shares wrap the raw key — verified live by
// unwrapping a web-created PNDG record — unlike lastpass-cli's folder path,
// which hex-encodes first.)
func encryptSharingKeyForRecipient(sharingKey []byte, pub *rsa.PublicKey) (string, error) {
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, sharingKey, nil)
	if err != nil {
		return "", fmt.Errorf("RSA-encrypt sharing key: %w", err)
	}
	return hex.EncodeToString(ct), nil
}

// decryptSharingKey reverses encryptSharingKeyForRecipient using the account's
// own private key: hex-decode the wrapped key, RSA-OAEP-SHA1 decrypt to the raw
// 32-byte sharing key.
func decryptSharingKey(sharekeyenchex string, priv *rsa.PrivateKey) ([]byte, error) {
	ct, err := hex.DecodeString(strings.TrimSpace(sharekeyenchex))
	if err != nil {
		return nil, fmt.Errorf("decode wrapped sharing key hex: %w", err)
	}
	key, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("RSA-decrypt sharing key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("sharing key is %d bytes, want 32", len(key))
	}
	return key, nil
}

// getClientDataResponse is the showshare.php cmd=getclientdata reply. Only the
// single-recipient case (index 0) is modeled — v1 shares one item with one
// person at a time.
type getClientDataResponse struct {
	Result struct {
		RC           string `xml:"rc,attr"`
		NumSharesOK  string `xml:"numsharesok,attr"`
		NumSharesDNE string `xml:"numsharesdne,attr"` // recipient has no LastPass account
		Email0       string `xml:"emailok0,attr"`
		PubKeyHex0   string `xml:"emailokpubkeyhex0,attr"`
	} `xml:"result"`
}

// getRecipientPubKey calls showshare.php cmd=getclientdata to obtain the
// recipient's RSA public key. Returns a descriptive error if the recipient has
// no shareable LastPass account (no public key).
func (c *Client) getRecipientPubKey(ctx context.Context, recipient, aid string) (*rsa.PublicKey, error) {
	form := url.Values{
		"cmd":            {"getclientdata"},
		"shareeusername": {recipient},
		"numaids":        {"1"},
		"aid0":           {aid},
		"method":         {"cli"},
		"lpversion":      {"4.0.0"},
		"token":          {c.session.Token},
	}
	res, err := c.postForm(ctx, "/showshare.php", form)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var parsed getClientDataResponse
	if err := xml.NewDecoder(res.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("decode getclientdata response: %w", err)
	}
	if parsed.Result.PubKeyHex0 == "" {
		return nil, fmt.Errorf("recipient %q has no LastPass sharing key (they may not have a LastPass account, or have never signed in)", recipient)
	}
	return parsePubKeyHex(parsed.Result.PubKeyHex0)
}

// ShareItem shares the given account with a single recipient by email. The
// item's fields are re-encrypted with a fresh per-share AES key, which is in
// turn RSA-encrypted with the recipient's public key. canReshare maps to the
// giveshare flag; message is an optional note to the recipient.
//
// The account must carry decrypted field values (Name/Username/Password/URL/
// Notes/Group) — pass the Account as returned by the vault read path.
func (c *Client) ShareItem(ctx context.Context, account *Account, recipient string, canReshare bool, message string) error {
	loggedIn, err := c.loggedIn(ctx)
	if err != nil {
		return err
	}
	if !loggedIn {
		return &AuthenticationError{"client not logged in"}
	}

	pub, err := c.getRecipientPubKey(ctx, recipient, account.ID)
	if err != nil {
		return err
	}

	sharingKey := make([]byte, 32)
	if _, err := rand.Read(sharingKey); err != nil {
		return fmt.Errorf("generate sharing key: %w", err)
	}
	wrappedKey, err := encryptSharingKeyForRecipient(sharingKey, pub)
	if err != nil {
		return err
	}

	// Re-encrypt each field with the sharing key. The URL keeps the same
	// sentinel-vs-real rule as upsert (Secure Notes classify on http://sn).
	enc := func(plain string) (string, error) { return encryptAESCBC(plain, sharingKey) }
	fields := map[string]func() (string, error){
		"name":     func() (string, error) { return enc(account.Name) },
		"username": func() (string, error) { return enc(account.Username) },
		"password": func() (string, error) { return enc(account.Password) },
		"extra":    func() (string, error) { return enc(account.Notes) },
		"grouping": func() (string, error) { return enc(account.Group) },
	}
	encField := map[string]string{}
	for k, fn := range fields {
		v, err := fn()
		if err != nil {
			return fmt.Errorf("encrypt %s for share: %w", k, err)
		}
		encField[k] = v
	}
	urlField := shareURLField(account.URL, sharingKey)
	urlVal, err := urlField()
	if err != nil {
		return fmt.Errorf("encrypt url for share: %w", err)
	}

	give := "0"
	if canReshare {
		give = "1"
	}
	p := "email0aid0"
	form := url.Values{
		"cmd":           {"share"},
		"sharemessage":  {message},
		"giveshare":     {give},
		"numemails":     {"1"},
		"numaids":       {"1"},
		"fromrole":      {"0"},
		"sharesyncpush": {"1"},
		"shareautopull": {"1"},
		"email0":        {recipient},
		// sharekeyenchex0: the sharing key RSA-wrapped for the recipient.
		"sharekeyenchex0":    {wrappedKey},
		"sharekeyenchexsig0": {""},
		// per (recipient,item) re-encrypted fields:
		p:                        {account.ID},
		p + "name":               {encField["name"]},
		p + "username":           {encField["username"]},
		p + "password":           {encField["password"]},
		p + "extra":              {encField["extra"]},
		p + "grouping":           {encField["grouping"]},
		p + "url":                {urlVal},
		p + "totp":               {""},
		p + "attachkey":          {""},
		p + "template":           {""},
		p + "numafid":            {"0"},
		p + "numotherafid":       {"0"},
		p + "numaccts_notes":     {"0"},
		p + "numaccts_usernames": {"0"},
		p + "numaccts_passwords": {"0"},
		"method":                 {"cli"},
		"lpversion":              {"4.0.0"},
		"token":                  {c.session.Token},
	}

	res, err := c.postForm(ctx, "/showshare.php", form)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return parseShareAck(res.Body, "share")
}

// PendingShare is one incoming, not-yet-accepted item share, decrypted with
// the account's own private key. It carries enough to display and to accept.
type PendingShare struct {
	AID         string
	SharerEmail string
	Name        string
	Username    string
	Password    string
	URL         string
	Group       string
	Notes       string

	sharingKey []byte // unwrapped; used to re-encrypt on accept
}

// PNDG record item indices (confirmed by live capture; see
// docs/individual-sharing.md). A record without attachments is 20 items.
const (
	pndgFieldsPerRecord = 20
	pndgAID             = 0
	pndgSharerHex       = 2
	pndgWrappedKey      = 5
	pndgName            = 7
	pndgGrouping        = 8
	pndgUsername        = 9
	pndgPassword        = 10
	pndgExtra           = 11
	pndgURL             = 19
)

// fetchPendingBlob downloads the vault blob with the web "include" parameters,
// which cause the server to append the PNDG (pending shares) chunk that the
// default cli fetch omits.
func (c *Client) fetchPendingBlob(ctx context.Context) ([]byte, error) {
	u := c.baseURL + EndpointGetAccts + "?" + url.Values{
		"mobile":                              {"1"},
		"b64":                                 {"1"},
		"shap":                                {"1"},
		"includependingsharedfolders":         {"1"},
		"includesharedfolderformfillprofiles": {"1"},
		"includeemergencyaccess":              {"1"},
		"includelinkedsharedfolders":          {"1"},
		"requestsrc":                          {"newvault"},
		"hasplugin":                           {"4.0.0"},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.log(ctx, "%s %s\n", req.Method, req.URL)
	res, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", u, res.Status)
	}
	b64, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	return decodeBase64(b64)
}

// ListPendingShares returns the incoming share offers not yet accepted, each
// decrypted with the account's private key. Requires OptPrivateKey (the account
// must have a sharing key pair).
func (c *Client) ListPendingShares(ctx context.Context) ([]PendingShare, error) {
	if c.session.OptPrivateKey == nil {
		return nil, fmt.Errorf("account has no sharing key pair; cannot read share offers")
	}
	blob, err := c.fetchPendingBlob(ctx)
	if err != nil {
		return nil, err
	}
	chunks, err := extractChunks(bytes.NewReader(blob))
	if err != nil {
		return nil, err
	}
	pndgID := chunkIDFromString("PNDG")
	var out []PendingShare
	for _, ch := range chunks {
		if ch.id != pndgID {
			continue
		}
		recs, err := parsePNDG(ch.payload, c.session.OptPrivateKey)
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	return out, nil
}

// parsePNDG splits a PNDG payload into pending-share records and decrypts each.
func parsePNDG(payload []byte, priv *rsa.PrivateKey) ([]PendingShare, error) {
	r := bytes.NewReader(payload)
	var items [][]byte
	for {
		it, err := readItem(r)
		if err != nil {
			break
		}
		items = append(items, it)
	}
	if len(items) == 0 || len(items)%pndgFieldsPerRecord != 0 {
		return nil, fmt.Errorf("unexpected PNDG layout: %d items (not a multiple of %d) — a record may carry attachments this build does not yet parse", len(items), pndgFieldsPerRecord)
	}
	var out []PendingShare
	for base := 0; base < len(items); base += pndgFieldsPerRecord {
		rec := items[base : base+pndgFieldsPerRecord]
		key, err := decryptSharingKey(string(rec[pndgWrappedKey]), priv)
		if err != nil {
			return nil, fmt.Errorf("share offer %s: %w", string(rec[pndgAID]), err)
		}
		dec := func(field []byte) (string, error) {
			if len(field) == 0 {
				return "", nil
			}
			return decryptItem(field, key)
		}
		ps := PendingShare{AID: string(rec[pndgAID]), sharingKey: key}
		if sharer, err := hex.DecodeString(string(rec[pndgSharerHex])); err == nil {
			ps.SharerEmail = string(sharer)
		}
		for _, f := range []struct {
			dst   *string
			idx   int
			label string
		}{
			{&ps.Name, pndgName, "name"},
			{&ps.Group, pndgGrouping, "grouping"},
			{&ps.Username, pndgUsername, "username"},
			{&ps.Password, pndgPassword, "password"},
			{&ps.Notes, pndgExtra, "extra"},
		} {
			v, err := dec(rec[f.idx])
			if err != nil {
				return nil, fmt.Errorf("share offer %s: decrypt %s: %w", ps.AID, f.label, err)
			}
			*f.dst = v
		}
		// URL in a PNDG record is AES-encrypted for a real URL, but the Secure
		// Note sentinel is stored as plaintext ("http://sn"), unlike a normal
		// ACCT chunk where it is hex-encoded. Handle all three.
		if u := rec[pndgURL]; len(u) > 0 && u[0] == '!' {
			v, err := decryptItem(u, key)
			if err != nil {
				return nil, fmt.Errorf("share offer %s: decrypt url: %w", ps.AID, err)
			}
			ps.URL = v
		} else if raw, err := hex.DecodeString(string(rec[pndgURL])); err == nil && isPrintableURL(raw) {
			ps.URL = string(raw)
		} else {
			ps.URL = string(rec[pndgURL])
		}
		out = append(out, ps)
	}
	return out, nil
}

// isPrintableURL reports whether b looks like a decoded URL string rather than
// coincidentally-valid-hex binary. Used to disambiguate a hex-encoded URL from
// a plaintext one in a PNDG record.
func isPrintableURL(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// AcceptShare accepts the pending offer for aid: it re-encrypts the offer's
// fields with the account's own vault key and uploads them via
// showacceptshare.php cmd=acceptshare. group overrides the destination folder
// (empty keeps the item's shared group).
func (c *Client) AcceptShare(ctx context.Context, aid, group string) error {
	pending, err := c.ListPendingShares(ctx)
	if err != nil {
		return err
	}
	var ps *PendingShare
	for i := range pending {
		if pending[i].AID == aid {
			ps = &pending[i]
			break
		}
	}
	if ps == nil {
		return fmt.Errorf("no pending share offer with id %s", aid)
	}

	key := c.session.EncryptionKey
	enc := func(plain string) (string, error) { return encryptAESCBC(plain, key) }
	grp := group
	if grp == "" {
		grp = ps.Group
	}
	fieldVals := map[string]string{}
	for name, plain := range map[string]string{
		"name": ps.Name, "grouping": grp, "username": ps.Username,
		"password": ps.Password, "extra": ps.Notes,
	} {
		v, err := enc(plain)
		if err != nil {
			return fmt.Errorf("re-encrypt %s: %w", name, err)
		}
		fieldVals[name] = v
	}
	urlVal, err := shareURLField(ps.URL, key)()
	if err != nil {
		return fmt.Errorf("re-encrypt url: %w", err)
	}

	// Accepted shares are read-only for the recipient, so all fields must be
	// set by showacceptshare itself (a follow-up upsert is rejected). newgroup
	// carries the encrypted group (a plaintext value corrupts the stored group).
	//
	// Known limitation: showacceptshare does not persist the item NAME via the
	// CLI protocol — the name is transmitted (confirmed: name.len below is
	// non-zero) but stored empty, while the group and body persist. The web
	// vault sets it through a worker-only request path we could not capture.
	// `vault shares offers` shows the name beforehand; the accepted item lands
	// with its body and group but an empty name. See docs/individual-sharing.md.
	c.log(ctx, "accept aid=%s name.len=%d group=%q\n", aid, len(ps.Name), grp)
	form := url.Values{
		"cmd":                   {"acceptshare"},
		"aid":                   {aid},
		"newgroup":              {fieldVals["grouping"]},
		"msgtosharer":           {""},
		"name":                  {fieldVals["name"]},
		"grouping":              {fieldVals["grouping"]},
		"username":              {fieldVals["username"]},
		"password":              {fieldVals["password"]},
		"extra":                 {fieldVals["extra"]},
		"url":                   {urlVal},
		"totp":                  {""},
		"attachkey":             {""},
		"integrity_fingerprint": {""},
		"data":                  {""},
		"method":                {"cli"},
		"lpversion":             {"4.0.0"},
		"token":                 {c.session.Token},
	}
	res, err := c.postForm(ctx, "/showacceptshare.php", form)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return parseShareAck(res.Body, "accept share")
}

// RejectShare declines the pending offer for aid.
func (c *Client) RejectShare(ctx context.Context, aid string) error {
	form := url.Values{
		"cmd":         {"acceptshare"},
		"rejectshare": {"1"},
		"aid":         {aid},
		"method":      {"cli"},
		"lpversion":   {"4.0.0"},
		"token":       {c.session.Token},
	}
	res, err := c.postForm(ctx, "/showacceptshare.php", form)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	return parseShareAck(res.Body, "reject share")
}

// shareURLField returns a closure producing the url field for a shared item:
// the Secure Note sentinel stays plaintext-hex (clients classify notes on it),
// every real URL is AES-encrypted with the sharing key. Mirrors upsert.
func shareURLField(rawURL string, key []byte) func() (string, error) {
	switch rawURL {
	case "http://sn", "http://group":
		return func() (string, error) { return hex.EncodeToString([]byte(rawURL)), nil }
	default:
		return func() (string, error) { return encryptAESCBC(rawURL, key) }
	}
}

// shareAck is the <xmlresponse><result rc="..."/> envelope the share endpoints
// return. Success codes contain "ok" (e.g. "shareok", "acceptshareok").
type shareAck struct {
	Result struct {
		RC  string `xml:"rc,attr"`
		Msg string `xml:"msg,attr"`
	} `xml:"result"`
	Error struct {
		Msg string `xml:"message,attr"`
	} `xml:"error"`
}

// parseShareAck decodes a share-endpoint response and returns an error unless
// the result code indicates success.
func parseShareAck(r interface{ Read([]byte) (int, error) }, op string) error {
	var ack shareAck
	if err := xml.NewDecoder(r).Decode(&ack); err != nil {
		return fmt.Errorf("decode %s response: %w", op, err)
	}
	rc := strings.ToLower(ack.Result.RC)
	if strings.Contains(rc, "ok") {
		return nil
	}
	detail := ack.Result.RC
	if ack.Error.Msg != "" {
		detail = ack.Error.Msg
	}
	return fmt.Errorf("%s failed: server replied %q", op, detail)
}
