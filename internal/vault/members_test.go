package vault

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// getInfoXML is a canned share.php getinfo response in the upstream shape
// (lastpass-cli xml.c xml_parse_share_getinfo): one admin owner, one
// read-only user with hidden passwords, one not-yet-accepted group.
const getInfoXML = `<?xml version="1.0" encoding="UTF-8"?>
<xmlresponse>
  <users>
    <item>
      <realname>Ada Admin</realname>
      <uid>101</uid>
      <group>0</group>
      <username>ada@example.com</username>
      <permissions>
        <readonly>0</readonly>
        <canadminister>1</canadminister>
        <give>1</give>
      </permissions>
      <outsideenterprise>0</outsideenterprise>
      <accepted>1</accepted>
    </item>
    <item>
      <realname></realname>
      <uid>102</uid>
      <group>0</group>
      <username>ro@example.com</username>
      <permissions>
        <readonly>1</readonly>
        <canadminister>0</canadminister>
        <give>0</give>
      </permissions>
      <outsideenterprise>1</outsideenterprise>
      <accepted>1</accepted>
    </item>
    <item>
      <uid>7</uid>
      <group>1</group>
      <username>helpdesk</username>
      <accepted>0</accepted>
    </item>
  </users>
</xmlresponse>`

func TestFetchMembers(t *testing.T) {
	var gotForm url.Values
	var gotCookie string
	mux := http.NewServeMux()
	mux.HandleFunc("/share.php", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		gotForm = r.PostForm
		if c, err := r.Cookie("PHPSESSID"); err == nil {
			gotCookie = c.Value
		}
		fmt.Fprint(w, getInfoXML)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	base, _ := url.Parse(server.URL)
	jar.SetCookies(base, []*http.Cookie{{Name: "PHPSESSID", Value: "sess-members"}})
	httpClient := &http.Client{Jar: jar}

	members, err := FetchMembers(context.Background(), httpClient, server.URL, "5001")
	if err != nil {
		t.Fatalf("FetchMembers: %v", err)
	}

	// Pin the upstream form fields (endpoints-share.c lastpass_share_getinfo).
	for key, want := range map[string]string{"sharejs": "1", "getinfo": "1", "id": "5001", "xmlr": "1"} {
		if got := gotForm.Get(key); got != want {
			t.Errorf("form field %s: got %q, want %q", key, got, want)
		}
	}
	if len(gotForm) != 4 {
		t.Errorf("form fields: got %v, want exactly sharejs/getinfo/id/xmlr", gotForm)
	}
	if gotCookie != "sess-members" {
		t.Errorf("PHPSESSID cookie: got %q", gotCookie)
	}

	want := []Member{
		{Username: "ada@example.com", RealName: "Ada Admin", ReadOnly: false, Admin: true, HidePasswords: false, Group: false, Accepted: true},
		{Username: "ro@example.com", ReadOnly: true, Admin: false, HidePasswords: true, Group: false, Accepted: true},
		{Username: "helpdesk", Group: true, HidePasswords: true, Accepted: false}, // missing <permissions> → atoi-zero booleans
	}
	if len(members) != len(want) {
		t.Fatalf("members: got %d (%+v), want %d", len(members), members, len(want))
	}
	for i := range want {
		if members[i] != want[i] {
			t.Errorf("member %d:\n got %+v\nwant %+v", i, members[i], want[i])
		}
	}
}

func TestFetchMembersHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer server.Close()
	_, err := FetchMembers(context.Background(), server.Client(), server.URL, "5001")
	if err == nil {
		t.Fatal("want error on 403")
	}
}

func TestFetchMembersBadXML(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "this is not xml")
	}))
	defer server.Close()
	_, err := FetchMembers(context.Background(), server.Client(), server.URL, "5001")
	if err == nil {
		t.Fatal("want error on non-XML body")
	}
}

// TestFetchMembersBadXMLHint verifies that a 200 response with non-XML body
// includes a hint about session expiry and shows the first bytes of the body.
func TestFetchMembersBadXMLHint(t *testing.T) {
	body := "Session expired — please log in again via the web vault."
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	defer server.Close()
	_, err := FetchMembers(context.Background(), server.Client(), server.URL, "5001")
	if err == nil {
		t.Fatal("want error on non-XML body")
	}
	if !strings.Contains(err.Error(), "vault session may have expired") {
		t.Errorf("error should hint about session expiry: %v", err)
	}
	// First ~100 bytes of the body should appear in the error.
	if !strings.Contains(err.Error(), body[:20]) {
		t.Errorf("error should include body preview: %v", err)
	}
}

// TestFetchMembersNoUsersElement verifies that a valid <xmlresponse> that
// contains no <users> element returns a descriptive error (distinct from a
// genuinely empty users list, which would be <users> with zero <item> children).
func TestFetchMembersNoUsersElement(t *testing.T) {
	const noUsersXML = `<?xml version="1.0" encoding="UTF-8"?>
<xmlresponse>
  <error>not_found</error>
</xmlresponse>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, noUsersXML)
	}))
	defer server.Close()
	_, err := FetchMembers(context.Background(), server.Client(), server.URL, "5001")
	if err == nil {
		t.Fatal("want error when <users> element is absent")
	}
	if !strings.Contains(err.Error(), "no users element") {
		t.Errorf("error should mention missing users element: %v", err)
	}
}

// TestFetchMembersEmptyUsersList verifies that <users> with zero <item>
// children returns an empty (non-nil) slice, not an error.
func TestFetchMembersEmptyUsersList(t *testing.T) {
	const emptyUsersXML = `<?xml version="1.0" encoding="UTF-8"?>
<xmlresponse>
  <users>
  </users>
</xmlresponse>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, emptyUsersXML)
	}))
	defer server.Close()
	members, err := FetchMembers(context.Background(), server.Client(), server.URL, "5001")
	if err != nil {
		t.Fatalf("want no error for empty users list, got: %v", err)
	}
	if len(members) != 0 {
		t.Errorf("want empty members slice, got %v", members)
	}
}

func TestXMLBool(t *testing.T) {
	cases := map[string]bool{"1": true, "0": false, "": false, "2": true, " 1 ": true, "yes": false}
	for in, want := range cases {
		if got := xmlBool(in); got != want {
			t.Errorf("xmlBool(%q) = %v, want %v", in, got, want)
		}
	}
}
