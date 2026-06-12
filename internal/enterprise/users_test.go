package enterprise

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"
)

// captureHandler records each decoded request body and replies with response.
func captureHandler(t *testing.T, got *map[string]any, response string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(got); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		fmt.Fprint(w, response)
	}
}

func TestGetUsersParsing(t *testing.T) {
	var gotReq map[string]any
	// uid-keyed map, out of order; disabled as bool, number, and string;
	// one undecodable entry that must be skipped.
	c := newTestClient(t, captureHandler(t, &gotReq, `{"status":"OK","Users":{
		"301":{"username":"zoe@x.com","fullname":"Zoe","disabled":1,"neverloggedin":true,"last_login":"2026-01-02 03:04:05","groups":["Admins"]},
		"100":{"username":"al@x.com","disabled":false},
		"205":{"username":"mid@x.com","disabled":"0","last_login":1767312000},
		"999":"not-an-object"
	}}`))

	users, err := c.GetUsers(context.Background(), "")
	if err != nil {
		t.Fatalf("GetUsers: %v", err)
	}
	if gotReq["cmd"] != "getuserdata" {
		t.Errorf("cmd = %v, want getuserdata", gotReq["cmd"])
	}
	if data, ok := gotReq["data"].(map[string]any); !ok || len(data) != 0 {
		t.Errorf("data = %v, want empty object", gotReq["data"])
	}

	want := []User{
		{Username: "al@x.com"},
		{Username: "mid@x.com", LastLogin: "1767312000"},
		{Username: "zoe@x.com", FullName: "Zoe", Disabled: true, NeverLoggedIn: true,
			LastLogin: "2026-01-02 03:04:05", Groups: []string{"Admins"}},
	}
	if !reflect.DeepEqual(users, want) {
		t.Errorf("users = %+v\nwant    %+v", users, want)
	}
}

func TestGetUsersFilterPassthrough(t *testing.T) {
	var gotReq map[string]any
	c := newTestClient(t, captureHandler(t, &gotReq,
		`{"status":"OK","Users":{"7":{"username":"bob@x.com","disabled":false}}}`))

	users, err := c.GetUsers(context.Background(), "bob@x.com")
	if err != nil {
		t.Fatalf("GetUsers: %v", err)
	}
	wantData := map[string]any{"username": "bob@x.com"}
	if !reflect.DeepEqual(gotReq["data"], wantData) {
		t.Errorf("data = %v, want %v", gotReq["data"], wantData)
	}
	if len(users) != 1 || users[0].Username != "bob@x.com" {
		t.Errorf("users = %+v", users)
	}
}

func TestGetUsersNoUsersKey(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK"}`)
	})
	users, err := c.GetUsers(context.Background(), "nobody@x.com")
	if err != nil {
		t.Fatalf("GetUsers: %v", err)
	}
	if len(users) != 0 {
		t.Errorf("users = %+v, want empty", users)
	}
}

func TestSetUserDisabledPayload(t *testing.T) {
	for _, disabled := range []bool{true, false} {
		var gotReq map[string]any
		c := newTestClient(t, captureHandler(t, &gotReq, `{"status":"OK"}`))

		if err := c.SetUserDisabled(context.Background(), "u@x.com", disabled); err != nil {
			t.Fatalf("SetUserDisabled(%v): %v", disabled, err)
		}
		if gotReq["cmd"] != "disableduser" {
			t.Errorf("cmd = %v, want disableduser", gotReq["cmd"])
		}
		wantData := map[string]any{"username": "u@x.com", "disabled": disabled}
		if !reflect.DeepEqual(gotReq["data"], wantData) {
			t.Errorf("data = %v, want %v", gotReq["data"], wantData)
		}
	}
}

func TestDeleteUserPayload(t *testing.T) {
	var gotReq map[string]any
	c := newTestClient(t, captureHandler(t, &gotReq, `{"status":"OK"}`))

	if err := c.DeleteUser(context.Background(), "u@x.com", DeleteActionRemove); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if gotReq["cmd"] != "deluser" {
		t.Errorf("cmd = %v, want deluser", gotReq["cmd"])
	}
	wantData := map[string]any{"username": "u@x.com", "deleteaction": float64(1)}
	if !reflect.DeepEqual(gotReq["data"], wantData) {
		t.Errorf("data = %v, want %v", gotReq["data"], wantData)
	}
}

func TestDeleteUserInvalidAction(t *testing.T) {
	called := false
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		called = true
		fmt.Fprint(w, `{"status":"OK"}`)
	})
	if err := c.DeleteUser(context.Background(), "u@x.com", 3); err == nil {
		t.Fatal("DeleteUser(3): want error")
	}
	if called {
		t.Error("invalid action still hit the API")
	}
}

func TestUsersFailEnvelope(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"FAIL","errors":["no such user"]}`)
	})
	_, err := c.GetUsers(context.Background(), "ghost@x.com")
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *APIError", err)
	}
	if len(apiErr.Errors) != 1 || apiErr.Errors[0] != "no such user" {
		t.Errorf("APIError.Errors = %v", apiErr.Errors)
	}
}
