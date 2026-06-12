package enterprise

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"
)

func TestGetGroupsListShape(t *testing.T) {
	// Official doc shape: {"<name>": ["user1", ...]}.
	var gotReq map[string]any
	c := newTestClient(t, captureHandler(t, &gotReq, `{"status":"OK","Users":{},"Groups":{
		"Ops":["a@x.com","b@x.com"],
		"Admins":["root@x.com"],
		"Empty":[]
	}}`))

	groups, err := c.GetGroups(context.Background())
	if err != nil {
		t.Fatalf("GetGroups: %v", err)
	}
	if gotReq["cmd"] != "getuserdata" {
		t.Errorf("cmd = %v, want getuserdata (groups ride on getuserdata)", gotReq["cmd"])
	}
	want := []Group{
		{Name: "Admins", Users: []string{"root@x.com"}},
		{Name: "Empty", Users: []string{}},
		{Name: "Ops", Users: []string{"a@x.com", "b@x.com"}},
	}
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("groups = %+v\nwant    %+v", groups, want)
	}
}

func TestGetGroupsObjectShape(t *testing.T) {
	// lpconnector's LastPassGroup shape: {"name": ..., "users": [...]}.
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","Groups":{
			"Ops":{"name":"Ops","users":["a@x.com"]},
			"NoName":{"users":["b@x.com"]}
		}}`)
	})

	groups, err := c.GetGroups(context.Background())
	if err != nil {
		t.Fatalf("GetGroups: %v", err)
	}
	want := []Group{
		{Name: "NoName", Users: []string{"b@x.com"}},
		{Name: "Ops", Users: []string{"a@x.com"}},
	}
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("groups = %+v\nwant    %+v", groups, want)
	}
}

func TestGetGroupsMissingKey(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","Users":{}}`)
	})
	groups, err := c.GetGroups(context.Background())
	if err != nil {
		t.Fatalf("GetGroups: %v", err)
	}
	if len(groups) != 0 {
		t.Errorf("groups = %+v, want empty", groups)
	}
}

func TestSyncGroupsPayload(t *testing.T) {
	tests := []struct {
		name        string
		add, remove []string
		wantChange  map[string]any
	}{
		{
			name: "add and remove",
			add:  []string{"Ops"}, remove: []string{"Old"},
			wantChange: map[string]any{"username": "u@x.com", "add": []any{"Ops"}, "del": []any{"Old"}},
		},
		{
			name:       "add only omits del",
			add:        []string{"Ops"},
			wantChange: map[string]any{"username": "u@x.com", "add": []any{"Ops"}},
		},
		{
			name:       "remove only omits add",
			remove:     []string{"Ops"},
			wantChange: map[string]any{"username": "u@x.com", "del": []any{"Ops"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotReq map[string]any
			c := newTestClient(t, captureHandler(t, &gotReq, `{"status":"OK"}`))

			if err := c.SyncGroups(context.Background(), "u@x.com", tt.add, tt.remove); err != nil {
				t.Fatalf("SyncGroups: %v", err)
			}
			// Deliberate plan deviation: lpconnector's wire command, not
			// the plan's "syncgroups".
			if gotReq["cmd"] != "batchchangegrp" {
				t.Errorf("cmd = %v, want batchchangegrp", gotReq["cmd"])
			}
			wantData := []any{tt.wantChange}
			if !reflect.DeepEqual(gotReq["data"], wantData) {
				t.Errorf("data = %v, want %v", gotReq["data"], wantData)
			}
		})
	}
}

func TestSyncGroupsFailEnvelope(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"FAIL","error":"unknown group"}`)
	})
	err := c.SyncGroups(context.Background(), "u@x.com", []string{"Nope"}, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *APIError", err)
	}
}

// TestGetGroupsUnknownValueShape pins that a group value of an unexpected
// JSON type keeps the key as the name instead of failing the call.
func TestGetGroupsUnknownValueShape(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","Groups":{"Weird":42}}`)
	})
	groups, err := c.GetGroups(context.Background())
	if err != nil {
		t.Fatalf("GetGroups: %v", err)
	}
	want := []Group{{Name: "Weird"}}
	if !reflect.DeepEqual(groups, want) {
		t.Errorf("groups = %+v, want %+v", groups, want)
	}
}
