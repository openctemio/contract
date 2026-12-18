package secretref

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func connectorRef(id string) Ref {
	return Ref{ID: id, Kind: KindConnectorKey, Class: ClassTarget, Ref: "0193a3f2-7c1e-7b4c-9d1a-2f6e8c4b5a44",
		Audience: []string{AudienceEndpoint}, Consumer: ConsumerConnector, Local: LocalNever, Required: true}
}

func TestConnectorKeyRef(t *testing.T) {
	s := Set{V: Version, Local: LocalNever, Refs: []Ref{connectorRef("c1")}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !KnownKind(KindConnectorKey) || ClassOf(KindConnectorKey) != ClassTarget || ConsumerOf(KindConnectorKey) != ConsumerConnector {
		t.Fatal("connector_key is a known target kind consumed by the connector handler")
	}
	cases := map[string]func(*Ref){
		"provider class":     func(r *Ref) { r.Class = ClassProvider },
		"to a tool":          func(r *Ref) { r.Consumer = ConsumerTool; r.Slot = "key" },
		"to the forwarder":   func(r *Ref) { r.Consumer = ConsumerForwarder },
		"with a slot":        func(r *Ref) { r.Slot = "key" },
		"to the targets":     func(r *Ref) { r.Audience = []string{AudienceTargets} },
		"two audiences":      func(r *Ref) { r.Audience = []string{AudienceEndpoint, AudienceTargets} },
		"local allowed":      func(r *Ref) { r.Local = LocalAllow },
		"local only":         func(r *Ref) { r.Local = LocalOnly },
		"optional":           func(r *Ref) { r.Required = false },
		"no integration ref": func(r *Ref) { r.Ref = "" },
	}
	for name, mod := range cases {
		r := connectorRef("c1")
		mod(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestConnectorKeyValue(t *testing.T) {
	ref := connectorRef("c1")
	good := `{"access_key":"0123456789abcdef0123456789abcdef","secret_key":"fedcba9876543210fedcba9876543210"}`
	v, err := DecodeConnectorKey(json.RawMessage(good))
	if err != nil || v.AccessKey == "" || v.SecretKey == "" {
		t.Fatalf("%v %v", v, err)
	}
	if err := ValidateValue(ref, json.RawMessage(good)); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprint(v), fmt.Sprintf("%v %+v %#v", v, v, v)} {
		if strings.Contains(out, "0123456789abcdef") || strings.Contains(out, "fedcba98") {
			t.Fatal("a connector key printed its value")
		}
	}
	bad := map[string]string{
		"no secret":         `{"access_key":"abc"}`,
		"empty access":      `{"access_key":"","secret_key":"abc"}`,
		"unknown member":    `{"access_key":"a","secret_key":"b","url":"https://x"}`,
		"header separator":  `{"access_key":"a; secretkey=x","secret_key":"b"}`,
		"control character": `{"access_key":"a\r\nX: y","secret_key":"b"}`,
		"too long":          `{"access_key":"` + strings.Repeat("a", MaxConnectorKeyLen+1) + `","secret_key":"b"}`,
		"trailing data":     good + `{}`,
	}
	for name, raw := range bad {
		_, err := DecodeConnectorKey(json.RawMessage(raw))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "secretkey=x") {
			t.Errorf("%s: the error repeats the value", name)
		}
	}
}
