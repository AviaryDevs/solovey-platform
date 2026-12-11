package brokerframe

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

type protocolFixture struct {
	Value string `json:"value"`
}

func TestStrictProtocolRejectsMalformedAndUnboundedFrames(t *testing.T) {
	for name, data := range map[string][]byte{
		"unknown":   []byte(`{"value":"ok","command":"id"}`),
		"duplicate": []byte(`{"value":"one","value":"two"}`),
		"multiple":  []byte(`{"value":"one"}{"value":"two"}`),
		"truncated": append([]byte{0, 0, 0, 20}, []byte(`{"value":"x"}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			var target protocolFixture
			var err error
			if name == "truncated" {
				err = ReadFrame(bytes.NewReader(data), &target, 1024)
			} else {
				err = DecodeStrict(data, &target)
			}
			if err == nil {
				t.Fatalf("unsafe payload accepted: %s", data)
			}
		})
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], 1025)
	if err := ReadFrame(bytes.NewReader(header[:]), &protocolFixture{}, 1024); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if err := WriteFrame(&bytes.Buffer{}, strings.Repeat("x", 1025), 1024); err == nil {
		t.Fatal("oversized response frame accepted")
	}
	deep := []byte(strings.Repeat("[", maxJSONDepth+2) + "0" + strings.Repeat("]", maxJSONDepth+2))
	var target any
	if err := DecodeStrict(deep, &target); err == nil {
		t.Fatal("excessively nested JSON accepted")
	}
}
