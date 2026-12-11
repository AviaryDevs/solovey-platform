// Package brokerframe implements bounded framing and strict JSON decoding for
// the local broker transport.
package brokerframe

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	maxJSONDepth       = 64
	maxJSONMembers     = 4096
	maxJSONStringBytes = 1 << 20
)

func WriteFrame(writer io.Writer, value any, limit int) error {
	data, err := MarshalFrame(value, limit)
	if err != nil {
		return err
	}
	return WriteFrameBytes(writer, data)
}

func MarshalFrame(value any, limit int) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > limit {
		return nil, fmt.Errorf("broker frame requires %d bytes; limit is %d bytes", len(data), limit)
	}
	return data, nil
}

func WriteFrameBytes(writer io.Writer, data []byte) error {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(data)))
	if _, err := writer.Write(header[:]); err != nil {
		return err
	}
	_, err := writer.Write(data)
	return err
}

func ReadFrame(reader io.Reader, target any, limit int) error {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return err
	}
	length := int(binary.BigEndian.Uint32(header[:]))
	if length <= 0 || length > limit {
		return errors.New("broker frame length is invalid")
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(reader, data); err != nil {
		return err
	}
	return DecodeStrict(data, target)
}

func DecodeStrict(data []byte, target any) error {
	if err := ValidateJSON(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("multiple JSON values are forbidden")
	}
	return nil
}

func ValidateJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	count := 0
	if err := walkJSON(decoder, 0, &count); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("multiple JSON values are forbidden")
	}
	return nil
}

func walkJSON(decoder *json.Decoder, depth int, count *int) error {
	if depth > maxJSONDepth {
		return errors.New("JSON nesting is too deep")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	*count++
	if *count > maxJSONMembers {
		return errors.New("JSON member cardinality is too large")
	}
	if text, ok := token.(string); ok && len(text) > maxJSONStringBytes {
		return errors.New("JSON string is too large")
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			if keyErr != nil {
				return keyErr
			}
			key, ok := keyToken.(string)
			if !ok || len(key) > 128 {
				return errors.New("JSON object key is invalid")
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			*count++
			if *count > maxJSONMembers {
				return errors.New("JSON member cardinality is too large")
			}
			if err := walkJSON(decoder, depth+1, count); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("JSON object is not terminated")
		}
	case '[':
		for decoder.More() {
			if err := walkJSON(decoder, depth+1, count); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("JSON array is not terminated")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}
