package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

type configField struct {
	name  string
	value json.RawMessage
}

// Read fields in order rather than into a map: a map would silently erase
// duplicate keys before they can be checked.
func configObjectFields(data []byte) ([]configField, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if token != json.Delim('{') {
		return nil, fmt.Errorf("configuration value must be an object")
	}
	var fields []configField
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := token.(string)
		if !ok {
			return nil, fmt.Errorf("configuration field name must be a string")
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields = append(fields, configField{name: name, value: value})
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	return fields, nil
}

func configNull(data []byte) bool {
	return bytes.Equal(bytes.TrimSpace(data), []byte("null"))
}

// Map entries use exact, case-sensitive keys, matching encoding/json's map
// behavior. This is used for handler names and multiplex SNI map entries.
func rejectDuplicateMapEntries(data []byte, label string) error {
	if configNull(data) {
		return nil
	}
	fields, err := configObjectFields(data)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		if seen[field.name] {
			return fmt.Errorf("duplicate %s entry %q", label, field.name)
		}
		seen[field.name] = true
	}
	return nil
}

// Conf.UnmarshalJSON checks duplicate handler maps and names before decoding;
// otherwise a later duplicate could silently replace a secure handler.
func (c *Conf) UnmarshalJSON(data []byte) error {
	if configNull(data) {
		return nil // Preserve encoding/json's legacy handling of a null root.
	}
	fields, err := configObjectFields(data)
	if err != nil {
		return err
	}
	seenHandlerMap := false
	for _, field := range fields {
		if strings.EqualFold(field.name, "handler_map") {
			if seenHandlerMap {
				return fmt.Errorf("duplicate handler_map field %q", field.name)
			}
			seenHandlerMap = true
			if err := rejectDuplicateMapEntries(field.value, "handler_map"); err != nil {
				return err
			}
		}
	}
	type configAlias Conf
	return json.Unmarshal(data, (*configAlias)(c))
}

// rejectUnknownOrDuplicateFields uses EqualFold because encoding/json matches
// struct fields case-insensitively. Limit the accepted fields first, so even a
// hostile object cannot create an unbounded quadratic comparison set.
func rejectUnknownOrDuplicateFields(fields []configField, label string, known []string) error {
	seen := make(map[string]bool, len(known))
	for _, field := range fields {
		canonical := ""
		for _, name := range known {
			if strings.EqualFold(field.name, name) {
				canonical = name
				break
			}
		}
		if canonical == "" {
			return fmt.Errorf("unknown %s field %q", label, field.name)
		}
		if seen[canonical] {
			return fmt.Errorf("duplicate %s field %q", label, field.name)
		}
		seen[canonical] = true
	}
	return nil
}

// UnmarshalJSON rejects unknown/duplicate handler fields: otherwise a
// misspelled or overwritten "sec" can silently select the plaintext default.
func (h *HandlerConf) UnmarshalJSON(data []byte) error {
	if configNull(data) {
		return fmt.Errorf("handler configuration cannot be null")
	}
	fields, err := configObjectFields(data)
	if err != nil {
		return err
	}
	if err := rejectUnknownOrDuplicateFields(fields, "handler", []string{"mode", "sec", "filters", "routers"}); err != nil {
		return err
	}
	type handlerConfig HandlerConf
	return json.Unmarshal(data, (*handlerConfig)(h))
}

// UnmarshalJSON distinguishes invalid null/duplicate security settings from
// the legacy omitted/empty mode, which intentionally means no security.
func (s *SecConf) UnmarshalJSON(data []byte) error {
	if configNull(data) {
		return fmt.Errorf("security configuration cannot be null")
	}
	fields, err := configObjectFields(data)
	if err != nil {
		return err
	}
	known := []string{"sec_mode", "chacha_key", "key", "cert", "allow_insecure", "server_name", "pk", "fall_back", "server_names", "default_sec", "sni_map"}
	if err := rejectUnknownOrDuplicateFields(fields, "security", known); err != nil {
		return err
	}
	for _, field := range fields {
		if strings.EqualFold(field.name, "sec_mode") && configNull(field.value) {
			return fmt.Errorf("security sec_mode cannot be null")
		}
		if strings.EqualFold(field.name, "sni_map") {
			if err := rejectDuplicateMapEntries(field.value, "sni_map"); err != nil {
				return err
			}
		}
	}
	// The alias avoids calling this method recursively for the same object;
	// nested *SecConf values still use this method.
	type securityConfig SecConf
	return json.Unmarshal(data, (*securityConfig)(s))
}
