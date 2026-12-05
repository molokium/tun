package core

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Keep legacy router decoding, but reject ambiguous opt-in reset settings.
func (r *RouterConf) UnmarshalJSON(data []byte) error {
	if configNull(data) {
		return nil // Preserve encoding/json's existing null handling.
	}
	fields, err := configObjectFields(data)
	if err != nil {
		return err
	}
	seen := false
	for _, field := range fields {
		if strings.EqualFold(field.name, "reset_on_exhaustion_pool_size") {
			if seen {
				return fmt.Errorf("duplicate reset_on_exhaustion_pool_size field %q", field.name)
			}
			seen = true
			if configNull(field.value) {
				return fmt.Errorf("reset_on_exhaustion_pool_size cannot be null")
			}
		}
	}
	type routerConfig RouterConf
	return json.Unmarshal(data, (*routerConfig)(r))
}
