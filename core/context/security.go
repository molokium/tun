package context

import (
	"fmt"
	"tun/core"
)

// validateSecurityModes runs before constructing handlers or starting any
// listener/dialer. Plaintext is allowed only for the documented explicit
// "none" and legacy omitted/empty mode, never for unknown mode strings.
func validateSecurityModes(config core.Conf) error {
	for tag, handler := range config.HandlerMap {
		security := handler.SecObj
		switch security.SecMode {
		case "", "none", "tls-client", "tls-server", "utls":
			continue
		case "multiplex":
			if security.DefaultSec == nil {
				return fmt.Errorf("handler %q multiplex default_sec must be set", tag)
			}
			if err := validateMultiplexMode(*security.DefaultSec); err != nil {
				return fmt.Errorf("handler %q multiplex default_sec: %w", tag, err)
			}
			for name, entry := range security.SniMapp {
				if entry == nil {
					return fmt.Errorf("handler %q multiplex SNI %q security configuration must not be null", tag, name)
				}
				if err := validateMultiplexMode(*entry); err != nil {
					return fmt.Errorf("handler %q multiplex SNI %q: %w", tag, name, err)
				}
			}
		default:
			return fmt.Errorf("handler %q has unsupported security mode %q", tag, security.SecMode)
		}
	}
	return nil
}

func validateMultiplexMode(security core.SecConf) error {
	switch security.SecMode {
	case "", "none", "tls-server", "utls":
		return nil
	default:
		return fmt.Errorf("unsupported multiplex security mode %q", security.SecMode)
	}
}
