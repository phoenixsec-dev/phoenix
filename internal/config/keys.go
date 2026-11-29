package config

import (
	"bytes"
	"encoding/json"
	"strings"
)

// keyInfo is what the config file holds at one key.
type keyInfo struct {
	null     bool
	children bool // an object with something in it
}

// indexKeys lists every key path in a config file, lowercased because the
// decoder ignores case. "" is the file itself. A key that appears twice counts
// once, with everything under both. Call it only on JSON that parsed.
func indexKeys(data []byte) map[string]keyInfo {
	out := map[string]keyInfo{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	indexValue(dec, "", out)
	return out
}

// indexValue reads one value at path.
func indexValue(dec *json.Decoder, path string, out map[string]keyInfo) {
	tok, err := dec.Token()
	if err != nil {
		return
	}
	info := out[path]
	info.null = tok == nil
	if tok == json.Delim('{') {
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return
			}
			info.children = true
			name, _ := key.(string)
			into := out
			if name == "" || strings.Contains(name, ".") {
				into = map[string]keyInfo{} // not a setting, and it would look like another key
			}
			indexValue(dec, strings.TrimPrefix(path+"."+strings.ToLower(name), "."), into)
		}
		_, _ = dec.Token()
	}
	if tok == json.Delim('[') {
		for dec.More() {
			indexValue(dec, path+"[]", map[string]keyInfo{}) // nothing asks what is in a list
		}
		_, _ = dec.Token()
	}
	out[path] = info
}

// IsSet reports whether the config file has this setting ("dashboard.reveal").
func (c *Config) IsSet(path string) bool {
	_, ok := c.keys[path]
	return ok
}

// IsNull reports whether the config file sets it to null.
func (c *Config) IsNull(path string) bool { return c.keys[path].null }

// HasKeys reports whether the block holds anything; "" is the whole file.
func (c *Config) HasKeys(path string) bool { return c.keys[path].children }
