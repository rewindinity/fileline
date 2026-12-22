package translations

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
)

//go:embed *.json
var translationsFS embed.FS

var (
	// translations is replaced as a whole by Load and never mutated, so readers need no lock.
	translations atomic.Pointer[map[string]map[string]interface{}]
)

func init() {
	_ = Load()
}

// FS returns the underlying embed.FS containing all translation files.
func FS() embed.FS {
	return translationsFS
}

// Load hydrates all embedded language packs into memory.
func Load() error {
	entries, err := translationsFS.ReadDir(".")
	if err != nil {
		return fmt.Errorf("reading translations directory: %w", err)
	}

	newTrans := make(map[string]map[string]interface{})
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		data, err := translationsFS.ReadFile(entry.Name())
		if err != nil {
			return fmt.Errorf("reading translation file %s: %w", entry.Name(), err)
		}

		var trans map[string]interface{}
		if err := json.Unmarshal(data, &trans); err != nil {
			return fmt.Errorf("unmarshaling translation file %s: %w", entry.Name(), err)
		}

		lang := strings.TrimSuffix(entry.Name(), ".json")
		newTrans[lang] = trans
	}

	translations.Store(&newTrans)
	return nil
}

func loaded() map[string]map[string]interface{} {
	if p := translations.Load(); p != nil {
		return *p
	}
	return nil
}

// Get returns a translation dictionary for the requested language.
func Get(lang string) map[string]interface{} {
	all := loaded()
	if trans, ok := all[lang]; ok {
		return trans
	}
	if trans, ok := all["en"]; ok {
		return trans
	}
	return make(map[string]interface{})
}

// GetString returns a direct string translation or the key itself as fallback.
func GetString(lang, key string) string {
	trans := Get(lang)
	if val, ok := trans[key]; ok {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return key
}

// Has reports whether key is a known UI string.
func Has(key string) bool {
	_, ok := Get("en")[key]
	return ok
}

// LanguageNames maps language codes to their native names.
var LanguageNames = map[string]string{
	"en": "English",
	"pl": "Polski",
	"cz": "Čeština",
	"sk": "Slovenčina",
	"de": "Deutsch",
	"nl": "Nederlands",
	"it": "Italiano",
	"fr": "Français",
	"es": "Español",
}

// IsAvailable reports whether a language pack is loaded for lang.
func IsAvailable(lang string) bool {
	_, ok := loaded()[lang]
	return ok
}

// AvailableLanguages returns currently loaded language codes in deterministic sorted order.
func AvailableLanguages() []string {
	all := loaded()
	langs := make([]string, 0, len(all))
	for lang := range all {
		langs = append(langs, lang)
	}
	sort.Strings(langs)
	return langs
}
