package server

import (
	"sync"

	"fileline/internal/config"
	"fileline/internal/translations"
)

// maxGuestPages bounds the cache; the key space is languages x appearance settings, so it is only
// reached when an admin keeps changing the appearance.
const maxGuestPages = 256

// guestPageKey holds every input that shapes a page rendered for a visitor who is not logged in.
// Settings are part of the key, so changing them needs no invalidation.
type guestPageKey struct {
	name, title, lang         string
	theme, accentHex, logo    string
	blockIndexing, minify, gz bool
}

type guestPage struct {
	body []byte // already gzip-compressed when the key says so
}

// guestPageCache keeps the finished bytes of the 404 and login pages: they are identical for all
// visitors, and the 404 page is what bots probing for files hit most.
type guestPageCache struct {
	mu    sync.RWMutex
	pages map[guestPageKey]guestPage
}

func (c *guestPageCache) get(key guestPageKey) (guestPage, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	p, ok := c.pages[key]
	return p, ok
}

func (c *guestPageCache) put(key guestPageKey, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pages == nil || len(c.pages) >= maxGuestPages {
		c.pages = make(map[guestPageKey]guestPage)
	}
	c.pages[key] = guestPage{body: append([]byte(nil), body...)}
}

// newGuestPageKey reports whether the page is the same for every guest and returns its cache key.
// Any template value it does not know about makes the page uncacheable.
func newGuestPageKey(name string, data map[string]interface{}, lang string, minify, gz bool) (guestPageKey, bool) {
	if name != "404.html" && name != "login.html" {
		return guestPageKey{}, false
	}
	// lang can come from a cookie: only known values may create entries.
	if !translations.IsAvailable(lang) {
		return guestPageKey{}, false
	}
	for k, v := range data {
		switch k {
		case "Title", "Config", "Language", "Languages", "LanguageNames":
		default:
			if v != "" {
				return guestPageKey{}, false
			}
		}
	}
	cfg, ok := data["Config"].(config.ConfigView)
	if !ok {
		return guestPageKey{}, false
	}
	title, _ := data["Title"].(string)
	return guestPageKey{
		name: name, title: title, lang: lang,
		theme: cfg.Theme, accentHex: cfg.CustomAccentHex, logo: cfg.CustomLogo,
		blockIndexing: cfg.BlockIndexing, minify: minify, gz: gz,
	}, true
}
