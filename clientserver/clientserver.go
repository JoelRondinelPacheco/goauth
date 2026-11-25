package clientserver

import "net/url"

type Client interface {
	ID() string
	RedirectURIs() []url.URL
}

func AuthRequest() {
}
