package main

// The broker's side of GitHub App leases (github.go): mint a token for the
// lease's repository, renew it before GitHub expires it, revoke it when the
// lease ends.

import (
	"context"
	"net/http"
	"time"
)

func (b *broker) github() *http.Client {
	return &http.Client{Transport: b.proxy.upstream, Timeout: 30 * time.Second}
}

// mintLease asks the tab to sign a JWT for the lease (renew: the tab's id for
// an approval it already gave) and trades it for the repository's token. The
// JWT is dropped as soon as the token is back.
func (b *broker) mintLease(k *known, l *lease, info *rexInfo, renew string) (*credential, time.Duration, error) {
	req := l.req
	if req.Perms == nil {
		req.Perms = leasePerms
	}
	jwt, ttl, leaseID, err := b.ask.sign(k, req, info, renew)
	if err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	t, err := mintAppToken(ctx, b.github(), jwt, l.repo, req.Perms)
	if err != nil {
		return nil, 0, err
	}
	c := *k.shape
	c.Secret, c.placeholder = t.Token, k.placeholder()
	b.mu.Lock()
	l.perms, l.tokenExp, l.renewID = t.Perms, t.Expires, leaseID
	b.mu.Unlock()
	return &c, ttl, nil
}

// renewLoop keeps a lease's token fresh: GitHub's last at most an hour, a
// lease may last the session. A renewal the tab refuses (it was reloaded,
// or the approval it remembers ran out) ends the lease.
func (b *broker) renewLoop(l *lease) {
	for {
		b.mu.Lock()
		wait := time.Until(l.tokenExp) - 5*time.Minute
		renew := l.renewID
		b.mu.Unlock()
		if wait < 30*time.Second {
			wait = 30 * time.Second
		}
		time.Sleep(wait)
		b.mu.Lock()
		current := b.leases[l.key] == l && l.live(b.now())
		b.mu.Unlock()
		if !current {
			return
		}
		info := b.session
		if l.req.Pane != nil {
			info.Pane, info.App = l.req.Pane.Label, l.req.Pane.App
		}
		c, _, err := b.mintLease(l.known, l, &info, renew)
		if err != nil {
			b.endLease(l, "couldn't be renewed: "+err.Error())
			return
		}
		b.mu.Lock()
		old := l.cred
		l.cred = c
		b.mu.Unlock()
		revokeAppToken(b.github(), old.Secret)
		b.logf(true, "renewed the token for %s", l.known.label(l.repo))
	}
}

// dropLease ends a lease (false if it already ended), revoking an App's token.
func (b *broker) dropLease(l *lease) bool {
	b.mu.Lock()
	if b.leases[l.key] != l {
		b.mu.Unlock()
		return false
	}
	delete(b.leases, l.key)
	c := l.cred
	b.mu.Unlock()
	if l.known.isApp() && c != nil {
		revokeAppToken(b.github(), c.Secret)
	}
	b.poke()
	return true
}

func (b *broker) endLease(l *lease, why string) {
	if b.dropLease(l) {
		b.logf(false, "%s %s", l.known.label(l.repo), why)
	}
}

// janitor ends leases whose time is up, so an App's token is revoked then,
// not at the next request.
func (b *broker) janitor() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-b.done:
			return
		case <-t.C:
		}
		b.mu.Lock()
		var over []*lease
		for _, l := range b.leases {
			if !l.live(b.now()) {
				over = append(over, l)
			}
		}
		b.mu.Unlock()
		for _, l := range over {
			b.endLease(l, "expired")
		}
	}
}

// repoFor works out which repository a request to GitHub is about: its path
// says for the REST API and git; otherwise (GraphQL, /user) the pane's
// folder; otherwise the App's most recent lease.
func (b *broker) repoFor(k *known, hostport, path string, pane *paneInfo) string {
	if r := repoOfRequest(hostport, path); r != "" {
		return r
	}
	if pane != nil {
		if r := repoOfDir(pane.Cwd); r != "" {
			return r
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var best *lease
	for _, l := range b.leases {
		if l.known == k && l.live(b.now()) && (best == nil || l.grantedAt.After(best.grantedAt)) {
			best = l
		}
	}
	if best != nil {
		return best.repo
	}
	return b.repoHint
}
