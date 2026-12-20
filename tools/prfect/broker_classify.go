package main

import (
	"slices"
	"strings"
)

// classifyRequest looks at who's asking for k (classify.go). The first
// request also tells where the session started, if nothing has yet.
func (b *broker) classifyRequest(k *known, req *grantRequest) verdict {
	chain, err := req.Peer.chain()
	b.mu.Lock()
	src := b.source
	b.mu.Unlock()
	if src == "" {
		src = sourceRepo(chain, agentOf(chain), req.Pane)
		if src == "" {
			src = req.Repo
		}
		if src != "" {
			b.setSource(src)
		}
	}
	s := &subject{Kind: "request", Session: b.session.SessionID, Cred: k, Repo: req.Repo, Pane: req.Pane,
		Chain: chain, Err: err, Source: src, mem: b.mem, now: b.now()}
	return classify(s, requestClassifiers)
}

// setSource records the repository the session started in, once, and
// what sessions from there have wanted.
func (b *broker) setSource(repo string) {
	b.mu.Lock()
	if b.source != "" || repo == "" {
		b.mu.Unlock()
		return
	}
	b.source = repo
	key := b.session.SessionID
	b.mu.Unlock()
	b.mem.started(key, repo, b.now())
	v := classify(&subject{Kind: "session", Session: key, Source: repo, Catalog: b.catalog(), mem: b.mem, now: b.now()}, sessionClassifiers)
	b.mu.Lock()
	b.suggest = v.Signals
	b.mu.Unlock()
	for _, c := range v.Signals {
		b.logf(c.Level == lvInfo, "%s", c.Text)
	}
	b.poke()
}

// learn remembers a lease that was given: who got it, and a repository
// you allowed from where the session started.
func (b *broker) learn(k *known, req grantRequest) {
	v := req.Verdict
	if b.mem == nil || v == nil {
		return
	}
	now := b.now()
	b.mem.saw(k.ID, v.Requester, now)
	b.mem.used(b.session.SessionID, k.ID)
	if slices.ContainsFunc(v.Signals, func(c clue) bool { return c.ID == "repo-new" }) {
		b.mu.Lock()
		src := b.source
		b.mu.Unlock()
		b.mem.link(src, req.Repo, now)
		b.logf(true, "remembered: sessions that start in %s may use %s without asking", src, req.Repo)
	}
}

// suggestions is what the session classifiers said, for the snapshot.
func (b *broker) suggestions() []clue {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.suggest)
}

// hasClue says whether v holds a clue with id.
func (v *verdict) hasClue(id string) bool {
	return v != nil && slices.ContainsFunc(v.Signals, func(c clue) bool { return c.ID == id })
}

// reasons is v's clues worth showing someone deciding: the ones that ask,
// then the cautions, then what's reassuring.
func (v *verdict) reasons() []string {
	if v == nil {
		return nil
	}
	var out []string
	for _, lv := range []string{lvAsk, lvCaution, lvInfo} {
		for _, c := range v.Signals {
			if c.Level == lv {
				out = append(out, strings.ToUpper(lv[:1])+":"+c.Text)
			}
		}
	}
	return out
}
