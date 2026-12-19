package iampath

import "sort"

const DefaultMaxDepth = 5

type Options struct {
	// MaxDepth bounds a path's length in steps. Zero selects DefaultMaxDepth.
	MaxDepth int
}

// Path is the shortest escalation from Source to admin-equivalence.
// Target is the principal that ends up admin: an admin principal the
// source can act as, or the principal a final grant step made admin.
type Path struct {
	Source     string   `json:"source"`
	Target     string   `json:"target"`
	Steps      []Step   `json:"steps"`
	Confidence Decision `json:"confidence"`
}

type Result struct {
	Account  string   `json:"account"`
	Admins   []string `json:"admins"`
	Paths    []Path   `json:"paths"`
	Warnings []string `json:"warnings,omitempty"`
}

// edge moves the actor to a new principal (to) or ends in admin-equivalence
// (terminal). A modify-then-assume edge carries two steps.
type edge struct {
	steps    []Step
	to       *subject
	terminal bool
	conf     Decision
}

// FindPaths reports, for every user and role that isn't already
// admin-equivalent, the shortest path to admin-equivalence. When both a
// certain and a condition-dependent path exist, the certain one is
// reported even if it is longer.
func FindPaths(s Snapshot, opts Options) Result {
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = DefaultMaxDepth
	}
	ix := newIndex(s)
	g := &graph{ix: ix, admin: map[*subject]bool{}, edges: map[*subject][]edge{}}

	res := Result{Account: s.Account, Admins: []string{}, Paths: []Path{}}
	for _, sub := range ix.subjects {
		if isAdmin(sub) {
			g.admin[sub] = true
			res.Admins = append(res.Admins, sub.ARN)
		}
	}
	for _, src := range ix.subjects {
		if g.admin[src] {
			continue
		}
		p, ok := g.search(src, Allow, opts.MaxDepth)
		if !ok {
			p, ok = g.search(src, Conditional, opts.MaxDepth)
		}
		if ok {
			res.Paths = append(res.Paths, p)
		}
	}
	res.Warnings = ix.warnings
	return res
}

type graph struct {
	ix    *index
	admin map[*subject]bool
	edges map[*subject][]edge
}

func (g *graph) edgesFrom(a *subject) []edge {
	if es, ok := g.edges[a]; ok {
		return es
	}
	var es []edge
	for _, st := range g.ix.grantSteps(a, a) {
		es = append(es, edge{steps: []Step{st}, terminal: true, conf: st.Confidence})
	}
	for _, t := range g.ix.subjects {
		for _, become := range g.ix.becomeSteps(a, t) {
			es = append(es, edge{steps: []Step{become}, to: t, terminal: g.admin[t], conf: become.Confidence})
			if g.admin[t] {
				continue
			}
			for _, grant := range g.ix.grantSteps(a, t) {
				es = append(es, edge{
					steps:    []Step{grant, become},
					terminal: true,
					conf:     minDecision(grant.Confidence, become.Confidence),
				})
			}
		}
	}
	sort.SliceStable(es, func(i, j int) bool {
		x, y := es[i], es[j]
		if len(x.steps) != len(y.steps) {
			return len(x.steps) < len(y.steps)
		}
		if x.conf != y.conf {
			return x.conf > y.conf
		}
		if x.steps[0].Technique != y.steps[0].Technique {
			return x.steps[0].Technique < y.steps[0].Technique
		}
		return x.steps[len(x.steps)-1].Target < y.steps[len(y.steps)-1].Target
	})
	g.edges[a] = es
	return es
}

// search is a uniform-cost search (edge cost = its step count) from src
// using only edges at least as certain as floor.
func (g *graph) search(src *subject, floor Decision, maxDepth int) (Path, bool) {
	type hop struct {
		from *subject
		e    edge
	}
	dist := map[*subject]int{src: 0}
	parent := map[*subject]hop{}
	buckets := make([][]*subject, maxDepth+1)
	buckets[0] = []*subject{src}

	var (
		best     *hop
		bestCost = maxDepth + 1
	)
	for cost := 0; cost <= maxDepth && cost < bestCost; cost++ {
		for _, n := range buckets[cost] {
			if dist[n] != cost {
				continue
			}
			for _, e := range g.edgesFrom(n) {
				if e.conf < floor {
					continue
				}
				nc := cost + len(e.steps)
				if nc > maxDepth {
					continue
				}
				if e.terminal {
					if nc < bestCost {
						bestCost = nc
						best = &hop{from: n, e: e}
					}
					continue
				}
				if d, seen := dist[e.to]; seen && d <= nc {
					continue
				}
				dist[e.to] = nc
				parent[e.to] = hop{from: n, e: e}
				buckets[nc] = append(buckets[nc], e.to)
			}
		}
	}
	if best == nil {
		return Path{}, false
	}

	chain := []edge{best.e}
	for n := best.from; n != src; n = parent[n].from {
		chain = append(chain, parent[n].e)
	}
	p := Path{Source: src.ARN, Confidence: Allow}
	for i := len(chain) - 1; i >= 0; i-- {
		p.Steps = append(p.Steps, chain[i].steps...)
		p.Confidence = minDecision(p.Confidence, chain[i].conf)
	}
	last := p.Steps[len(p.Steps)-1]
	p.Target = last.Target
	return p, true
}
