package agentclient

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/google/uuid"

	"ukyc/services/api-gateway/internal/agent"
)

// Route names one institution's own signing agent: the agent's name, which
// fixes the certificate it must present (agent.ServerName), and its URL.
type Route struct {
	InstitutionID uuid.UUID
	Name          string
	URL           string
}

var agentNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ParseRoutes reads INSTITUTION_AGENTS: "<institution_id>=<agent name>@<https
// url>", comma-separated. Each institution has one agent and each agent one
// institution: an agent shared between two banks would let one bank's key
// custody answer for the other's. "trust" names the platform's agent and is
// never an institution's.
func ParseRoutes(s string) ([]Route, error) {
	var routes []Route
	institutions, names, urls := map[uuid.UUID]bool{}, map[string]bool{}, map[string]bool{}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		id, rest, ok1 := strings.Cut(item, "=")
		name, url, ok2 := strings.Cut(rest, "@")
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("agentclient: INSTITUTION_AGENTS entry %q is not <institution_id>=<agent name>@<https url>", item)
		}
		inst, err := uuid.Parse(strings.TrimSpace(id))
		if err != nil {
			return nil, fmt.Errorf("agentclient: INSTITUTION_AGENTS: %q is not an institution id", id)
		}
		name, url = strings.TrimSpace(name), strings.TrimRight(strings.TrimSpace(url), "/")
		switch {
		case !agentNamePattern.MatchString(name) || name == "trust":
			return nil, fmt.Errorf("agentclient: INSTITUTION_AGENTS: %q is not an institution agent's name", name)
		case !strings.HasPrefix(url, "https://"):
			return nil, fmt.Errorf("agentclient: INSTITUTION_AGENTS: agent %s is reached over https only", name)
		case institutions[inst]:
			return nil, fmt.Errorf("agentclient: INSTITUTION_AGENTS names institution %s twice", inst)
		case names[name] || urls[url]:
			return nil, fmt.Errorf("agentclient: INSTITUTION_AGENTS gives agent %s to two institutions", name)
		}
		institutions[inst], names[name], urls[url] = true, true, true
		routes = append(routes, Route{InstitutionID: inst, Name: name, URL: url})
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].InstitutionID.String() < routes[j].InstitutionID.String() })
	return routes, nil
}

// ErrNoAgent means an institution has no signing agent configured: it cannot
// issue, and the platform will not sign in its place.
var ErrNoAgent = errors.New("agentclient: the institution has no signing agent")

// Directory reaches each institution's own agent. Every connection accepts only
// the certificate of the agent routed to that institution, so a request meant
// for Bank A cannot be answered by Bank B's agent, or by the trust agent.
type Directory struct {
	clients map[uuid.UUID]*Client
}

// TLS is the mTLS material for reaching agents: the CA that issues their
// certificates and the core's client certificate.
type TLS struct {
	CAFile, CertFile, KeyFile string
}

// NewDirectory builds a client per route. requestedBy is the principal each
// agent records in its signing log.
func NewDirectory(routes []Route, material TLS, requestedBy string) (*Directory, error) {
	d := &Directory{clients: make(map[uuid.UUID]*Client, len(routes))}
	for _, r := range routes {
		tlsConfig, err := agent.ClientTLS(material.CAFile, material.CertFile, material.KeyFile, agent.ServerName(r.Name))
		if err != nil {
			return nil, fmt.Errorf("agentclient: agent %s: %w", r.Name, err)
		}
		c, err := New(r.URL, tlsConfig, requestedBy)
		if err != nil {
			return nil, fmt.Errorf("agentclient: agent %s: %w", r.Name, err)
		}
		d.clients[r.InstitutionID] = c
	}
	return d, nil
}

// For is the client for an institution's own agent.
func (d *Directory) For(institution uuid.UUID) (*Client, error) {
	if d != nil {
		if c, ok := d.clients[institution]; ok {
			return c, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNoAgent, institution)
}
