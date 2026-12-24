package nft

import (
	"fmt"
	"math/bits"
	"slices"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// SharedChain is a chain in a table that other programs use as well. The names FORWARD and filter are those of iptables,
// whose current versions use nftables, too.
//
// Rules in such a table must not use [InState]. Otherwise, iptables cannot display the table any more.
type SharedChain struct {
	family nftables.TableFamily
	table  string
	name   string
}

var (
	// ForwardIPv4 is the chain of iptables for packets that the kernel forwards.
	ForwardIPv4 = SharedChain{nftables.TableFamilyIPv4, "filter", "FORWARD"}
	// ForwardIPv6 is the same chain of ip6tables.
	ForwardIPv6 = SharedChain{nftables.TableFamilyIPv6, "filter", "FORWARD"}
)

// String returns the name of the chain in the syntax of nft.
func (c SharedChain) String() string {
	family := map[nftables.TableFamily]string{
		nftables.TableFamilyIPv4: "ip", nftables.TableFamilyIPv6: "ip6", nftables.TableFamilyINet: "inet",
	}[c.family]
	return family + " " + c.table + " " + c.name
}

func (c SharedChain) tableRef() *nftables.Table {
	return &nftables.Table{Name: c.table, Family: c.family}
}

func (c SharedChain) chainRef() *nftables.Chain {
	return &nftables.Chain{Name: c.name, Table: c.tableRef()}
}

// Policy is what happens with packets that no rule accepts or drops. The zero value means that the chain is missing.
type Policy string

const (
	PolicyAccept Policy = "accept"
	PolicyDrop   Policy = "drop"
)

// SharedState describes a [SharedChain].
type SharedState struct {
	// Table says whether the table exists.
	Table bool
	// Policy is empty if the chain does not exist.
	Policy Policy
	// chains contains the names of all chains in the table.
	chains []string
	// objects is the number of objects in the table: chains, sets and others. Version 0.3.0 of the library returns it in
	// the wrong byte order.
	objects uint32
}

// hasOneObject says whether the table contains nothing but a single chain, regardless of the byte order.
func (s SharedState) hasOneObject() bool {
	return s.objects == 1 || s.objects == bits.ReverseBytes32(1)
}

// State examines the chain.
func (c SharedChain) State() (SharedState, error) {
	conn, err := open()
	if err != nil {
		return SharedState{}, err
	}
	defer conn.CloseLasting()
	return c.state(conn)
}

func (c SharedChain) state(conn *nftables.Conn) (SharedState, error) {
	var state SharedState
	tables, err := conn.ListTablesOfFamily(c.family)
	if err != nil {
		return state, fmt.Errorf("cannot list the nftables tables: %w", explain(err))
	}
	for _, table := range tables {
		if table.Name == c.table {
			state.Table, state.objects = true, table.Use
		}
	}
	chains, err := conn.ListChainsOfTableFamily(c.family)
	if err != nil {
		return state, fmt.Errorf("cannot list the nftables chains: %w", explain(err))
	}
	for _, chain := range chains {
		if chain.Table.Name != c.table {
			continue
		}
		state.chains = append(state.chains, chain.Name)
		if chain.Name == c.name && chain.Hooknum != nil {
			state.Policy = PolicyAccept
			if chain.Policy != nil && *chain.Policy == nftables.ChainPolicyDrop {
				state.Policy = PolicyDrop
			}
		}
	}
	return state, nil
}

// SetPolicy sets the policy of the chain. If the chain does not exist, SetPolicy creates it.
func (c SharedChain) SetPolicy(policy Policy) error {
	err := transaction(func(conn *nftables.Conn) error {
		conn.AddTable(c.tableRef())
		chain := c.chainRef()
		chain.Type, chain.Hooknum, chain.Priority = Forward.kind, Forward.number, Forward.priority
		value := nftables.ChainPolicyAccept
		if policy == PolicyDrop {
			value = nftables.ChainPolicyDrop
		}
		chain.Policy = &value
		conn.AddChain(chain)
		return nil
	})
	if err != nil {
		return fmt.Errorf("cannot set the policy of the nftables chain %s: %w", c, err)
	}
	return nil
}

// Attach adds a chain with the given rules to the table, and a rule at the beginning of the shared chain that jumps to
// it. An existing chain with the same name is replaced. The shared chain has to exist.
func (c SharedChain) Attach(name string, rules ...Rule) error {
	if err := c.change(name, rules); err != nil {
		return fmt.Errorf("cannot add rules to the nftables chain %s: %w", c, err)
	}
	return nil
}

// Detach undoes [SharedChain.Attach]. It is not an error if some or all of the objects do not exist any more.
func (c SharedChain) Detach(name string) error {
	if err := c.change(name, nil); err != nil {
		return fmt.Errorf("cannot remove rules from the nftables chain %s: %w", c, err)
	}
	return nil
}

// change replaces the chain with the given name and the rules that jump to it. Without rules, it only removes them.
func (c SharedChain) change(name string, rules []Rule) error {
	conn, err := open()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	state, err := c.state(conn)
	if err != nil {
		return err
	}
	chain := &nftables.Chain{Name: name, Table: c.tableRef()}
	if state.Policy != "" {
		existing, err := conn.GetRules(c.tableRef(), c.chainRef())
		if err != nil {
			return explain(err)
		}
		for _, rule := range existing {
			if jumpsTo(rule, name) {
				if err := conn.DelRule(rule); err != nil {
					return err
				}
			}
		}
	}
	if slices.Contains(state.chains, name) {
		conn.DelChain(chain) // together with its rules
	}
	if len(rules) > 0 {
		conn.AddChain(chain)
		for _, rule := range rules {
			conn.AddRule(&nftables.Rule{Table: chain.Table, Chain: chain, Exprs: rule.compile()})
		}
		// At the beginning, because other rules often end with one that rejects everything else.
		conn.InsertRule(&nftables.Rule{Table: chain.Table, Chain: c.chainRef(), Exprs: Rule{jump(name)}.compile()})
	}
	return explain(conn.Flush())
}

// jumpsTo says whether the rule contains a jump to the chain with the given name.
func jumpsTo(rule *nftables.Rule, name string) bool {
	return slices.ContainsFunc(rule.Exprs, func(e expr.Any) bool {
		verdict, ok := e.(*expr.Verdict)
		return ok && verdict.Chain == name
	})
}

// Remove deletes the chain if it contains no rules, and then the table if withTable is set and it contains nothing else.
func (c SharedChain) Remove(withTable bool) error {
	if err := c.remove(withTable); err != nil {
		return fmt.Errorf("cannot remove the nftables chain %s: %w", c, err)
	}
	return nil
}

func (c SharedChain) remove(withTable bool) error {
	conn, err := open()
	if err != nil {
		return err
	}
	defer conn.CloseLasting()
	state, err := c.state(conn)
	if err != nil || state.Policy == "" {
		return err
	}
	rules, err := conn.GetRules(c.tableRef(), c.chainRef())
	if err != nil {
		return explain(err)
	}
	if len(rules) > 0 {
		return nil
	}
	conn.DelChain(c.chainRef())
	if withTable && state.hasOneObject() {
		conn.DelTable(c.tableRef())
	}
	return explain(conn.Flush())
}

// Attached returns the names of all chains in the table of the shared chain that start with the prefix.
func (c SharedChain) Attached(prefix string) ([]string, error) {
	state, err := c.State()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(state.chains, func(name string) bool { return !strings.HasPrefix(name, prefix) }), nil
}

// Rules returns the number of rules in each chain that sees the same packets, no matter to which program it belongs.
func (c SharedChain) Rules() (map[string]int, error) {
	conn, err := open()
	if err != nil {
		return nil, err
	}
	defer conn.CloseLasting()
	result := make(map[string]int)
	for _, family := range []nftables.TableFamily{c.family, nftables.TableFamilyINet} {
		chains, err := conn.ListChainsOfTableFamily(family)
		if err != nil {
			return nil, fmt.Errorf("cannot list the nftables chains: %w", explain(err))
		}
		for _, chain := range chains {
			if chain.Hooknum == nil || *chain.Hooknum != *Forward.number {
				continue
			}
			rules, err := conn.GetRules(chain.Table, chain)
			if err != nil {
				return nil, fmt.Errorf("cannot list the rules of the nftables chain %s: %w", chain.Name, explain(err))
			}
			result[SharedChain{family, chain.Table.Name, chain.Name}.String()] = len(rules)
		}
	}
	return result, nil
}
