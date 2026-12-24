package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/parser"
	"github.com/goccy/go-yaml/token"
)

// applyValue is one value of a yaml-apply entry as the document writes it. The yaml
// value a plain scalar resolves to is not enough: 1.10 is the number 1.1 and 0123 the
// number 83, while a string arg needs the characters. The nodes have no anchor or alias
// left on them (applyDoc.resolve); node is nil for a key the entry does not have.
type applyValue struct {
	node  ast.Node
	items []ast.Node // the items, when node is a sequence
}

// applyDoc is a parsed yaml-apply document. The entries are read from its nodes, not by
// go-yaml's decoder: that one, for an alias whose anchor it decoded into another Go type
// (a key and a value, an entry and an item), takes the last anchor of the name in the
// document, not the last one before the alias. The value then changes silently, and two
// anchors can end up inside each other, which it follows without an end.
type applyDoc struct {
	aliases map[*ast.AliasNode]ast.Node // what each alias stands for
	merged  map[ast.Node]ApplyEntry     // the mappings read so far, by node
}

// readApplyDoc reads the entries of a document. Its errors, like those of the values,
// give the place and not the text, which may be a secret; only a key with a value is named.
func readApplyDoc(data []byte) ([]ApplyEntry, error) {
	tokens := lexer.Tokenize(string(data))
	if err := refuseDroppedDocuments(tokens); err != nil {
		return nil, err
	}
	f, err := parser.Parse(tokens, 0)
	if err != nil {
		return nil, yamlError(err)
	}
	var root ast.Node
	for _, doc := range f.Docs {
		switch doc.Body.(type) {
		case nil, *ast.NullNode, *ast.CommentGroupNode, *ast.DirectiveNode:
			continue // no content
		}
		if root != nil {
			// Reading only one would drop the entries of the other, and --set would
			// then delete their objects.
			return nil, fmt.Errorf("line %d: a second yaml document (after ---): put all entries in one list", doc.Body.GetToken().Position.Line)
		}
		root = doc.Body
	}
	if root == nil {
		return nil, nil
	}
	d := &applyDoc{aliases: map[*ast.AliasNode]ast.Node{}, merged: map[ast.Node]ApplyEntry{}}
	b := aliasBinder{doc: d, anchors: map[string]ast.Node{}, err: new(error)}
	if ast.Walk(b, root); *b.err != nil {
		return nil, *b.err
	}
	root = d.resolve(root)
	if _, ok := root.(*ast.NullNode); ok {
		return nil, nil
	}
	list, ok := root.(*ast.SequenceNode)
	if !ok {
		return nil, fmt.Errorf("the document is not a list of entries (- resource: ...)")
	}
	entries := make([]ApplyEntry, len(list.Values))
	for i, n := range list.Values {
		if n = d.resolve(n); n.Type() == ast.NullType {
			continue // validateEntry misses its resource
		}
		if entries[i], err = d.mapping(n); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
	}
	return entries, nil
}

// refuseDroppedDocuments refuses content after two --- with nothing between them:
// go-yaml's parser stops there and reports nothing.
func refuseDroppedDocuments(tokens token.Tokens) error {
	afterHeader, dropped := false, false
	for _, tk := range tokens {
		switch tk.Type {
		case token.CommentType:
		case token.DocumentHeaderType:
			dropped = dropped || afterHeader
			afterHeader = true
		default:
			if dropped {
				return fmt.Errorf("line %d: content after an empty yaml document: leave out the second --- before it", tk.Position.Line)
			}
			afterHeader = false
		}
	}
	return nil
}

// aliasBinder walks the nodes in document order and records what each alias stands for:
// the last anchor of its name before it. An alias inside the value of its own anchor
// would have no end and is refused, so what an alias stands for never leads back to it.
type aliasBinder struct {
	doc     *applyDoc
	anchors map[string]ast.Node // the last value of each name so far
	around  []ast.Node          // the anchored values the node is inside
	err     *error              // the first one
}

func (b aliasBinder) Visit(n ast.Node) ast.Visitor {
	switch n := n.(type) {
	case *ast.AnchorNode:
		b.anchors[n.Name.GetToken().Value] = n.Value
		b.around = append(slices.Clone(b.around), n.Value)
	case *ast.AliasNode:
		tk := n.Value.GetToken()
		target, ok := b.anchors[tk.Value]
		switch {
		case *b.err != nil:
		case !ok:
			*b.err = fmt.Errorf(`line %d: an alias (*...) to an anchor that is not defined before it: quote a string that starts with "*"`, tk.Position.Line)
		case slices.Contains(b.around, target):
			*b.err = fmt.Errorf("line %d: the alias *%s is inside its own anchor", tk.Position.Line, tk.Value)
		}
		b.doc.aliases[n] = target
	}
	return b
}

// resolve takes the anchors off a node and follows aliases. The !!str of a scalar
// goes too: text returns the characters of any scalar (and refuses null, !!str or not).
func (d *applyDoc) resolve(n ast.Node) ast.Node {
	for {
		switch t := n.(type) {
		case *ast.AnchorNode:
			n = t.Value
		case *ast.AliasNode:
			n = d.aliases[t]
		case *ast.MappingKeyNode:
			n = t.Value
		case *ast.TagNode:
			if token.ReservedTagKeyword(t.Start.Value) != token.StringTag {
				return t
			}
			v := d.resolve(t.Value)
			if _, ok := v.(ast.ScalarNode); !ok {
				return t
			}
			return v
		default:
			return n
		}
	}
}

// mapping reads a mapping's keys and values. A merge key (<<) adds the keys the mapping
// does not have itself, of several sources the first one's.
func (d *applyDoc) mapping(n ast.Node) (ApplyEntry, error) {
	if e, ok := d.merged[n]; ok {
		return e, nil // read once, however many merge keys lead to it
	}
	m, ok := n.(ast.MapNode)
	if !ok {
		return nil, fmt.Errorf("not a mapping of keys to values")
	}
	e := ApplyEntry{}
	var sources []ast.Node
	for it := m.MapRange(); it.Next(); {
		v := d.resolve(it.Value())
		seq, isSeq := v.(*ast.SequenceNode)
		if it.Key().IsMergeKey() {
			if isSeq {
				sources = append(sources, seq.Values...)
			} else {
				sources = append(sources, v)
			}
			continue
		}
		k, err := applyValue{node: d.resolve(it.Key())}.text()
		if err != nil {
			return nil, fmt.Errorf("a key: %w", err)
		}
		if _, dup := e[k]; dup {
			if v.Type() == ast.NullType {
				return nil, errBareKey
			}
			return nil, fmt.Errorf("the key %q is there twice", k)
		}
		val := applyValue{node: v}
		if isSeq {
			val.items = make([]ast.Node, len(seq.Values))
			for i, item := range seq.Values {
				val.items[i] = d.resolve(item)
			}
		}
		e[k] = val
	}
	for _, s := range sources {
		from, err := d.mapping(d.resolve(s))
		if err != nil {
			return nil, fmt.Errorf("merge key: %w", err)
		}
		for k, v := range from {
			if _, ok := e[k]; !ok {
				e[k] = v
			}
		}
	}
	d.merged[n] = e
	return e, nil
}

// errBareKey refuses a key without a value that the entry cannot have. Its name is not
// given: in {value: abc,def} the key def is the rest of an unquoted value.
var errBareKey = errors.New(`a key without a value, not an arg: quote a value that contains ","`)

// quotedText is what go-yaml's messages repeat of the document: Go-quoted text (%q), and
// the character after a backslash.
var quotedText = regexp.MustCompile(` ?".*"|(escape character) '.*'`)

// yamlError is a go-yaml error without the text of the document: its Error shows the
// lines around the place, and some messages quote what they found there.
func yamlError(err error) error {
	var ye yaml.Error
	if !errors.As(err, &ye) || ye.GetToken() == nil || ye.GetToken().Position == nil {
		return errors.New("invalid yaml")
	}
	p := ye.GetToken().Position
	return fmt.Errorf("line %d, column %d: %s", p.Line, p.Column, quotedText.ReplaceAllString(ye.GetMessage(), "$1"))
}

// text returns a scalar's characters: a quoted or block scalar's content, a plain
// scalar as written, whatever yaml type it resolves to. The errors do not repeat the
// value, nor a tag, which is how yaml reads an unquoted value that starts with "!".
func (v applyValue) text() (string, error) {
	switch n := v.node.(type) {
	case nil, *ast.NullNode:
		return "", fmt.Errorf(`null is not a value: leave the arg out, or for a string write "" (empty) or "null" (the word)`)
	case *ast.StringNode:
		return n.Value, nil
	case *ast.LiteralNode:
		return n.Value.Value, nil
	case *ast.IntegerNode, *ast.FloatNode, *ast.BoolNode, *ast.InfinityNode, *ast.NanNode:
		return n.GetToken().Value, nil
	case *ast.SequenceNode:
		return "", fmt.Errorf("a sequence where a single value is expected")
	case *ast.MappingNode, *ast.MappingValueNode:
		return "", fmt.Errorf("a mapping where a single value is expected (quote a string that contains \": \")")
	case *ast.TagNode:
		return "", fmt.Errorf(`a yaml tag (!...) is not supported, except !!str on a single value: quote a string that starts with "!"`)
	default:
		return "", fmt.Errorf("unsupported yaml %s", n.Type())
	}
}

// arg converts the value to the string the dispatch binds for an arg of a's type, and
// refuses one the dispatch would. A []string arg is a yaml sequence, or a string in one
// of the forms parseStringList reads.
func (v applyValue) arg(a ArgSpec) (string, error) {
	if _, ok := v.node.(*ast.SequenceNode); ok && a.Type == "[]string" {
		list := make([]string, len(v.items))
		for i, it := range v.items {
			s, err := applyValue{node: it}.text()
			if err != nil {
				return "", fmt.Errorf("%s: item %d: %w", a.Name, i, err)
			}
			list[i] = s
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false) // the same text as a list written as JSON by hand
		if err := enc.Encode(list); err != nil {
			return "", fmt.Errorf("%s: %w", a.Name, err)
		}
		return strings.TrimSuffix(b.String(), "\n"), nil
	}
	s, err := v.text()
	if err != nil {
		return "", fmt.Errorf("%s: %w", a.Name, err)
	}
	if _, ok := v.node.(*ast.BoolNode); ok && a.Type == "bool" {
		s = strings.ToLower(s) // yaml's True and TRUE
	}
	if err := validateArgValue(a, s); err != nil {
		return "", err
	}
	return s, nil
}
