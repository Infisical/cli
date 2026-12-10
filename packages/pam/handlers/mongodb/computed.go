package mongodb

import (
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// computedFields lists the fields a command's pipeline or projection writes rather than reads from a field of the
// same name. MongoDB results don't say where a value came from, so show only mode masks these even under a listed
// name, as it does any other value without a listed source.
type computedFields struct {
	// all marks output that no field can be traced through, such as a $group's.
	all  bool
	root pathNode
}

// pathNode holds the computed paths as a tree of their segments. A command can name any number of them, so a field
// is matched by walking its own path rather than by comparing it with each one.
type pathNode struct {
	computed bool
	children map[string]*pathNode
}

func commandComputedFields(cmd string, command bson.Raw) *computedFields {
	computed := &computedFields{}
	switch cmd {
	case "aggregate":
		computed.addPipeline(command.Lookup("pipeline"))
	case "find":
		computed.addProjection(command.Lookup("projection"), nil, true)
	case "findandmodify":
		computed.addProjection(command.Lookup("fields"), nil, true)
	}
	if !computed.all && len(computed.root.children) == 0 {
		return nil
	}
	return computed
}

func (c *computedFields) addPipeline(pipeline bson.RawValue) {
	stages, ok := pipeline.ArrayOK()
	if !ok {
		return
	}
	values, err := stages.Values()
	if err != nil {
		c.all = true
		return
	}
	changeStream := false
	for _, value := range values {
		var elems []bson.RawElement
		stage, ok := value.DocumentOK()
		if ok {
			elems, err = stage.Elements()
		}
		if !ok || err != nil || len(elems) != 1 {
			c.all = true
			return
		}
		spec := elems[0].Value()
		switch elems[0].Key() {
		case "$match", "$sort", "$limit", "$skip", "$sample", "$redact", "$unset", "$search", "$vectorSearch", "$merge",
			"$out", "$changeStreamSplitLargeEvent":
			// These keep, drop or reorder documents and fields without writing any.
		case "$changeStream":
			changeStream = true
		case "$project":
			c.addProjection(spec, nil, false)
		case "$addFields", "$set":
			c.addAssignments(spec, nil)
		case "$setWindowFields", "$fill":
			c.addKeys(lookupValue(spec, "output"))
		case "$lookup", "$graphLookup":
			c.addPath(lookupString(spec, "as"))
		case "$unwind":
			c.addPath(lookupString(spec, "includeArrayIndex"))
		case "$geoNear":
			c.addPath(lookupString(spec, "distanceField"))
			c.addPath(lookupString(spec, "includeLocs"))
		case "$densify":
			c.addPath(lookupString(spec, "field"))
		default:
			// $group, $replaceRoot, $unionWith, $facet and the like write whole documents, as might a stage this list
			// doesn't know.
			c.all = true
			return
		}
	}
	// A change stream's stages name fields by their path in the event, but the filter reads each document in it
	// from that document's root, so it can't tell which of their fields a stage computed.
	if changeStream && len(c.root.children) > 0 {
		c.all = true
	}
}

// addProjection reads a $project stage or a find projection, where 1 or true keeps a field, 0 or false drops it,
// and anything else computes it.
func (c *computedFields) addProjection(spec bson.RawValue, prefix []string, find bool) {
	doc, ok := spec.DocumentOK()
	if !ok {
		return
	}
	elems, err := doc.Elements()
	if err != nil {
		c.all = true
		return
	}
	for _, elem := range elems {
		// A find projection's positional "items.$" keeps part of items.
		path := appendPath(prefix, strings.TrimSuffix(elem.Key(), ".$"))
		value := elem.Value()
		switch {
		case value.Type == bson.TypeBoolean || isNumber(value):
		case find && keepsPartOfArray(value):
		case isFieldDocument(value):
			c.addProjection(value, path, find)
		default:
			c.add(path)
		}
	}
}

// addAssignments reads the fields an $addFields or $set stage writes, where a document without operators sets the
// fields inside the one it names.
func (c *computedFields) addAssignments(spec bson.RawValue, prefix []string) {
	doc, ok := spec.DocumentOK()
	if !ok {
		return
	}
	elems, err := doc.Elements()
	if err != nil {
		c.all = true
		return
	}
	for _, elem := range elems {
		path := appendPath(prefix, elem.Key())
		if value := elem.Value(); isFieldDocument(value) {
			c.addAssignments(value, path)
		} else {
			c.add(path)
		}
	}
}

func (c *computedFields) addKeys(spec bson.RawValue) {
	doc, ok := spec.DocumentOK()
	if !ok {
		return
	}
	elems, err := doc.Elements()
	if err != nil {
		c.all = true
		return
	}
	for _, elem := range elems {
		c.addPath(elem.Key())
	}
}

func (c *computedFields) addPath(path string) {
	if path != "" {
		c.add(strings.Split(path, "."))
	}
}

func (c *computedFields) add(path []string) {
	node := &c.root
	for _, segment := range path {
		if node.computed {
			return
		}
		next := node.children[segment]
		if next == nil {
			if node.children == nil {
				node.children = make(map[string]*pathNode)
			}
			next = &pathNode{}
			node.children[segment] = next
		}
		node = next
	}
	// Everything under a computed field is computed too.
	node.computed = true
	node.children = nil
}

// covers reports whether the field at path is computed, or holds a computed field further in.
func (c *computedFields) covers(path []string) (computed, inside bool) {
	if c == nil {
		return false, false
	}
	if c.all {
		return true, false
	}
	node := &c.root
	for _, segment := range path {
		if node = node.children[segment]; node == nil {
			return false, false
		}
		if node.computed {
			return true, false
		}
	}
	return false, len(node.children) > 0
}

func appendPath(prefix []string, key string) []string {
	return append(prefix[:len(prefix):len(prefix)], strings.Split(key, ".")...)
}

// isFieldDocument reports whether a value is a document of fields rather than an expression, whose operator is a
// key starting with $.
func isFieldDocument(value bson.RawValue) bool {
	doc, ok := value.DocumentOK()
	if !ok {
		return false
	}
	elems, err := doc.Elements()
	if err != nil {
		return false
	}
	for _, elem := range elems {
		if strings.HasPrefix(elem.Key(), "$") {
			return false
		}
	}
	return true
}

// keepsPartOfArray reports whether a find projection value is $elemMatch, or $slice by position, which keep some of
// an array field's own elements.
func keepsPartOfArray(value bson.RawValue) bool {
	doc, ok := value.DocumentOK()
	if !ok {
		return false
	}
	elems, err := doc.Elements()
	if err != nil || len(elems) != 1 {
		return false
	}
	operand := elems[0].Value()
	switch elems[0].Key() {
	case "$elemMatch":
		return true
	case "$slice":
		if isNumber(operand) {
			return true
		}
		bounds, ok := operand.ArrayOK()
		if !ok {
			return false
		}
		values, err := bounds.Values()
		if err != nil {
			return false
		}
		for _, bound := range values {
			if !isNumber(bound) {
				return false
			}
		}
		return true
	}
	return false
}

func lookupValue(spec bson.RawValue, key string) bson.RawValue {
	doc, ok := spec.DocumentOK()
	if !ok {
		return bson.RawValue{}
	}
	return doc.Lookup(key)
}

func lookupString(spec bson.RawValue, key string) string {
	value, _ := lookupValue(spec, key).StringValueOK()
	return value
}
